mod control;
mod link;
mod pending;

use std::{
    collections::{HashMap, HashSet, VecDeque},
    time::Duration,
};

use efferian_platform::{MonoInstant, MonotonicClock};
use efferian_protocol::{
    BridgeMessage, ExecuteAckPayload, ExecuteReqPayload, ExecuteResPayload, ExecutionId, NodeId,
    ReceiptAckPayload, RequestKey, SyncCompletePayload, TerminalExecutionState, error_codes,
};
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::{oneshot, watch},
    task::{JoinHandle, JoinSet},
    time::{Instant, Interval},
};
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

use crate::{
    Error,
    config::{Serve, Settings},
    executor::{Completed, ExecutionIdentity, Executor, Stop, deadline},
    hub::Hub,
    local::{CONFLICT, Launch, Owner},
    now_ms, read_token, read_token_0600,
    storage::{self, LockedState, Lookup, Store},
};

use control::Server;
use link::{Connector, Link};
use pending::{Backing, PendingAckMap};

const RECEIPT_WINDOW: usize = 3;
const ACK_TIMEOUT: Duration = Duration::from_secs(30);
const SHUTDOWN_FLUSH: Duration = Duration::from_millis(1500);

pub(crate) async fn serve(args: Serve, launch: Option<Launch>) -> Result<(), Error> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let (control, _) = watch::channel(Stop::Running);
    let signal_control = control.clone();
    let signals = SignalTask(tokio::spawn(async move {
        tokio::select! {
            _ = terminate.recv() => {},
            _ = interrupt.recv() => {},
        }
        signal_control.send_if_modified(|state| {
            if *state != Stop::Running {
                return false;
            }
            *state = Stop::Shutdown;
            true
        });
    }));
    let (state, settings, owner) = match launch {
        Some(launch) => {
            let (owner, state) = Owner::acquire(launch)?;
            (state, args.managed(&owner)?, Some(owner))
        }
        None => {
            let settings = Settings::load(args)?;
            let state = LockedState::acquire(&settings.state_dir, false)?;
            (state, settings, None)
        }
    };
    let (identity, (credential_id, token)) = match &owner {
        Some(owner) => (
            owner.inspect(&state, settings.max_page_count)?,
            read_token_0600::<NodeId>(&state.token())?,
        ),
        None => (
            storage::inspect(&state, settings.max_page_count)?,
            read_token::<NodeId>(Some(&state.token()))?,
        ),
    };
    storage::verify_writer_path(&state)?;
    if credential_id != identity.node_id {
        return Err(Error::Invalid(
            "credential does not match the enrolled Node ID",
        ));
    }
    let hub = Hub::new(
        identity,
        &token,
        settings.allow_insecure_http,
        settings.ca_cert.as_deref(),
        owner.clone(),
    )?;
    drop(token);
    let concurrency = settings.max_concurrent as usize;
    let max_pages = settings.max_page_count;
    let mut server = owner
        .as_ref()
        .map(|local| Server::bind(local.clone(), credential_id))
        .transpose()?;
    let mut local = server.as_mut();
    let executor = Executor::new(settings, state.path())?;
    let mut connections = Connector::new(&hub, concurrency);
    let initial = {
        let next = connections.next(&control);
        tokio::pin!(next);
        loop {
            tokio::select! {
                biased;
                result = &mut next => break result?,
                command = Server::next(&mut local) => Server::offline(&mut local, command).await,
            }
        }
    };
    let Some(initial) = initial else {
        return Ok(());
    };
    if let Some(owner) = owner {
        let launch = initial.0.managed_hub.ok_or(CONFLICT)?.launch_id;
        tokio::task::spawn_blocking(move || owner.confirm_login(launch, credential_id))
            .await
            .map_err(|_| CONFLICT)??;
    }
    // Finish recovery once under node.lock, even if the first connection
    // disappears while SQLite is busy. Reconnects reuse this same writer.
    let conn = storage::open_validated_writer(&state, max_pages)?;
    let store = Store::start(conn).await?;
    let mut runtime = Runtime::new(&store, executor, concurrency);
    runtime.local = local;
    let outcome = runtime.run(connections, initial, control).await;
    let checkpoint = store.close().await;
    outcome.and(checkpoint)?;
    if let Some(server) = server {
        server.finish()?;
    }
    drop(state);
    drop(signals);
    Ok(())
}

struct SignalTask(JoinHandle<()>);

impl Drop for SignalTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Runtime<'a> {
    store: &'a Store,
    local: Option<&'a mut Server>,
    executor: Executor,
    concurrency: usize,
    pending_limit: usize,
    active: HashMap<ExecutionId, Active>,
    reserving: Option<ExecutionIdentity>,
    pending: PendingAckMap,
    jobs: JoinSet<Completed>,
    gc: Interval,
}

struct Active {
    key: RequestKey,
    started_at_ms: i64,
    expires_at_ms: i64,
    stop: watch::Sender<Stop>,
    started: oneshot::Receiver<()>,
}

impl<'a> Runtime<'a> {
    fn new(store: &'a Store, executor: Executor, concurrency: usize) -> Self {
        let period = Duration::from_secs(60);
        let mut gc = tokio::time::interval_at(Instant::now() + period, period);
        gc.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        Self {
            store,
            local: None,
            executor,
            concurrency,
            pending_limit: (concurrency * 4).clamp(256, 2048),
            active: HashMap::new(),
            reserving: None,
            pending: PendingAckMap::default(),
            jobs: JoinSet::new(),
            gc,
        }
    }

    async fn run(
        mut self,
        mut connections: Connector<'_>,
        mut session: (Link, u64),
        control: watch::Sender<Stop>,
    ) -> Result<(), Error> {
        let mut stop = control.subscribe();
        loop {
            let (mut link, epoch) = session;
            let connected_at = Instant::now();
            let mut window = Window::default();
            // The reader can stop the executors even while a write is in flight.
            let result = tokio::select! {
                biased;
                _ = control_end(&mut stop) => Ok(()),
                result = self.session(&mut link, &control, epoch, &mut window) => result,
            };
            if self.local.as_deref().is_some_and(Server::stopping) {
                link.close(CloseCode::Away).await;
                return self.shutdown(None).await;
            }
            if let Err(error) = result {
                if matches!(error, Error::Fatal(_) | Error::Revoked) {
                    return self
                        .fatal(&control, error, Some((link, epoch, window)))
                        .await;
                }
                diagnostic!("Node bridge session stopped: {error}");
            }
            if *control.borrow() == Stop::Running && link.outcome().is_none() {
                // A local failure (for example a receipt deadline) can race
                // with a terminal frame. Let the reader finish before retrying.
                link.close(CloseCode::Away).await;
            }
            if let Some(error) = link.finish_if_closed().await {
                return self
                    .fatal(&control, error, Some((link, epoch, window)))
                    .await;
            }
            let reason = *control.borrow();
            match reason {
                Stop::Shutdown | Stop::Cancel => {
                    let channel = window.started.then_some((link, epoch, window));
                    return self.shutdown(channel).await;
                }
                Stop::Revoked => {
                    return self
                        .fatal(&control, Error::Revoked, Some((link, epoch, window)))
                        .await;
                }
                Stop::Running => {
                    // A clean reconnect (such as Hub shutdown 1001) or a local close
                    // timeout may have queued final ReceiptAcks in `link.inbound`
                    // while SQLite was busy or writer was stalled.
                    if matches!(link.outcome(), None | Some(link::End::Reconnect)) {
                        self.drain_acks(&mut link, epoch, &mut window);
                        let drained = tokio::select! {
                            biased;
                            _ = control_end(&mut stop) => None,
                            result = self.persist_acks(&mut window) => Some(result),
                        };
                        match drained {
                            None => {
                                let stop_reason = *control.borrow();
                                match stop_reason {
                                    Stop::Revoked => {
                                        return self
                                            .fatal(
                                                &control,
                                                Error::Revoked,
                                                Some((link, epoch, window)),
                                            )
                                            .await;
                                    }
                                    Stop::Shutdown | Stop::Cancel | Stop::Running => {
                                        let channel =
                                            window.started.then_some((link, epoch, window));
                                        return self.shutdown(channel).await;
                                    }
                                }
                            }
                            Some(Err(error)) => {
                                diagnostic!("Node reconnect ACK persistence failed: {error}");
                            }
                            Some(Ok(())) => {}
                        }
                    }
                    drop(link);
                }
            }
            if connected_at.elapsed() >= ACK_TIMEOUT {
                connections.reset_backoff();
            }
            session = match self
                .while_offline(&control, connections.next(&control))
                .await
            {
                Ok(Some(session)) => session,
                Ok(None) => return self.shutdown(None).await,
                Err(error) => return self.fatal(&control, error, None).await,
            };
        }
    }

    async fn while_offline<T>(
        &mut self,
        control: &watch::Sender<Stop>,
        op: impl Future<Output = Result<Option<T>, Error>>,
    ) -> Result<Option<T>, Error> {
        tokio::pin!(op);
        let mut stop = control.subscribe();
        loop {
            tokio::select! {
                biased;
                result = &mut op => return result,
                Some(result) = self.jobs.join_next(), if !self.jobs.is_empty() => {
                    let Some((id, receipt)) = self.take_completed(result) else {
                        continue;
                    };
                    let save = self.settle_pre_start(id, receipt, None);
                    tokio::pin!(save);
                    tokio::select! {
                        biased;
                        outcome = &mut op => match outcome {
                            Ok(Some(session)) => {
                                // Finish updating Backing::Settled before roster() runs so
                                // disk and RAM agree; if an urgent stop fires (e.g. 4004/4005),
                                // return the session so run() extracts the exact close reason.
                                tokio::select! {
                                    biased;
                                    _ = control_end(&mut stop) => return Ok(Some(session)),
                                    () = &mut save => return Ok(Some(session)),
                                }
                            }
                            other => return other,
                        },
                        () = &mut save => {},
                    }
                }
                _ = self.gc.tick() => tokio::select! {
                    biased;
                    result = &mut op => return result,
                    () = self.collect(None) => {},
                },
                command = Server::next(&mut self.local) => Server::offline(&mut self.local, command).await,
            }
        }
    }

    async fn roster(&mut self, link: &Link, epoch: u64) -> Result<Snapshot, Error> {
        let now = now_ms();
        self.expire_pending(now, None).await?;
        // Only this loop changes active and pending. Completed jobs join after
        // this snapshot. Cached terminals are counted solely by the disk scan.
        let mut roster = self.executor.roster().clone();
        roster
            .active_execution_ids
            .extend(self.active.keys().copied());
        let memory = self.pending.replay_ids();
        let recovered = self
            .store
            .call(move |conn| storage::recovered_count(conn, now))
            .await?;
        roster.pending_receipt_count = recovered
            .checked_add(memory.len() as u32)
            .ok_or(Error::Invalid("too many pending Node receipts"))?;
        link.send(epoch, BridgeMessage::RosterSync(roster))?;
        Ok(Snapshot {
            memory,
            now,
            recovered_cursor: i64::MIN,
            recovered,
            skip_ids: HashSet::new(),
        })
    }

    async fn session(
        &mut self,
        link: &mut Link,
        control: &watch::Sender<Stop>,
        epoch: u64,
        window: &mut Window,
    ) -> Result<(), Error> {
        if link.outcome().is_some() {
            return Ok(());
        }
        window.snapshot = Some(self.roster(link, epoch).await?);
        window.started = true;
        let mut end = link.end_signal();
        enum Event {
            Inbound(Option<link::Received>),
            Job(Result<Completed, tokio::task::JoinError>),
            Gc,
            Local(control::Command),
        }
        while link.outcome().is_none() {
            let blocked = self.pump(link, epoch, window).await?;
            let until = window.next_deadline();
            let event = tokio::select! {
                biased;
                _ = Link::ended(&mut end) => break,
                _ = link.receipt_slot.acquire(), if blocked => continue,
                _ = ack_timeout(until) => {
                    if let Some((id, _)) = until {
                        diagnostic!("Node ReceiptAck timed out for execution {id}");
                    }
                    break;
                }
                event = async {
                    // Keep urgent liveness checks prioritized above, but avoid
                    // starving local control, completions, or GC behind a
                    // continuously ready inbound bridge stream.
                    tokio::select! {
                        received = link.inbound.recv() => Event::Inbound(received),
                        Some(result) = self.jobs.join_next(), if !self.jobs.is_empty() => {
                            Event::Job(result)
                        }
                        _ = self.gc.tick(), if window.snapshot.is_none() => Event::Gc,
                        command = Server::next(&mut self.local) => Event::Local(command),
                    }
                } => event,
            };
            match event {
                Event::Inbound(Some(received)) => {
                    // Retain `received` (and its byte-budget permit) until
                    // `handle().await` finishes processing the frame.
                    let outcome = self
                        .handle(link, epoch, window, received.frame.message, control)
                        .await;
                    drop(received._bytes);
                    outcome?;
                }
                Event::Inbound(None) => break,
                Event::Job(result) => {
                    self.completed(result, window.snapshot.as_mut()).await;
                }
                Event::Gc => {
                    self.collect(Some(window)).await;
                }
                Event::Local(command) => {
                    #[cfg(test)]
                    if !link.inbound.is_empty() {
                        window.local_while_inbound_ready += 1;
                    }
                    if self
                        .local_command(command, link, epoch, window, control)
                        .await
                    {
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    async fn handle(
        &mut self,
        link: &Link,
        epoch: u64,
        window: &mut Window,
        message: BridgeMessage,
        control: &watch::Sender<Stop>,
    ) -> Result<(), Error> {
        match message {
            BridgeMessage::ReceiptAck(ack) => {
                self.stage_acks(window, ack);
                self.persist_acks(window).await
            }
            BridgeMessage::CancelReq(cancel) if window.snapshot.is_none() => {
                if let Some(active) = self.active.get(&cancel.execution_id) {
                    active.stop.send_replace(Stop::Cancel);
                }
                Ok(())
            }
            BridgeMessage::ExecuteReq(request) if window.snapshot.is_none() => {
                self.execute(link, epoch, request, control, window).await?;
                window.handled = window
                    .handled
                    .checked_add(1)
                    .ok_or(Error::Invalid("execution count overflow"))?;
                Ok(())
            }
            _ => Err(Error::Invalid("unexpected bridge message")),
        }
    }

    async fn execute(
        &mut self,
        link: &Link,
        epoch: u64,
        request: ExecuteReqPayload,
        control: &watch::Sender<Stop>,
        window: &mut Window,
    ) -> Result<(), Error> {
        let execution @ ExecutionIdentity { id, key } = ExecutionIdentity::from(&request);
        if let Some(active) = self.active.get(&id) {
            if active.key == key {
                ack_execute(link, epoch, id, active.started_at_ms)?;
            }
            return Ok(());
        }
        if let Some(receipt) = self.pending.get(id) {
            if receipt.result.metadata.request_key == key && !receipt.is_expired(now_ms()) {
                window.replay(link, epoch, &receipt.result)?;
            }
            return Ok(());
        }
        // Collisions in either direction cannot authorize an ACK, a replay,
        // or a new operation. Volatile replies have no SQLite counterpart.
        if self.pending.contains_request(key)
            || self.active.values().any(|entry| entry.key == key)
            // GC may have just expired an entry that still holds wire credit.
            || window.in_flight.contains_key(&id)
            || window.in_flight.values().any(|sent| sent.metadata.request_key == key)
        {
            return Ok(());
        }

        // Expire any queued RAM receipts whose TTL has already elapsed (and
        // that are not held by the active ACK window) before pressure GC runs,
        // and protect all remaining cached disk terminals so SQLite and RAM stay aligned.
        let now = now_ms();
        if self.has_expired_unprotected(now, window)
            && let Err(error) = self.expire_pending(now, Some(window)).await
        {
            diagnostic!("Node receipt expiry failed: {error}");
        }
        let protected = self.protected_ids(Some(window));
        let admission = self
            .store
            .call(move |conn| {
                let existing = storage::lookup(conn, id, key, now_ms())?;
                let pressure = existing == Lookup::Missing
                    && !storage::has_receipt_capacity(conn, &protected)?;
                Ok((existing, pressure))
            })
            .await;
        match admission {
            Ok((Lookup::Known | Lookup::Collision, _)) => return Ok(()),
            Ok((Lookup::Pending(receipt, expires), _)) => {
                return self.cache(
                    Completed::from_metadata(receipt),
                    Backing::Terminal,
                    expires,
                );
            }
            Ok((Lookup::Missing, true)) => {
                return self.volatile(execution, error_codes::NODE_STORAGE_PRESSURE);
            }
            Ok((Lookup::Missing, false)) => {}
            Err(_) => return self.volatile(execution, error_codes::NODE_STORAGE_ERROR),
        }
        if *control.borrow() != Stop::Running || link.outcome().is_some() {
            return Ok(());
        }

        if let Err(code) = self.executor.validate(&request) {
            return self.reject(execution, code).await;
        }
        if self.active.len() >= self.concurrency
            || self.active.len() + self.pending.reserved_len() >= self.pending_limit
        {
            return self.reject(execution, error_codes::NODE_BUSY).await;
        }
        let runtime_ms = request.runtime_ms;
        let prepared = match self.executor.prepare(request) {
            Ok(prepared) => prepared,
            Err(code) => return self.reject(execution, code).await,
        };

        // A stop can interrupt the await after the write was queued. Remember
        // this reservation until we can hand the accepted action to its task.
        let started_at_ms = now_ms();
        self.reserving = Some(execution);
        let Ok(expires_at_ms) = self
            .store
            .call(move |conn| storage::insert_running(conn, id, key, started_at_ms, runtime_ms))
            .await
        else {
            self.reserving = None;
            return self.volatile(execution, error_codes::NODE_STORAGE_ERROR);
        };
        if *control.borrow() != Stop::Running
            || ack_execute(link, epoch, id, started_at_ms).is_err()
        {
            if self
                .abandon_reservation(error_codes::NODE_WS_BACKPRESSURE)
                .await
                .is_err()
            {
                // The INSERT committed. Its original deadline and durable ACK
                // still apply even though SQLite could not record the refusal.
                self.cache(
                    Completed::failure(execution, error_codes::NODE_STORAGE_ERROR, false),
                    Backing::Running,
                    expires_at_ms,
                )?;
            }
            return Err(Error::HubConnection);
        }
        self.reserving = None;
        let (stop, receiver) = watch::channel(Stop::Running);
        let (started_tx, started_rx) = oneshot::channel();
        self.active.insert(
            id,
            Active {
                key,
                started_at_ms,
                expires_at_ms,
                stop,
                started: started_rx,
            },
        );
        self.jobs
            .spawn(prepared.run(receiver, control.subscribe(), started_tx));
        Ok(())
    }

    async fn abandon_reservation(&mut self, code: &'static str) -> Result<(), Error> {
        let Some(execution) = self.reserving else {
            return Ok(());
        };
        // Stop may interrupt either write. Keep the identity until the
        // worker answers, so shutdown can settle a queued INSERT in order.
        let result = Completed::failure(execution, code, false).metadata;
        let outcome = self
            .store
            .call(move |conn| storage::reject_running(conn, &result))
            .await;
        self.reserving = None;
        outcome.inspect_err(|error| {
            diagnostic!("Node reservation cancellation failed: {error}");
        })
    }

    async fn reject(
        &mut self,
        execution: ExecutionIdentity,
        code: &'static str,
    ) -> Result<(), Error> {
        let result = Completed::failure(execution, code, false);
        let receipt = result.metadata.clone();
        let Ok(expires) = self
            .store
            .call(move |conn| storage::reject(conn, &receipt))
            .await
        else {
            return self.volatile(execution, error_codes::NODE_STORAGE_ERROR);
        };
        self.cache(result, Backing::Terminal, expires)
    }

    fn volatile(&mut self, execution: ExecutionIdentity, code: &'static str) -> Result<(), Error> {
        let result = Completed::failure(execution, code, false);
        let expires = result
            .metadata
            .finished_at_ms
            .saturating_add(storage::UNACKED_TTL_MS);
        self.cache(result, Backing::Volatile, expires)
    }

    fn cache(&mut self, result: Completed, backing: Backing, expires: i64) -> Result<(), Error> {
        if self.pending.insert(result, backing, expires) {
            Ok(())
        } else {
            Err(Error::Invalid("Node pending refusals exceeded the limit"))
        }
    }

    fn take_completed(
        &mut self,
        result: Result<Completed, tokio::task::JoinError>,
    ) -> Option<(ExecutionId, ExecuteResPayload)> {
        match result {
            Ok(result) => {
                let id = result.metadata.execution_id;
                let active = self.active.remove(&id)?;
                let pre_start =
                    is_pre_start_failure(&result.metadata).then(|| (id, result.metadata.clone()));
                // Insert into `pending` synchronously before any `.await` so
                // cancellation can never discard a popped JoinSet outcome.
                let _ = self
                    .pending
                    .insert(result, Backing::Running, active.expires_at_ms);
                pre_start
            }
            Err(error) => {
                diagnostic!("Node action task stopped: {error}");
                None
            }
        }
    }

    async fn settle_pre_start(
        &mut self,
        id: ExecutionId,
        receipt: ExecuteResPayload,
        snapshot: Option<&mut Snapshot>,
    ) {
        match self
            .store
            .call(move |conn| storage::reject_running(conn, &receipt))
            .await
        {
            Ok(()) => {
                self.pending.mark_settled(id);
                if let Some(snapshot) = snapshot {
                    snapshot.skip_ids.insert(id);
                }
            }
            Err(error) => {
                diagnostic!("Node pre-start outcome could not be saved: {error}");
            }
        }
    }

    async fn completed(
        &mut self,
        result: Result<Completed, tokio::task::JoinError>,
        snapshot: Option<&mut Snapshot>,
    ) {
        if let Some((id, receipt)) = self.take_completed(result) {
            self.settle_pre_start(id, receipt, snapshot).await;
        }
    }

    async fn persist_unsettled_pre_start_failures(&mut self) {
        let unsettled: Vec<(ExecutionId, ExecuteResPayload)> = self
            .pending
            .running_metadata()
            .filter(|(_, meta)| is_pre_start_failure(meta))
            .map(|(id, meta)| (id, meta.clone()))
            .collect();
        if unsettled.is_empty() {
            return;
        }
        let ids: Vec<ExecutionId> = unsettled.iter().map(|(id, _)| *id).collect();
        let receipts: Vec<ExecuteResPayload> =
            unsettled.into_iter().map(|(_, receipt)| receipt).collect();
        match self
            .store
            .call(move |conn| storage::reject_running_batch(conn, &receipts))
            .await
        {
            Ok(()) => {
                for id in ids {
                    self.pending.mark_settled(id);
                }
            }
            Err(error) => {
                diagnostic!("Node pre-start outcomes could not be saved: {error}");
            }
        }
    }

    fn has_expired_unprotected(&self, now: i64, window: &Window) -> bool {
        self.pending.expired(now).into_iter().any(|(id, _)| {
            !window.in_flight.contains_key(&id) && !window.acknowledged.contains_key(&id)
        })
    }

    fn protected_ids(&self, window: Option<&Window>) -> Vec<ExecutionId> {
        let mut ids: HashSet<ExecutionId> = self.pending.disk_terminal_ids().collect();
        if let Some(window) = window {
            ids.extend(window.in_flight.keys().copied());
            ids.extend(window.acknowledged.keys().copied());
        }
        ids.into_iter().collect()
    }

    async fn collect(&mut self, window: Option<&Window>) {
        if let Err(error) = self.expire_pending(now_ms(), window).await {
            diagnostic!("Node receipt expiry failed: {error}");
        }
        let protected = self.protected_ids(window);
        if let Err(error) = self
            .store
            .call(move |conn| storage::collect(conn, &protected))
            .await
        {
            diagnostic!("Node receipt GC failed: {error}");
        }
    }

    async fn expire_pending(&mut self, now: i64, window: Option<&Window>) -> Result<(), Error> {
        // Keep receipts that currently hold wire credit or a pending ACK write
        // so GC cannot delete a row out from under an in-flight ACK batch.
        let expired: Vec<_> = self
            .pending
            .expired(now)
            .into_iter()
            .filter(|&(id, _)| {
                !window.is_some_and(|window| {
                    window.in_flight.contains_key(&id) || window.acknowledged.contains_key(&id)
                })
            })
            .collect();
        let durable: Vec<_> = expired
            .iter()
            .filter_map(|&(id, durable)| durable.then_some(id))
            .collect();
        if !durable.is_empty() {
            self.store
                .call(move |conn| storage::expire_completed(conn, &durable, now))
                .await?;
        }
        for (id, _) in expired {
            self.pending.remove(id);
        }
        Ok(())
    }

    fn drain_acks(&mut self, link: &mut Link, epoch: u64, window: &mut Window) {
        while let Ok(received) = link.inbound.try_recv() {
            if received.frame.epoch == epoch
                && let BridgeMessage::ReceiptAck(ack) = received.frame.message
            {
                self.stage_acks(window, ack);
            }
        }
    }

    fn stage_acks(&mut self, window: &mut Window, ack: ReceiptAckPayload) {
        for id in ack.execution_ids {
            let Some(sent) = window.in_flight.remove(&id) else {
                continue;
            };
            if sent.durable {
                window.acknowledged.insert(id, Some(sent.metadata));
            } else {
                self.pending.remove(id);
            }
        }
    }

    async fn persist_acks(&mut self, window: &mut Window) -> Result<(), Error> {
        // Reserve a Store queue slot before taking metadata so cancellation
        // (including Tokio coop yielding) before enqueueing cannot drop ACKs.
        if !window.acknowledged.values().any(Option::is_some) {
            return Ok(());
        }
        let permit = self.store.reserve().await?;
        let receipts: Vec<_> = window
            .acknowledged
            .values_mut()
            .filter_map(Option::take)
            .collect();
        let committed: Vec<_> = receipts.iter().map(|r| r.execution_id).collect();
        let reply = permit.send(move |conn| storage::acknowledge(conn, &receipts));
        reply
            .await
            .map_err(|_| Error::Invalid("Node database worker stopped"))??;
        for id in committed {
            window.acknowledged.remove(&id);
            self.pending.remove(id);
        }
        Ok(())
    }

    // Return true when the writer still owns the frame buffer. Keep receiving
    // controls and ACKs while the writer drains, even with unused ACK credit.
    async fn pump(&self, link: &Link, epoch: u64, window: &mut Window) -> Result<bool, Error> {
        while window.has_credit() {
            if link.receipt_slot.available_permits() == 0 {
                return Ok(true);
            }
            if let Some(snapshot) = window.snapshot.as_mut() {
                if let Some(id) = snapshot.memory.pop_front() {
                    if let Some(receipt) = self.pending.get(id) {
                        window.push(link, epoch, &receipt.result, receipt.backing.is_durable())?;
                    }
                    continue;
                }
                if snapshot.recovered != 0 {
                    let cursor = snapshot.recovered_cursor;
                    let now = snapshot.now;
                    let (row, receipt) = self
                        .store
                        .call(move |conn| storage::recovered_after(conn, cursor, now))
                        .await?
                        .ok_or(Error::Invalid("incomplete Node receipt snapshot"))?;
                    snapshot.recovered_cursor = row;
                    if snapshot.skip_ids.remove(&receipt.execution_id) {
                        continue;
                    }
                    if let Some(cached) = self.pending.get(receipt.execution_id)
                        && (!cached.backing.is_disk_terminal()
                            || cached.result.metadata.request_key != receipt.request_key)
                    {
                        return Err(Error::Invalid("conflicting Node receipt identities"));
                    }
                    snapshot.recovered -= 1;
                    window.push(link, epoch, &Completed::from_metadata(receipt), true)?;
                    continue;
                }
                if !window.in_flight.is_empty() {
                    break;
                }
                link.send(epoch, BridgeMessage::SyncComplete(SyncCompletePayload {}))?;
                window.snapshot = None;
                continue;
            }
            let now = now_ms();
            let next = self.pending.ids().find(|&id| {
                !window.in_flight.contains_key(&id)
                    && !window.acknowledged.contains_key(&id)
                    && self
                        .pending
                        .get(id)
                        .is_some_and(|receipt| !receipt.is_expired(now))
            });
            let Some(receipt) = next.and_then(|id| self.pending.get(id)) else {
                break;
            };
            window.push(link, epoch, &receipt.result, receipt.backing.is_durable())?;
        }
        Ok(false)
    }

    async fn fatal(
        mut self,
        control: &watch::Sender<Stop>,
        error: Error,
        connection: Option<(Link, u64, Window)>,
    ) -> Result<(), Error> {
        control.send_replace(Stop::Revoked);
        // Drain any current-epoch ReceiptAcks received before the fatal close so
        // already-confirmed executions are not recovered as unknown on restart.
        let (acks, acknowledged_ids) = if let Some((mut link, epoch, mut window)) = connection {
            self.drain_acks(&mut link, epoch, &mut window);
            drop(link);
            let acks: Vec<_> = window
                .acknowledged
                .values_mut()
                .filter_map(Option::take)
                .collect();
            let acknowledged_ids: HashSet<_> = window.acknowledged.keys().copied().collect();
            (acks, acknowledged_ids)
        } else {
            (Vec::new(), HashSet::new())
        };
        while let Some(result) = self.jobs.join_next().await {
            self.take_completed(result);
        }
        // Enqueue already-received ACKs, unsettled pre-start failures, and any
        // interrupted reservation as a single non-blocking FIFO operation so
        // revocation never blocks on SQLite and never overflows the store channel.
        let mut batch: Vec<ExecuteResPayload> = self
            .pending
            .running_metadata()
            .filter(|(id, meta)| !acknowledged_ids.contains(id) && is_pre_start_failure(meta))
            .map(|(_, meta)| meta.clone())
            .collect();
        if let Some(execution) = self.reserving.take() {
            batch.push(
                Completed::failure(execution, error_codes::NODE_SHUTTING_DOWN, false).metadata,
            );
        }
        if (!acks.is_empty() || !batch.is_empty())
            && !self.store.try_enqueue(move |conn| {
                if !acks.is_empty()
                    && let Err(err) = storage::acknowledge(conn, &acks)
                {
                    diagnostic!("Node fatal ACK batch failed: {err}");
                }
                if !batch.is_empty()
                    && let Err(err) = storage::reject_running_batch(conn, &batch)
                {
                    diagnostic!("Node fatal pre-start batch failed: {err}");
                }
            })
        {
            diagnostic!("Node fatal metadata batch could not be queued");
        }
        Err(error)
    }

    async fn shutdown(mut self, connection: Option<(Link, u64, Window)>) -> Result<(), Error> {
        while let Some(result) = self.jobs.try_join_next() {
            self.take_completed(result);
        }
        if let Some((link, epoch, window)) = connection {
            let active = std::mem::take(&mut self.active);
            let mut awaiting_immediate = HashMap::new();
            for (id, entry) in active {
                // Only OS processes that already succeeded spawn_isolated_group send on `started`.
                // Unstarted tasks, failed spawns, and HTTP actions (zero grace period) drop
                // `started` so we collect their exact outcome without synthesizing Unknown.
                if entry.started.await.is_ok() {
                    let _ = self.pending.insert(
                        Completed::new(
                            ExecutionIdentity { id, key: entry.key },
                            TerminalExecutionState::Unknown,
                            true,
                            Some(error_codes::NODE_SHUTTING_DOWN),
                        ),
                        Backing::Running,
                        entry.expires_at_ms,
                    );
                } else {
                    awaiting_immediate.insert(id, entry.expires_at_ms);
                }
            }
            while !awaiting_immediate.is_empty() {
                let Some(result) = self.jobs.join_next().await else {
                    break;
                };
                match result {
                    Ok(completed) => {
                        let id = completed.metadata.execution_id;
                        if let Some(expires_at_ms) = awaiting_immediate.remove(&id) {
                            let _ = self
                                .pending
                                .insert(completed, Backing::Running, expires_at_ms);
                        }
                    }
                    Err(error) => {
                        diagnostic!("Node action task stopped during shutdown: {error}");
                        break;
                    }
                }
            }
            // Persist known pre-start failures on disk before sending ExecuteRes so
            // a crash before ACK cannot leave them as running. Running OS processes
            // (Unknown/true) and already-finished jobs do not touch SQLite here, so
            // shutdown flush stays non-blocking.
            self.persist_unsettled_pre_start_failures().await;
            let mut jobs = std::mem::take(&mut self.jobs);
            let (outcome, ()) = tokio::join!(self.finish_connection(link, epoch, window), async {
                // The executor owns its process group and temporary files
                // until cleanup finishes, while the socket flushes in parallel.
                while jobs.join_next().await.is_some() {}
            },);
            let _ = self
                .abandon_reservation(error_codes::NODE_SHUTTING_DOWN)
                .await;
            return outcome;
        }
        while let Some(result) = self.jobs.join_next().await {
            self.take_completed(result);
        }
        self.persist_unsettled_pre_start_failures().await;
        let _ = self
            .abandon_reservation(error_codes::NODE_SHUTTING_DOWN)
            .await;
        Ok(())
    }

    async fn finish_connection(
        &mut self,
        mut link: Link,
        epoch: u64,
        mut window: Window,
    ) -> Result<(), Error> {
        // Recovered receipts still on disk can be replayed on the next start.
        // Drop expired unprotected RAM entries before flushing in case SIGTERM
        // cancelled expire_pending after expire_completed was already queued.
        let now = now_ms();
        for (id, _) in self.pending.expired(now) {
            if !window.in_flight.contains_key(&id) && !window.acknowledged.contains_key(&id) {
                self.pending.remove(id);
            }
        }
        window.snapshot = None;
        if !link.is_closed() {
            let mut end = link.end_signal();
            let flushed = tokio::select! {
                biased;
                _ = Link::ended(&mut end) => None,
                result = tokio::time::timeout(SHUTDOWN_FLUSH, self.flush(&mut link, epoch, &mut window)) => Some(result),
            };
            if let Some(Ok(Err(error))) = flushed {
                diagnostic!("Node shutdown receipt flush stopped: {error}");
            }
            if !link.is_closed() {
                link.close(CloseCode::Away).await;
            }
        }
        let failure = link.finish_if_closed().await;
        self.drain_acks(&mut link, epoch, &mut window);
        drop(link);
        if let Err(error) = self.persist_acks(&mut window).await {
            diagnostic!("Node shutdown receipt metadata could not be saved: {error}");
        }
        if let Some(error) = failure {
            return Err(error);
        }
        Ok(())
    }

    async fn flush(
        &mut self,
        link: &mut Link,
        epoch: u64,
        window: &mut Window,
    ) -> Result<(), Error> {
        while link.outcome().is_none() {
            let blocked = self.pump(link, epoch, window).await?;
            if !blocked && window.in_flight.is_empty() {
                return Ok(());
            }
            let Some(received) = (tokio::select! {
                _ = link.receipt_slot.acquire(), if blocked => continue,
                frame = link.inbound.recv() => frame,
            }) else {
                return Ok(());
            };
            if received.frame.epoch != epoch {
                return Ok(());
            }
            if let BridgeMessage::ReceiptAck(ack) = received.frame.message {
                self.stage_acks(window, ack);
            }
        }
        Ok(())
    }
}

async fn control_end(stop: &mut watch::Receiver<Stop>) {
    let _ = stop.wait_for(|state| *state != Stop::Running).await;
}

fn ack_execute(link: &Link, epoch: u64, id: ExecutionId, started_at_ms: i64) -> Result<(), Error> {
    link.send(
        epoch,
        BridgeMessage::ExecuteAck(ExecuteAckPayload {
            execution_id: id,
            started_at_ms,
        }),
    )
}

async fn ack_timeout(oldest: Option<(ExecutionId, MonoInstant)>) {
    match oldest {
        Some((_, sent_at)) => deadline(sent_at, ACK_TIMEOUT).await,
        None => std::future::pending().await,
    }
}

fn is_pre_start_failure(metadata: &ExecuteResPayload) -> bool {
    metadata.state == TerminalExecutionState::Failed
        && !metadata.effect_may_have_occurred
        && metadata.error_code.is_some()
}

struct Snapshot {
    memory: VecDeque<ExecutionId>,
    now: i64,
    recovered_cursor: i64,
    recovered: u32,
    skip_ids: HashSet<ExecutionId>,
}

struct Flight {
    frames: usize,
    durable: bool,
    metadata: ExecuteResPayload,
    sent_at: MonoInstant,
}

#[derive(Default)]
struct Window {
    started: bool,
    handled: u64,
    snapshot: Option<Snapshot>,
    in_flight: HashMap<ExecutionId, Flight>,
    // The Hub returned wire credit. Durable results remain replayable until SQLite commits.
    acknowledged: HashMap<ExecutionId, Option<ExecuteResPayload>>,
    #[cfg(test)]
    local_while_inbound_ready: usize,
}

impl Window {
    fn has_credit(&self) -> bool {
        self.in_flight
            .values()
            .map(|flight| flight.frames)
            .sum::<usize>()
            < RECEIPT_WINDOW
    }

    fn replay(&mut self, link: &Link, epoch: u64, result: &Completed) -> Result<(), Error> {
        // Count a repeat against the same bounded window. A retry never
        // extends the original acknowledgement deadline.
        if self.has_credit()
            && link.receipt_slot.available_permits() > 0
            && let Some(sent) = self.in_flight.get_mut(&result.metadata.execution_id)
        {
            link.send_receipt(epoch, result)?;
            sent.frames += 1;
        }
        Ok(())
    }

    fn push(
        &mut self,
        link: &Link,
        epoch: u64,
        result: &Completed,
        durable: bool,
    ) -> Result<(), Error> {
        let sent_at = MonotonicClock::now()?;
        link.send_receipt(epoch, result)?;
        self.in_flight.insert(
            result.metadata.execution_id,
            Flight {
                frames: 1,
                durable,
                metadata: result.metadata.clone(),
                sent_at,
            },
        );
        Ok(())
    }

    fn next_deadline(&self) -> Option<(ExecutionId, MonoInstant)> {
        self.in_flight
            .iter()
            .map(|(&id, sent)| (id, sent.sent_at))
            .min_by_key(|&(_, until)| until)
    }
}

#[cfg(test)]
mod tests;
