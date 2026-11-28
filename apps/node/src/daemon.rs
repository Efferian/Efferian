mod link;
mod pending;

use std::{
    collections::{HashMap, VecDeque},
    time::Duration,
};

use efferian_platform::{MonoInstant, MonotonicClock};
use efferian_protocol::{
    BridgeMessage, ExecuteAckPayload, ExecuteReqPayload, ExecuteResPayload, ExecutionId, NodeId,
    ReceiptAckPayload, SyncCompletePayload, TerminalExecutionState, error_codes,
};
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::watch,
    task::{JoinHandle, JoinSet},
    time::{Instant, Interval},
};
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

use crate::{
    Error,
    config::Settings,
    executor::{Completed, Executor, Stop, deadline},
    hub::Hub,
    now_ms, read_token,
    storage::{self, LockedState, Store},
};

use link::{End, Link};
use pending::PendingAckMap;

const RECEIPT_WINDOW: usize = 3;
const ACK_TIMEOUT: Duration = Duration::from_secs(30);
const INITIAL_BACKOFF: Duration = Duration::from_millis(250);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const SHUTDOWN_FLUSH: Duration = Duration::from_millis(1500);

pub(crate) async fn serve(settings: Settings) -> Result<(), Error> {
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
    let state = LockedState::acquire(&settings.state_dir, false)?;
    let identity = storage::inspect(&state, settings.max_page_count)?;
    let (credential_id, token) = read_token::<NodeId>(Some(&state.token()))?;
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
    )?;
    drop(token);
    let concurrency = settings.max_concurrent as usize;
    let max_pages = settings.max_page_count;
    let conn = storage::open_validated_writer(&state, max_pages)?;
    let executor = Executor::new(settings, state.path())?;
    let store = Store::start(conn)?;
    let outcome = if let Err(error) = store.call(|conn| storage::recovered_count(conn)).await {
        Err(error)
    } else {
        Runtime::new(&store, executor, concurrency)
            .run(&hub, control)
            .await
    };
    let checkpoint = store.close().await;
    drop(state);
    drop(signals);
    outcome.and(checkpoint)
}

struct SignalTask(JoinHandle<()>);

impl Drop for SignalTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Runtime<'a> {
    store: &'a Store,
    executor: Executor,
    concurrency: usize,
    pending_limit: usize,
    active: HashMap<ExecutionId, Active>,
    pending: PendingAckMap,
    jobs: JoinSet<Completed>,
    gc: Interval,
}

struct Active {
    started_at_ms: i64,
    stop: watch::Sender<Stop>,
}

enum SessionEnd {
    Shutdown,
    Revoked,
    Reconnect,
}

impl From<End> for SessionEnd {
    fn from(end: End) -> Self {
        match end {
            End::Reconnect => Self::Reconnect,
            End::Revoked => Self::Revoked,
        }
    }
}

impl<'a> Runtime<'a> {
    fn new(store: &'a Store, executor: Executor, concurrency: usize) -> Self {
        let period = Duration::from_secs(60);
        let mut gc = tokio::time::interval_at(Instant::now() + period, period);
        gc.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        Self {
            store,
            executor,
            concurrency,
            pending_limit: (concurrency * 4).clamp(256, 2048),
            active: HashMap::new(),
            pending: PendingAckMap::default(),
            jobs: JoinSet::new(),
            gc,
        }
    }

    async fn run(mut self, hub: &Hub, control: watch::Sender<Stop>) -> Result<(), Error> {
        let mut stop = control.subscribe();
        let mut backoff = INITIAL_BACKOFF;
        loop {
            let connected = self.while_offline(hub.connect(), &mut stop).await;
            let mut link = match connected {
                None => return self.stop_offline(&control).await,
                Some(Err(Error::Revoked)) => return self.revoke(&control).await,
                Some(Err(error)) => {
                    diagnostic!("Node bridge connection: {error}");
                    if self.backoff(backoff, &mut stop).await {
                        return self.stop_offline(&control).await;
                    }
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                    continue;
                }
                Some(Ok(socket)) => {
                    Link::start(socket, (self.concurrency * 2).max(16) + 8, control.clone())
                }
            };
            let connected_at = Instant::now();
            let mut epoch = None;
            let mut window = Window::default();
            // A terminal shutdown can interrupt any awaited database reply.
            // Once queued, a storage operation owns its metadata and can finish
            // independently while executor cleanup and the WS flush proceed.
            let status = tokio::select! {
                biased;
                status = control_end(&mut stop) => status,
                status = self.connected(hub, &mut link, &control, &mut epoch, &mut window) => status,
            };
            match status {
                SessionEnd::Shutdown => {
                    return self
                        .shutdown(epoch.map(|epoch| (link, epoch, window)))
                        .await;
                }
                SessionEnd::Revoked => return self.revoke(&control).await,
                SessionEnd::Reconnect => {
                    drop(link);
                    if connected_at.elapsed() >= ACK_TIMEOUT {
                        backoff = INITIAL_BACKOFF;
                    }
                    if self.backoff(backoff, &mut stop).await {
                        return self.stop_offline(&control).await;
                    }
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                }
            }
        }
    }

    async fn while_offline<T>(
        &mut self,
        op: impl Future<Output = T>,
        stop: &mut watch::Receiver<Stop>,
    ) -> Option<T> {
        if *stop.borrow() != Stop::Running {
            return None;
        }
        tokio::pin!(op);
        loop {
            tokio::select! {
                biased;
                result = &mut op => return Some(result),
                _ = control_end(stop) => return None,
                Some(result) = self.jobs.join_next(), if !self.jobs.is_empty() => self.completed(result),
                _ = self.gc.tick() => self.collect().await,
            }
        }
    }

    async fn backoff(&mut self, backoff: Duration, stop: &mut watch::Receiver<Stop>) -> bool {
        let max = backoff.as_millis() as u64;
        let mut random = [0; 8];
        let delay = if getrandom::fill(&mut random).is_ok() {
            u64::from_ne_bytes(random) % (max + 1)
        } else {
            max
        };
        self.while_offline(tokio::time::sleep(Duration::from_millis(delay)), stop)
            .await
            .is_none()
    }

    async fn connected(
        &mut self,
        hub: &Hub,
        link: &mut Link,
        control: &watch::Sender<Stop>,
        epoch: &mut Option<u64>,
        window: &mut Window,
    ) -> SessionEnd {
        let mut link_end = link.end_signal();
        let first = self.while_offline(tokio::time::timeout(HELLO_TIMEOUT, async {
            tokio::select! {
                biased;
                end = Link::ended(&mut link_end) => Err(end),
                frame = link.inbound.recv() => frame.map(|frame| frame.frame).ok_or(End::Reconnect),
            }
        }), &mut control.subscribe()).await;
        let hello = match first {
            None if link.outcome() == Some(End::Revoked) => return SessionEnd::Revoked,
            None => return SessionEnd::Shutdown,
            Some(Ok(Err(end))) => return end.into(),
            Some(Ok(Ok(frame))) => frame,
            Some(Err(_)) => return SessionEnd::Reconnect,
        };
        let BridgeMessage::HelloAck(hello) = hello.message else {
            return SessionEnd::Reconnect;
        };
        if hello.hub_id != hub.identity().hub_id
            || hello.node_id != hub.identity().node_id
            || hello.session_epoch == 0
        {
            diagnostic!("Bridge HelloAck does not match the enrolled Node identity");
            return SessionEnd::Reconnect;
        }
        let current = hello.session_epoch;
        if let Err(error) = self.expire_pending(now_ms()).await {
            diagnostic!("Node receipt expiry failed: {error}");
            return link.outcome().unwrap_or(End::Reconnect).into();
        }
        // Only this loop mutates active and pending. The jobs can finish
        // independently and will be collected after this snapshot.
        let mut roster = self.executor.roster().clone();
        roster
            .active_execution_ids
            .extend(self.active.keys().copied());
        let recovered = match self.store.call(|conn| storage::recovered_count(conn)).await {
            Ok(count) => count,
            Err(error) => {
                diagnostic!("Node roster read failed: {error}");
                return SessionEnd::Reconnect;
            }
        };
        let snapshot = Snapshot {
            memory: self.pending.ids().collect(),
            recovered_cursor: Some(i64::MIN),
        };
        roster.pending_receipt_count = recovered.saturating_add(self.pending.len() as u32);
        if link
            .send(current, BridgeMessage::RosterSync(roster))
            .is_err()
        {
            return SessionEnd::Reconnect;
        }
        *epoch = Some(current);
        window.snapshot = Some(snapshot);
        self.session(link, control, current, window).await
    }

    async fn session(
        &mut self,
        link: &mut Link,
        control: &watch::Sender<Stop>,
        epoch: u64,
        window: &mut Window,
    ) -> SessionEnd {
        let mut end = link.end_signal();
        loop {
            if let Some(end) = link.outcome() {
                return end.into();
            }
            if let Err(error) = self.pump(link, epoch, window).await {
                diagnostic!("Node receipt delivery failed: {error}");
                return link.outcome().unwrap_or(End::Reconnect).into();
            }
            let until = window.next_deadline();
            tokio::select! {
                biased;
                end = Link::ended(&mut end) => return end.into(),
                _ = ack_timeout(until) => {
                    if let Some((id, _)) = until {
                        diagnostic!("Node ReceiptAck timed out for execution {id}");
                    }
                    return SessionEnd::Reconnect;
                }
                received = link.inbound.recv() => {
                    let Some(received) = received else { return link.outcome().unwrap_or(End::Reconnect).into() };
                    if received.frame.epoch != epoch {
                        link.close(link::EPOCH_MISMATCH).await;
                        return SessionEnd::Reconnect;
                    }
                    if let Err(error) = self.handle(link, epoch, window, received.frame.message, control).await {
                        diagnostic!("Node bridge input could not be applied: {error}");
                        return link.outcome().unwrap_or(End::Reconnect).into();
                    }
                }
                Some(result) = self.jobs.join_next(), if !self.jobs.is_empty() => self.completed(result),
                _ = self.gc.tick() => self.collect().await,
            }
        }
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
                self.execute(link, epoch, request, control).await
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
    ) -> Result<(), Error> {
        let id = request.execution_id;
        if let Some(active) = self.active.get(&id) {
            return ack_execute(link, epoch, id, active.started_at_ms);
        }
        if self.pending.get(id).is_some() {
            return Ok(());
        }
        match self
            .store
            .call(move |conn| storage::contains(conn, id))
            .await
        {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(_) => return self.reject(id, error_codes::NODE_STORAGE_ERROR),
        }
        if *control.borrow() != Stop::Running || link.outcome().is_some() {
            return Ok(());
        }
        if let Err(code) = self.executor.validate(&request) {
            return self.reject(id, code);
        }
        if self.active.len() >= self.concurrency
            || self.active.len() + self.pending.durable_len() >= self.pending_limit
        {
            return self.reject(id, error_codes::NODE_BUSY);
        }
        match self
            .store
            .call(|conn| storage::has_receipt_capacity(conn))
            .await
        {
            Ok(true) => {}
            Ok(false) => return self.reject(id, error_codes::NODE_STORAGE_PRESSURE),
            Err(_) => return self.reject(id, error_codes::NODE_STORAGE_ERROR),
        }
        let prepared = match self.executor.prepare(request) {
            Ok(prepared) => prepared,
            Err(code) => return self.reject(id, code),
        };
        let started_at_ms = now_ms();
        if self
            .store
            .call(move |conn| storage::insert_running(conn, id, started_at_ms))
            .await
            .is_err()
        {
            return self.reject(id, error_codes::NODE_STORAGE_ERROR);
        }
        if let Err(error) = ack_execute(link, epoch, id, started_at_ms) {
            self.pending.insert(
                Completed::failure(id, error_codes::NODE_WS_BACKPRESSURE, false),
                true,
                started_at_ms.saturating_add(storage::UNACKED_TTL_MS),
            );
            return Err(error);
        }
        let (stop, receiver) = watch::channel(Stop::Running);
        self.active.insert(
            id,
            Active {
                started_at_ms,
                stop,
            },
        );
        self.jobs.spawn(prepared.run(receiver, control.subscribe()));
        Ok(())
    }

    fn reject(&mut self, id: ExecutionId, code: &str) -> Result<(), Error> {
        if self.pending.insert(
            Completed::failure(id, code, false),
            false,
            now_ms().saturating_add(storage::UNACKED_TTL_MS),
        ) {
            Ok(())
        } else {
            Err(Error::Invalid("Node volatile receipts exceeded the limit"))
        }
    }

    fn completed(&mut self, result: Result<Completed, tokio::task::JoinError>) {
        match result {
            Ok(result) => {
                let id = result.metadata.execution_id;
                if let Some(active) = self.active.remove(&id) {
                    self.pending.insert(
                        result,
                        true,
                        active.started_at_ms.saturating_add(storage::UNACKED_TTL_MS),
                    );
                }
            }
            Err(error) => diagnostic!("Node action task stopped: {error}"),
        }
    }

    async fn collect(&mut self) {
        if let Err(error) = self.expire_pending(now_ms()).await {
            diagnostic!("Node receipt expiry failed: {error}");
        }
        if let Err(error) = self.store.call(|conn| storage::collect(conn)).await {
            diagnostic!("Node receipt GC failed: {error}");
        }
    }

    async fn expire_pending(&mut self, now: i64) -> Result<(), Error> {
        let expired = self.pending.expired(now);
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

    fn stage_acks(&mut self, window: &mut Window, ack: ReceiptAckPayload) {
        for id in ack.execution_ids {
            let Some(sent) = window.in_flight.remove(&id) else {
                continue;
            };
            if sent.durable {
                window.acknowledged.insert(id, sent.metadata);
            } else {
                self.pending.remove(id);
            }
        }
    }

    async fn persist_acks(&mut self, window: &mut Window) -> Result<(), Error> {
        if window.acknowledged.is_empty() {
            return Ok(());
        }
        let receipts: Vec<_> = window.acknowledged.values().cloned().collect();
        self.store
            .call(move |conn| storage::acknowledge(conn, &receipts))
            .await?;
        for (id, _) in window.acknowledged.drain() {
            self.pending.remove(id);
        }
        Ok(())
    }

    async fn pump(&self, link: &Link, epoch: u64, window: &mut Window) -> Result<(), Error> {
        while window.in_flight.len() < RECEIPT_WINDOW {
            if let Some(snapshot) = window.snapshot.as_mut() {
                if let Some(id) = snapshot.memory.pop_front() {
                    if let Some(receipt) = self.pending.get(id) {
                        window.push(link, epoch, &receipt.result, receipt.durable)?;
                    }
                    continue;
                }
                if let Some(cursor) = snapshot.recovered_cursor {
                    if let Some((row, receipt)) = self
                        .store
                        .call(move |conn| storage::recovered_after(conn, cursor))
                        .await?
                    {
                        snapshot.recovered_cursor = Some(row);
                        window.push(link, epoch, &Completed::from_metadata(receipt), true)?;
                    } else {
                        snapshot.recovered_cursor = None;
                    }
                    continue;
                }
                if !window.in_flight.is_empty() {
                    break;
                }
                link.send(epoch, BridgeMessage::SyncComplete(SyncCompletePayload {}))?;
                window.snapshot = None;
                continue;
            }
            let next = self.pending.ids().find(|id| {
                !window.in_flight.contains_key(id) && !window.acknowledged.contains_key(id)
            });
            let Some(receipt) = next.and_then(|id| self.pending.get(id)) else {
                break;
            };
            window.push(link, epoch, &receipt.result, receipt.durable)?;
        }
        Ok(())
    }

    async fn stop_offline(self, control: &watch::Sender<Stop>) -> Result<(), Error> {
        let state = *control.borrow();
        if state == Stop::Revoked {
            self.revoke(control).await
        } else {
            self.shutdown(None).await
        }
    }

    async fn revoke(mut self, control: &watch::Sender<Stop>) -> Result<(), Error> {
        control.send_replace(Stop::Revoked);
        while self.jobs.join_next().await.is_some() {}
        Err(Error::Revoked)
    }

    async fn shutdown(mut self, connection: Option<(Link, u64, Window)>) -> Result<(), Error> {
        for (&id, active) in &self.active {
            self.pending.insert(
                Completed::new(
                    id,
                    TerminalExecutionState::Unknown,
                    true,
                    Some(error_codes::NODE_SHUTTING_DOWN),
                ),
                true,
                active.started_at_ms.saturating_add(storage::UNACKED_TTL_MS),
            );
        }
        let mut jobs = std::mem::take(&mut self.jobs);
        let (outcome, ()) = tokio::join!(
            async {
                if let Some((link, epoch, window)) = connection {
                    self.finish_connection(link, epoch, window).await
                } else {
                    Ok(())
                }
            },
            async {
                // The executor owns its process group and temporary files
                // until cleanup finishes, while the socket flushes in parallel.
                while jobs.join_next().await.is_some() {}
            },
        );
        outcome
    }

    async fn finish_connection(
        &mut self,
        mut link: Link,
        epoch: u64,
        mut window: Window,
    ) -> Result<(), Error> {
        // Recovered receipts still on disk can be replayed on the next start.
        // The shutdown window sends the in-memory receipts independently of SQLite.
        window.snapshot = None;
        let mut end = link.end_signal();
        let flushed = tokio::select! {
            biased;
            _ = Link::ended(&mut end) => None,
            result = tokio::time::timeout(SHUTDOWN_FLUSH, self.flush(&mut link, epoch, &mut window)) => Some(result),
        };
        if let Some(Ok(Err(error))) = flushed {
            diagnostic!("Node shutdown receipt flush stopped: {error}");
        }
        if link.outcome().is_none() {
            link.close(CloseCode::Away).await;
        }
        let outcome = link.outcome();
        drop(link);
        if let Err(error) = self.persist_acks(&mut window).await {
            diagnostic!("Node shutdown receipt metadata could not be saved: {error}");
        }
        if outcome == Some(End::Revoked) {
            return Err(Error::Revoked);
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
            self.pump(link, epoch, window).await?;
            if window.in_flight.is_empty() {
                return Ok(());
            }
            let Some(received) = link.inbound.recv().await else {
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

async fn control_end(stop: &mut watch::Receiver<Stop>) -> SessionEnd {
    let state = stop.wait_for(|state| *state != Stop::Running).await;
    if state.is_ok_and(|state| *state == Stop::Revoked) {
        SessionEnd::Revoked
    } else {
        SessionEnd::Shutdown
    }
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

struct Snapshot {
    memory: VecDeque<ExecutionId>,
    recovered_cursor: Option<i64>,
}

struct Flight {
    durable: bool,
    metadata: ExecuteResPayload,
    sent_at: MonoInstant,
}

#[derive(Default)]
struct Window {
    snapshot: Option<Snapshot>,
    in_flight: HashMap<ExecutionId, Flight>,
    // The Hub returned wire credit. Durable results remain replayable until SQLite commits.
    acknowledged: HashMap<ExecutionId, ExecuteResPayload>,
}

impl Window {
    fn push(
        &mut self,
        link: &Link,
        epoch: u64,
        result: &Completed,
        durable: bool,
    ) -> Result<(), Error> {
        let sent_at = MonotonicClock::now()?;
        link.send(epoch, BridgeMessage::ExecuteRes(result.payload()))?;
        self.in_flight.insert(
            result.metadata.execution_id,
            Flight {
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
