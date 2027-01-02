use std::{
    convert::Infallible,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use axum::extract::ws::{CloseFrame, Message, Utf8Bytes, WebSocket};
use bytes::Bytes;
use efferian_protocol::{
    ActorId, BRIDGE_CLOSE_EPOCH_MISMATCH, BRIDGE_CLOSE_HISTORY_CHANGED,
    BRIDGE_CLOSE_INCOMPATIBLE_PROTOCOL, BRIDGE_CLOSE_NODE_REVOKED, BRIDGE_CLOSE_SUPERSEDED,
    BridgeCodecError, BridgeEnvelope, BridgeMessage, BridgeReceiver, CancelReqPayload, Event,
    ExecuteAckPayload, ExecuteResPayload, HelloAckPayload, HistoryId, HubMode,
    MAX_NODE_CONCURRENT_EXECUTIONS, NodeId, RosterSyncPayload, ZeroizingBytes, decode_bridge_frame,
    encode_bridge_frame,
};
use futures_util::{
    Sink, SinkExt, StreamExt,
    future::{AbortHandle, Abortable},
    stream::SplitStream,
};
use rusqlite::{OptionalExtension, params};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch},
    time::Instant,
};

use super::{
    CLOSE_AWAY, CLOSE_OVERLOAD, DATA_SLOTS_PER_EXECUTION, HANDSHAKE_TIMEOUT, HandshakeGuard,
    HandshakeSlot, Outgoing, ReadyNode, ReceiptInFlight, Session, SessionGuard, SessionIo, Shared,
    SocketGuard, SocketTask, signal_close,
};
use crate::{
    execution::results::{NodeReceiptError, apply_node_result},
    storage::{WriteError, WriteTxError},
    vault::auth::{CredentialError, VerifiedCredential, recheck_node},
};

const CLOSE_PROTOCOL: u16 = 1002;
const CLOSE_INTERNAL: u16 = 1011;
const PING_INTERVAL: Duration = Duration::from_secs(15);
const PONG_TIMEOUT: Duration = Duration::from_secs(10);
const SEND_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) async fn upgraded(
    shared: Arc<Shared>,
    credential: VerifiedCredential<NodeId>,
    mut socket: WebSocket,
    permit: OwnedSemaphorePermit,
) {
    let (close, stop) = watch::channel(None);
    let (abort, registration) = AbortHandle::new_pair();
    let id = {
        let mut registry = shared.registry();
        if registry.shutting_down {
            None
        } else {
            let id = registry.next_socket;
            registry.next_socket = id.wrapping_add(1);
            registry.sockets.insert(
                id,
                SocketTask {
                    abort,
                    close: close.clone(),
                },
            );
            Some(id)
        }
    };
    let Some(id) = id else {
        close_socket(&mut socket, CLOSE_AWAY).await;
        return;
    };
    let _guard = SocketGuard {
        shared: Arc::clone(&shared),
        id,
    };
    let _ = Abortable::new(
        run_socket(shared, credential, socket, permit, close, stop),
        registration,
    )
    .await;
}

async fn run_socket(
    shared: Arc<Shared>,
    credential: VerifiedCredential<NodeId>,
    mut socket: WebSocket,
    permit: OwnedSemaphorePermit,
    close: watch::Sender<Option<u16>>,
    mut stop: watch::Receiver<Option<u16>>,
) {
    let node_id = credential.id();
    // A reconnect may inherit a full roster from a Hub with a larger cap.
    // Reserve room for its cancellation replay before advertising Ready.
    let replay_slots = 2 * MAX_NODE_CONCURRENT_EXECUTIONS as usize;
    let data_slots = shared.hub_cap * DATA_SLOTS_PER_EXECUTION;
    let (outgoing, outbox) = mpsc::channel(data_slots + replay_slots + 64);
    let io = SessionIo {
        outgoing,
        close,
        data_budget: Arc::new(Semaphore::new(0)),
        data_slots: Arc::new(Semaphore::new(0)),
    };
    let slot = Arc::new(HandshakeSlot {
        _permit: permit,
        aborted: Default::default(),
        registered_epoch: Default::default(),
    });
    let mut handshake = HandshakeGuard {
        shared: Arc::clone(&shared),
        node_id,
        slot: Arc::clone(&slot),
        armed: true,
    };
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let epoch = tokio::select! {
        biased;
        code = stopped(&mut stop) => Err(code),
        code = before_hello(&mut socket) => Err(code),
        epoch = tokio::time::timeout_at(deadline, register(&shared, credential, slot, io.clone())) => {
            epoch.unwrap_or(Err(CLOSE_OVERLOAD))
        }
    };
    let epoch = match epoch {
        Ok(epoch) => epoch,
        Err(code) => {
            let disconnected_epoch = handshake.abort();
            drop(outbox);
            close_socket(&mut socket, code).await;
            drop(socket);
            if let Some(epoch) = disconnected_epoch {
                disconnect(&shared, node_id, epoch, None).await;
            }
            drop(handshake);
            return;
        }
    };
    let guard = SessionGuard {
        shared: Arc::clone(&shared),
        node_id,
        epoch,
    };
    handshake.armed = false;
    let roster = tokio::select! {
        biased;
        code = stopped(&mut stop) => Err(code),
        roster = tokio::time::timeout_at(deadline, first_roster(&shared, node_id, epoch, &mut socket)) => {
            roster.unwrap_or(Err(CLOSE_OVERLOAD))
        }
    };
    drop(handshake);
    match roster {
        Ok(roster) => {
            let effective_cap = shared
                .hub_cap
                .min(roster.max_concurrent_executions as usize);
            io.data_budget
                .add_permits((effective_cap * 256).clamp(4096, 32768));
            io.data_slots
                .add_permits(effective_cap * DATA_SLOTS_PER_EXECUTION);
            let session = ActiveSession {
                shared: &shared,
                node_id,
                epoch,
                io,
                effective_cap,
            };
            session.serve(socket, stop, outbox, roster).await;
        }
        Err(code) => {
            drop(outbox);
            close_socket(&mut socket, code).await;
            drop(socket);
        }
    }

    let disconnected = {
        let mut registry = shared.registry();
        let removed = registry.unregister(node_id, epoch);
        removed && !registry.shutting_down
    };
    drop(guard);
    if disconnected {
        disconnect(&shared, node_id, epoch, Some(&shared.disconnect_slots)).await;
    }
}

async fn stopped(rx: &mut watch::Receiver<Option<u16>>) -> u16 {
    rx.wait_for(Option::is_some)
        .await
        .ok()
        .and_then(|item| *item)
        .unwrap_or(CLOSE_AWAY)
}

async fn before_hello(socket: &mut WebSocket) -> u16 {
    loop {
        match socket.next().await {
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            Some(Ok(Message::Text(_) | Message::Binary(_))) => return CLOSE_PROTOCOL,
            _ => return CLOSE_AWAY,
        }
    }
}

async fn register(
    shared: &Arc<Shared>,
    credential: VerifiedCredential<NodeId>,
    slot: Arc<HandshakeSlot>,
    io: SessionIo,
) -> Result<u64, u16> {
    let node_id = credential.id();
    let state = Arc::clone(shared);
    let rt = tokio::runtime::Handle::current();
    let result = shared.storage.execute_work(0, move |tx| {
        if tx.hub_mode != HubMode::Live {
            return Err(WriteTxError::Domain(CredentialError::HistoryChanged));
        }
        recheck_node(tx.conn(), &credential).map_err(|error| match error {
            CredentialError::Storage(error) => error.into(),
            error => WriteTxError::Domain(error),
        })?;
        {
            let registry = state.registry();
            if !registry.allows_registration(node_id) || slot.aborted.load(Ordering::Relaxed) {
                return Ok(None);
            }
        }
        let epoch: i64 = tx.conn().query_row(
            "SELECT n.session_epoch FROM nodes n JOIN hub_meta h ON h.id=1
             WHERE n.node_id=?1 AND n.history_id=?2 AND h.history_id=?2
               AND h.hub_id=?3 AND h.mode='live'",
            params![node_id.to_string(), tx.history_id.to_string(), tx.hub_id.to_string()],
            |row| row.get(0),
        ).optional()?.ok_or(WriteTxError::Domain(CredentialError::HistoryChanged))?;
        let has_active: bool = tx.conn().query_row(
            "SELECT EXISTS(
                SELECT 1 FROM executions
                WHERE node_id=?1 AND state IN ('accepted','running') AND origin_history_id=?2
            )",
            params![node_id.to_string(), tx.history_id.to_string()],
            |row| row.get(0),
        )?;
        if has_active {
            tx.check_active_node_reconnect_pressure()?;
        } else {
            tx.check_hard_storage_pressure()?;
        }
        let epoch = epoch.checked_add(1).filter(|&epoch| epoch > 0)
            .ok_or(WriteTxError::InvalidDatabase("node session epoch overflow"))?;
        let epoch = epoch as u64;
        // Keep the handshake permit with the savepoint through rollback.
        let writer_slot = Arc::clone(&slot);
        tx.on_commit(move || {
            let mut registry = state.registry();
            registry.close_through(node_id, epoch - 1, BRIDGE_CLOSE_SUPERSEDED);
            if !registry.shutting_down && !registry.nodes.contains_key(&node_id) {
                if registry.allows_registration(node_id)
                    && !writer_slot.aborted.load(Ordering::Relaxed)
                {
                    registry.nodes.insert(
                        node_id,
                        Session {
                            epoch,
                            enqueued: 0,
                            socket: io,
                            ready: None,
                        },
                    );
                    writer_slot.registered_epoch.store(epoch, Ordering::Relaxed);
                } else {
                    let shared = Arc::clone(&state);
                    rt.spawn(async move {
                        disconnect(&shared, node_id, epoch, None).await;
                        drop(writer_slot);
                    });
                }
            }
        });
        tx.conn().execute(
            "UPDATE nodes SET session_epoch=?1,last_connected_at_ms=?2,updated_at_ms=?2 WHERE node_id=?3",
            params![epoch, tx.now_ms(), node_id.to_string()],
        )?;
        tx.append_event(ActorId::Node(node_id), Event::NodeConnected(node_id))?;
        // The writer owns the result until the entire batch has settled, even
        // when this future is cancelled with a registration already in flight.
        Ok::<_, WriteTxError<CredentialError>>(Some((epoch, slot)))
    }).await;

    match result {
        Ok(Some((epoch, slot))) if slot.registered_epoch.load(Ordering::Relaxed) == epoch => {
            Ok(epoch)
        }
        Ok(None) if !shared.stopping() => Err(CLOSE_OVERLOAD),
        Ok(_) => Err(CLOSE_AWAY),
        Err(WriteError::Domain(CredentialError::HistoryChanged)) => {
            Err(BRIDGE_CLOSE_HISTORY_CHANGED)
        }
        Err(WriteError::Domain(_)) => Err(BRIDGE_CLOSE_NODE_REVOKED),
        Err(WriteError::Storage(crate::storage::StorageError::ShuttingDown)) => Err(CLOSE_AWAY),
        Err(_) => Err(CLOSE_OVERLOAD),
    }
}

async fn disconnect(
    shared: &Arc<Shared>,
    node_id: NodeId,
    epoch: u64,
    retry_budget: Option<&Semaphore>,
) {
    let mut retry_permit = None;
    loop {
        if shared.stopping()
            || shared
                .registry()
                .nodes
                .get(&node_id)
                .is_some_and(|session| session.epoch > epoch)
        {
            return;
        }
        let state = Arc::clone(shared);
        let result = shared
            .storage
            .execute_work(0, move |tx| {
                if state.stopping() {
                    return Ok(());
                }
                let changed = tx.conn().execute(
                    "UPDATE nodes SET last_disconnected_at_ms=?1,updated_at_ms=?1
                 WHERE node_id=?2 AND session_epoch=?3 AND history_id=?4 AND revoked_at_ms IS NULL",
                    params![
                        tx.now_ms(),
                        node_id.to_string(),
                        epoch,
                        tx.history_id.to_string()
                    ],
                )?;
                if changed == 1 {
                    tx.append_event(ActorId::Node(node_id), Event::NodeDisconnected(node_id))?;
                }
                Ok::<_, WriteTxError<Infallible>>(())
            })
            .await;
        match result {
            Ok(()) => return,
            Err(WriteError::Storage(crate::storage::StorageError::Overloaded))
                if !shared.stopping() =>
            {
                if retry_permit.is_none()
                    && let Some(budget) = retry_budget
                {
                    match budget.try_acquire() {
                        Ok(permit) => retry_permit = Some(permit),
                        Err(_) => {
                            tracing::warn!(
                                %node_id,
                                epoch,
                                "Dropping overloaded Node disconnect retry because disconnect budget is full"
                            );
                            return;
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(error) => {
                tracing::warn!(%node_id, %error, "Could not record Node disconnection");
                return;
            }
        }
    }
}

const OFFLOAD_DECODE_BYTES: usize = 64 * 1024;

async fn first_roster(
    shared: &Arc<Shared>,
    node_id: NodeId,
    epoch: u64,
    socket: &mut WebSocket,
) -> Result<RosterSyncPayload, u16> {
    let history_id = *shared.storage.history_id();
    let frame = encode_bridge_frame(&BridgeEnvelope {
        epoch,
        message: BridgeMessage::HelloAck(HelloAckPayload {
            hub_id: *shared.storage.hub_id(),
            history_id,
            node_id,
            session_epoch: epoch,
        }),
    })
    .map_err(|_| CLOSE_INTERNAL)?;
    socket
        .send(text_frame(frame)?)
        .await
        .map_err(|_| CLOSE_AWAY)?;
    loop {
        match socket.next().await {
            Some(Ok(message @ (Message::Text(_) | Message::Binary(_)))) => {
                return match decode_message(shared, message, epoch, history_id).await? {
                    BridgeMessage::RosterSync(roster) => Ok(roster),
                    _ => Err(CLOSE_PROTOCOL),
                };
            }
            Some(Ok(Message::Ping(_))) => socket.flush().await.map_err(|_| CLOSE_AWAY)?,
            Some(Ok(Message::Pong(_))) => {}
            _ => return Err(CLOSE_AWAY),
        }
    }
}

async fn decode_message(
    shared: &Arc<Shared>,
    message: Message,
    epoch: u64,
    history_id: HistoryId,
) -> Result<BridgeMessage, u16> {
    let payload: Bytes = match message {
        Message::Text(text) => text.into(),
        Message::Binary(data) => data,
        _ => return Err(CLOSE_PROTOCOL),
    };
    if payload.len() >= OFFLOAD_DECODE_BYTES {
        let Ok(cpu) = Arc::clone(&shared.cpu_offload).acquire_owned().await else {
            return Err(CLOSE_INTERNAL);
        };
        tokio::task::spawn_blocking(move || {
            let _cpu = cpu;
            decode(&payload, epoch, history_id)
        })
        .await
        .unwrap_or(Err(CLOSE_INTERNAL))
    } else {
        decode(&payload, epoch, history_id)
    }
}

fn decode(data: &[u8], epoch: u64, history_id: HistoryId) -> Result<BridgeMessage, u16> {
    let frame = decode_bridge_frame(data, BridgeReceiver::Hub).map_err(|error| match error {
        BridgeCodecError::UnsupportedVersion(_) => BRIDGE_CLOSE_INCOMPATIBLE_PROTOCOL,
        _ => CLOSE_PROTOCOL,
    })?;
    // Reconnecting can correct a stale epoch but cannot change the installation history.
    if let BridgeMessage::ExecuteRes(receipt) = &frame.message
        && receipt.request_key.origin_history_id != history_id
    {
        return Err(BRIDGE_CLOSE_HISTORY_CHANGED);
    }
    if frame.epoch != epoch {
        return Err(BRIDGE_CLOSE_EPOCH_MISMATCH);
    }
    Ok(frame.message)
}

fn text_frame(raw: ZeroizingBytes) -> Result<Message, u16> {
    Utf8Bytes::try_from(Bytes::from_owner(raw))
        .map(Message::Text)
        .map_err(|_| CLOSE_INTERNAL)
}

async fn close_socket(socket: &mut (impl Sink<Message> + Unpin), code: u16) {
    let _ = tokio::time::timeout(Duration::from_millis(500), async {
        if socket.send(close_frame(code)).await.is_err() {
            // A received Close already queued the protocol's echo in the sink.
            let _ = socket.flush().await;
        }
    })
    .await;
}

fn close_frame(code: u16) -> Message {
    Message::Close(Some(CloseFrame {
        code,
        reason: Utf8Bytes::default(),
    }))
}

struct ActiveSession<'a> {
    shared: &'a Arc<Shared>,
    node_id: NodeId,
    epoch: u64,
    io: SessionIo,
    effective_cap: usize,
}

enum Inbound {
    Ack(ExecuteAckPayload, OwnedSemaphorePermit),
    Receipt(
        Box<ExecuteResPayload>,
        OwnedSemaphorePermit,
        ReceiptInFlight,
    ),
    SyncComplete(OwnedSemaphorePermit),
}

impl ActiveSession<'_> {
    async fn serve(
        &self,
        socket: WebSocket,
        stop: watch::Receiver<Option<u16>>,
        outbox: mpsc::Receiver<Outgoing>,
        roster: RosterSyncPayload,
    ) {
        let (sink, stream) = socket.split();
        let (seen, heartbeat) = watch::channel(Instant::now());
        let (flush, control) = mpsc::channel(1);
        let ack_cap = (self.effective_cap * 2).max(16);
        let (input, queue) = mpsc::channel(ack_cap + 4);
        let writer = write(sink, outbox, stop, heartbeat, control);
        tokio::pin!(writer);
        let code = tokio::select! {
            biased;
            () = &mut writer => return,
            code = self.read(stream, input, seen, flush, ack_cap) => code,
            code = self.apply(queue, roster) => code,
        };
        signal_close(&self.io.close, code);
        let _ = tokio::time::timeout(Duration::from_millis(500), writer).await;
    }

    async fn read(
        &self,
        mut stream: SplitStream<WebSocket>,
        input: mpsc::Sender<Inbound>,
        seen: watch::Sender<Instant>,
        flush: mpsc::Sender<()>,
        ack_cap: usize,
    ) -> u16 {
        let heavy = Arc::new(Semaphore::new(4));
        let acks = Arc::new(Semaphore::new(ack_cap));
        let history_id = *self.shared.storage.history_id();
        let mut sync_complete = false;
        while let Some(Ok(message)) = stream.next().await {
            let decoded = match message {
                Message::Text(_) | Message::Binary(_) => {
                    decode_message(self.shared, message, self.epoch, history_id).await
                }
                Message::Ping(_) => {
                    let _ = flush.try_send(());
                    seen.send_replace(Instant::now());
                    continue;
                }
                Message::Pong(_) => {
                    seen.send_replace(Instant::now());
                    continue;
                }
                Message::Close(_) => return CLOSE_AWAY,
            };
            let message = match decoded {
                Ok(message) => message,
                Err(code) => return code,
            };
            seen.send_replace(Instant::now());
            let input_frame = match message {
                BridgeMessage::ExecuteAck(ack) if sync_complete => {
                    let Ok(slot) = Arc::clone(&acks).try_acquire_owned() else {
                        return CLOSE_OVERLOAD;
                    };
                    Inbound::Ack(ack, slot)
                }
                BridgeMessage::ExecuteRes(receipt) => {
                    let receipt = Box::new(receipt);
                    let Ok(slot) = Arc::clone(&heavy).try_acquire_owned() else {
                        return CLOSE_OVERLOAD;
                    };
                    let registry = self.shared.registry();
                    if registry.shutting_down {
                        continue;
                    }
                    let pending = ReceiptInFlight::new(self.shared);
                    Inbound::Receipt(receipt, slot, pending)
                }
                BridgeMessage::SyncComplete(_) if !sync_complete => {
                    let Ok(slot) = Arc::clone(&heavy).try_acquire_owned() else {
                        return CLOSE_OVERLOAD;
                    };
                    sync_complete = true;
                    Inbound::SyncComplete(slot)
                }
                _ => return CLOSE_PROTOCOL,
            };
            if input.try_send(input_frame).is_err() {
                return CLOSE_OVERLOAD;
            }
        }
        CLOSE_AWAY
    }

    async fn apply(&self, mut messages: mpsc::Receiver<Inbound>, roster: RosterSyncPayload) -> u16 {
        let mut roster = Some(roster);
        while let Some(message) = messages.recv().await {
            match message {
                Inbound::Ack(ack, _slot) => {
                    if self
                        .shared
                        .storage
                        .apply_execute_ack(self.node_id, self.epoch, ack)
                        .await
                        .is_err()
                    {
                        return CLOSE_OVERLOAD;
                    }
                }
                Inbound::Receipt(receipt, slot, pending) => {
                    let payload = *receipt;
                    let id = payload.execution_id;
                    let result = apply_node_result(
                        &self.shared.storage,
                        &self.shared.vault,
                        &self.shared.cpu_offload,
                        self.node_id,
                        self.epoch,
                        payload,
                    )
                    .await;
                    drop(slot);
                    match result {
                        Ok(()) => {
                            if self
                                .shared
                                .registry()
                                .acknowledge(self.node_id, self.epoch, id, pending)
                                .is_err()
                            {
                                return CLOSE_OVERLOAD;
                            }
                        }
                        Err(NodeReceiptError::NotOwnedOrNotFound) => {
                            tracing::warn!(
                                node_id = %self.node_id,
                                execution_id = %id,
                                "Node receipt for unowned or missing execution"
                            );
                        }
                        Err(NodeReceiptError::HistoryChanged) => {
                            return BRIDGE_CLOSE_HISTORY_CHANGED;
                        }
                        Err(NodeReceiptError::InvalidPayload) => return CLOSE_PROTOCOL,
                        Err(NodeReceiptError::Unavailable) => return CLOSE_OVERLOAD,
                    }
                }
                Inbound::SyncComplete(_slot) => {
                    let Some(roster) = roster.take() else {
                        return CLOSE_PROTOCOL;
                    };
                    if self.reconcile(roster).await.is_err() {
                        return CLOSE_OVERLOAD;
                    }
                }
            }
        }
        CLOSE_AWAY
    }

    async fn reconcile(&self, roster: RosterSyncPayload) -> Result<(), WriteError<Infallible>> {
        let bytes = std::mem::size_of::<RosterSyncPayload>()
            + roster
                .allowed_cwd_roots
                .iter()
                .map(String::len)
                .sum::<usize>()
            + roster.active_execution_ids.len()
                * std::mem::size_of::<efferian_protocol::ExecutionId>();
        let shared = Arc::clone(self.shared);
        let node_id = self.node_id;
        let epoch = self.epoch;
        let effective_cap = self.effective_cap;
        self.shared
            .storage
            .execute_work(bytes, move |tx| {
                if shared.stopping() {
                    return Ok(());
                }
                let Some(cancels) = tx.reconcile_node(node_id, epoch, effective_cap, roster)?
                else {
                    return Ok(());
                };
                tx.on_commit(move || {
                    let mut registry = shared.registry();
                    if registry.shutting_down {
                        return;
                    }
                    if !registry.allows_registration(node_id) {
                        registry.close_through(node_id, epoch, CLOSE_OVERLOAD);
                        return;
                    }
                    let Some(session) = registry
                        .nodes
                        .get_mut(&node_id)
                        .filter(|entry| entry.epoch == epoch)
                    else {
                        return;
                    };
                    for execution_id in cancels {
                        let message = BridgeMessage::CancelReq(CancelReqPayload { execution_id });
                        if session.socket.enqueue(epoch, message, None).is_err() {
                            signal_close(&session.socket.close, CLOSE_OVERLOAD);
                            return;
                        }
                    }
                    session.ready = Some(ReadyNode {
                        epoch,
                        max_concurrent_executions: effective_cap,
                    });
                });
                Ok(())
            })
            .await
    }
}

async fn write(
    mut sink: impl Sink<Message> + Unpin,
    mut outbox: mpsc::Receiver<Outgoing>,
    mut stop: watch::Receiver<Option<u16>>,
    heartbeat: watch::Receiver<Instant>,
    mut control: mpsc::Receiver<()>,
) {
    let mut next_ping = Instant::now() + PING_INTERVAL;
    let mut ping_sent = None;
    let code = loop {
        let when = ping_sent.map_or(next_ping, |sent| sent + PONG_TIMEOUT);
        let send = tokio::select! {
            biased;
            code = stopped(&mut stop) => break code,
            Some(()) = control.recv() => {
                if !matches!(tokio::time::timeout(SEND_TIMEOUT, sink.flush()).await, Ok(Ok(()))) {
                    break CLOSE_AWAY;
                }
                continue;
            }
            () = tokio::time::sleep_until(when) => {
                let now = Instant::now();
                if let Some(sent) = ping_sent.take() {
                    if *heartbeat.borrow() < sent { break CLOSE_AWAY; }
                    continue;
                }
                ping_sent = Some(now);
                next_ping = now + PING_INTERVAL;
                (Message::Ping(Bytes::new()), None)
            }
            outgoing = outbox.recv() => {
                let Some(mut outgoing) = outgoing else { break CLOSE_AWAY; };
                let Ok(frame) = text_frame(std::mem::take(&mut outgoing.frame)) else { break CLOSE_INTERNAL };
                (frame, Some(outgoing))
            }
        };
        if !matches!(
            tokio::time::timeout(SEND_TIMEOUT, sink.send(send.0)).await,
            Ok(Ok(()))
        ) {
            break CLOSE_AWAY;
        }
        drop(send.1);
    };
    drop(outbox);
    close_socket(&mut sink, code).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{poll, sink};

    #[tokio::test(start_paused = true)]
    async fn stalled_writer_ends_admission_before_awaiting_the_close_frame() {
        let sink = Box::pin(sink::unfold((), |(), _: Message| {
            std::future::pending::<Result<(), Infallible>>()
        }));
        let (outgoing, outbox) = mpsc::channel(1);
        let (close, stop) = watch::channel(None);
        let io = SessionIo {
            outgoing,
            close,
            data_budget: Arc::new(Semaphore::new(1)),
            data_slots: Arc::new(Semaphore::new(1)),
        };
        let (_seen, heartbeat) = watch::channel(Instant::now());
        let (_flush, control) = mpsc::channel(1);
        let writer = write(sink, outbox, stop, heartbeat, control);
        tokio::pin!(writer);
        assert!(poll!(&mut writer).is_pending());
        tokio::time::advance(PING_INTERVAL).await;
        assert!(poll!(&mut writer).is_pending());
        assert!(io.is_open());
        tokio::time::advance(SEND_TIMEOUT).await;
        assert!(poll!(&mut writer).is_pending());
        assert!(!io.is_open());
        assert!(io.outgoing.is_closed());
    }
}
