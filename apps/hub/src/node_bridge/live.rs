mod session;

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::extract::ws::WebSocketUpgrade;
use axum::response::Response;
use efferian_protocol::{
    BridgeEnvelope, BridgeMessage, CancelReqPayload, ExecutionId, HubMode, MAX_BRIDGE_FRAME_BYTES,
    NodeId, ReceiptAckPayload, encode_bridge_frame,
};
use futures_util::future::{AbortHandle, BoxFuture};
use http::StatusCode;
use tokio::{
    sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, watch},
    time::Instant,
};
use zeroize::Zeroizing;

use super::{
    BridgeCloseReason, ExecuteFrame, NodeDispatcher, NodeLiveStatus, NodeSendError, ReadyNode,
};
use crate::{
    http::{ApiError, ApiResult},
    storage::StorageHandle,
    vault::{
        Vault,
        auth::{VerifiedCredential, recheck_node},
    },
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const CLOSE_AWAY: u16 = 1001;
const CLOSE_OVERLOAD: u16 = 1013;
const BUCKET_CAPACITY: usize = 4096;
const RATE_BURST: Duration = Duration::from_secs(4);
const RATE_COST: Duration = Duration::from_secs(1);
const BYTE_UNIT: usize = 1024;

const MAX_BRIDGE_CPU_OFFLOAD: usize = 16;

#[derive(Clone)]
pub(crate) struct LiveNodeBridge {
    shared: Arc<Shared>,
}

struct Shared {
    storage: StorageHandle,
    vault: Arc<Vault>,
    hub_cap: usize,
    handshakes: Arc<Semaphore>,
    cpu_offload: Arc<Semaphore>,
    registry: Mutex<Registry>,
    receipt_count: AtomicUsize,
    activity: Notify,
}

#[derive(Default)]
struct Registry {
    shutting_down: bool,
    nodes: HashMap<NodeId, Session>,
    reconnect: HashMap<NodeId, Instant>,
    sockets: HashMap<u64, SocketTask>,
    next_socket: u64,
}

struct Session {
    epoch: u64,
    socket: SessionIo,
    ready: Option<ReadyNode>,
}

#[derive(Clone)]
struct SessionIo {
    outgoing: mpsc::Sender<Outgoing>,
    close: watch::Sender<Option<u16>>,
    data_budget: Arc<Semaphore>,
    data_slots: Arc<Semaphore>,
}

struct Outgoing {
    frame: Zeroizing<Vec<u8>>,
    _bytes: Option<OwnedSemaphorePermit>,
    _slot: Option<OwnedSemaphorePermit>,
    _receipt: Option<ReceiptInFlight>,
}

struct SocketTask {
    abort: AbortHandle,
    close: watch::Sender<Option<u16>>,
}

struct SocketGuard {
    shared: Arc<Shared>,
    id: u64,
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        self.shared.registry().sockets.remove(&self.id);
        self.shared.activity.notify_one();
    }
}

struct ReceiptInFlight(Arc<Shared>);

impl ReceiptInFlight {
    fn new(shared: &Arc<Shared>) -> Self {
        shared.receipt_count.fetch_add(1, Ordering::Relaxed);
        Self(Arc::clone(shared))
    }
}

impl Drop for ReceiptInFlight {
    fn drop(&mut self) {
        self.0.receipt_count.fetch_sub(1, Ordering::Relaxed);
        self.0.activity.notify_one();
    }
}

#[derive(Default)]
struct HandshakeSlot {
    aborted: AtomicBool,
    registered_epoch: AtomicU64,
}

struct HandshakeGuard {
    shared: Arc<Shared>,
    node_id: NodeId,
    slot: Arc<HandshakeSlot>,
    armed: bool,
}

impl HandshakeGuard {
    /// Atomically abort an in-flight or just-committed registration under the
    /// registry lock. Returns `Some(epoch)` when a committed live session was
    /// removed and the caller must run `disconnect()`, ensuring every
    /// committed `node.connected` pairs with `node.disconnected`.
    fn abort(mut self) -> Option<u64> {
        if !self.armed {
            return None;
        }
        self.armed = false;
        let mut registry = self.shared.registry();
        self.slot.aborted.store(true, Ordering::Relaxed);
        let epoch = self.slot.registered_epoch.load(Ordering::Relaxed);
        if epoch != 0 && registry.unregister(self.node_id, epoch) && !registry.shutting_down {
            Some(epoch)
        } else {
            None
        }
    }
}

impl Drop for HandshakeGuard {
    fn drop(&mut self) {
        if self.armed {
            let mut registry = self.shared.registry();
            self.slot.aborted.store(true, Ordering::Relaxed);
            registry.unregister(
                self.node_id,
                self.slot.registered_epoch.load(Ordering::Relaxed),
            );
        }
    }
}

struct SessionGuard {
    shared: Arc<Shared>,
    node_id: NodeId,
    epoch: u64,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.shared.registry().unregister(self.node_id, self.epoch);
    }
}

impl Registry {
    // Called after the whole writer batch has committed and run its hooks.
    // Receipts may arrive during synchronization or an orderly drain.
    fn acknowledge(
        &self,
        node_id: NodeId,
        epoch: u64,
        execution_id: ExecutionId,
        pending: ReceiptInFlight,
    ) -> Result<(), NodeSendError> {
        let session = self
            .nodes
            .get(&node_id)
            .filter(|entry| entry.epoch == epoch && entry.socket.is_open())
            .ok_or(NodeSendError::Closed)?;
        session.socket.enqueue(
            epoch,
            BridgeMessage::ReceiptAck(ReceiptAckPayload {
                execution_ids: vec![execution_id],
            }),
            Some(pending),
        )
    }

    fn ready(&self, id: NodeId) -> Option<&Session> {
        self.nodes
            .get(&id)
            .filter(|entry| !self.shutting_down && entry.ready.is_some() && entry.socket.is_open())
    }

    fn unregister(&mut self, id: NodeId, epoch: u64) -> bool {
        if self
            .nodes
            .get(&id)
            .is_some_and(|session| session.epoch == epoch)
        {
            self.nodes.remove(&id);
            return true;
        }
        false
    }

    fn close_through(&mut self, id: NodeId, epoch: u64, code: u16) {
        if self
            .nodes
            .get(&id)
            .is_some_and(|session| session.epoch <= epoch)
            && let Some(session) = self.nodes.remove(&id)
        {
            signal_close(&session.socket.close, code);
        }
    }

    fn reconnect(&mut self, node: NodeId, now: Instant) -> bool {
        if !self.reconnect.contains_key(&node) && self.reconnect.len() >= BUCKET_CAPACITY {
            self.reconnect.retain(|_, next| *next > now);
            if self.reconnect.len() >= BUCKET_CAPACITY {
                return false;
            }
        }
        let next = self.reconnect.entry(node).or_insert(now);
        let after = (*next).max(now) + RATE_COST;
        if after > now + RATE_BURST {
            return false;
        }
        *next = after;
        true
    }
}

fn signal_close(sender: &watch::Sender<Option<u16>>, code: u16) {
    sender.send_if_modified(|pending| {
        if pending.is_some() {
            return false;
        }
        *pending = Some(code);
        true
    });
}

impl Shared {
    fn registry(&self) -> MutexGuard<'_, Registry> {
        self.registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn stopping(&self) -> bool {
        self.registry().shutting_down
    }

    async fn wait_until(&self, predicate: impl Fn() -> bool) {
        loop {
            let notification = self.activity.notified();
            if predicate() {
                break;
            }
            notification.await;
        }
    }

    fn force_close(&self) {
        let mut registry = self.registry();
        registry.shutting_down = true;
        registry.nodes.clear();
        for socket in registry.sockets.values() {
            socket.abort.abort();
        }
    }
}

impl LiveNodeBridge {
    pub(crate) fn new(storage: StorageHandle, vault: Arc<Vault>, hub_cap: usize) -> Self {
        Self {
            shared: Arc::new(Shared {
                storage,
                vault,
                hub_cap,
                handshakes: Arc::new(Semaphore::new(128)),
                cpu_offload: Arc::new(Semaphore::new(MAX_BRIDGE_CPU_OFFLOAD)),
                registry: Mutex::new(Registry::default()),
                receipt_count: AtomicUsize::new(0),
                activity: Notify::new(),
            }),
        }
    }

    async fn upgrade(
        &self,
        credential: VerifiedCredential<NodeId>,
        upgrade: WebSocketUpgrade,
    ) -> ApiResult<Response> {
        let node_id = credential.id();
        if self.shared.stopping() {
            return Err(ApiError::overloaded());
        }
        let permit = if let Ok(permit) = Arc::clone(&self.shared.handshakes).try_acquire_owned() {
            permit
        } else {
            let permit = tokio::time::timeout(
                HANDSHAKE_TIMEOUT,
                Arc::clone(&self.shared.handshakes).acquire_owned(),
            )
            .await
            .map_err(|_| ApiError::overloaded())?
            .map_err(|_| ApiError::overloaded())?;
            let check = credential.clone();
            self.shared
                .storage
                .read_auth_snapshot(move |conn| recheck_node(conn, &check))
                .await?;
            permit
        };
        {
            let mut registry = self.shared.registry();
            if registry.shutting_down {
                return Err(ApiError::overloaded());
            }
            if !registry.reconnect(node_id, Instant::now()) {
                return Err(ApiError::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    efferian_protocol::error_codes::OVERLOADED,
                )
                .retryable());
            }
        }
        let shared = Arc::clone(&self.shared);
        Ok(upgrade
            .max_message_size(MAX_BRIDGE_FRAME_BYTES)
            .max_frame_size(MAX_BRIDGE_FRAME_BYTES)
            .on_upgrade(move |socket| session::upgraded(shared, credential, socket, permit)))
    }
}

impl SessionIo {
    fn is_open(&self) -> bool {
        !self.outgoing.is_closed() && self.close.borrow().is_none()
    }

    fn enqueue(
        &self,
        epoch: u64,
        message: BridgeMessage,
        receipt: Option<ReceiptInFlight>,
    ) -> Result<(), NodeSendError> {
        let frame = encode_bridge_frame(&BridgeEnvelope { epoch, message })
            .map_err(|_| NodeSendError::Full)?;
        self.try_send(Outgoing {
            frame,
            _bytes: None,
            _slot: None,
            _receipt: receipt,
        })
    }

    fn enqueue_execute(&self, frame: Zeroizing<Vec<u8>>) -> Result<(), NodeSendError> {
        let slot = Arc::clone(&self.data_slots)
            .try_acquire_owned()
            .map_err(|_| NodeSendError::Full)?;
        let units = frame.capacity().div_ceil(BYTE_UNIT) as u32;
        let bytes = Arc::clone(&self.data_budget)
            .try_acquire_many_owned(units)
            .map_err(|_| NodeSendError::Full)?;
        self.try_send(Outgoing {
            frame,
            _bytes: Some(bytes),
            _slot: Some(slot),
            _receipt: None,
        })
    }

    fn try_send(&self, frame: Outgoing) -> Result<(), NodeSendError> {
        self.outgoing.try_send(frame).map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => NodeSendError::Full,
            mpsc::error::TrySendError::Closed(_) => NodeSendError::Closed,
        })
    }
}

impl NodeDispatcher for LiveNodeBridge {
    fn live_status(&self, node_id: NodeId) -> NodeLiveStatus {
        self.shared
            .registry()
            .nodes
            .get(&node_id)
            .filter(|entry| entry.socket.is_open())
            .map_or(NodeLiveStatus::Offline, |entry| {
                if entry.ready.is_some() {
                    NodeLiveStatus::Ready
                } else {
                    NodeLiveStatus::Syncing
                }
            })
    }

    fn online_nodes_count(&self) -> usize {
        self.shared
            .registry()
            .nodes
            .values()
            .filter(|entry| entry.socket.is_open())
            .count()
    }

    fn close_session(&self, node_id: NodeId, through_epoch: u64, reason: BridgeCloseReason) {
        self.shared
            .registry()
            .close_through(node_id, through_epoch, reason.code());
    }

    fn ready_node(&self, node_id: NodeId) -> Option<ReadyNode> {
        let registry = self.shared.registry();
        registry.ready(node_id)?.ready
    }

    fn try_send_execute(&self, frame: ExecuteFrame) -> Result<(), NodeSendError> {
        if self.shared.storage.hub_mode() != HubMode::Live
            || frame.key.origin_history_id != *self.shared.storage.history_id()
        {
            return Err(NodeSendError::Closed);
        }
        let registry = self.shared.registry();
        if registry.shutting_down {
            return Err(NodeSendError::ShuttingDown);
        }
        let session = registry
            .ready(frame.node_id)
            .filter(|entry| entry.epoch == frame.epoch)
            .ok_or(NodeSendError::Closed)?;
        session.socket.enqueue_execute(frame.bytes)
    }

    fn try_send_cancel(
        &self,
        node_id: NodeId,
        epoch: u64,
        request: CancelReqPayload,
    ) -> Result<(), NodeSendError> {
        let registry = self.shared.registry();
        let session = registry
            .ready(node_id)
            .filter(|entry| entry.epoch == epoch)
            .ok_or(NodeSendError::Closed)?;
        let result = session
            .socket
            .enqueue(epoch, BridgeMessage::CancelReq(request), None);
        if result == Err(NodeSendError::Full) {
            signal_close(&session.socket.close, CLOSE_OVERLOAD);
        }
        result
    }

    fn connect(
        &self,
        credential: VerifiedCredential<NodeId>,
        upgrade: WebSocketUpgrade,
    ) -> BoxFuture<'_, ApiResult<Response>> {
        Box::pin(self.upgrade(credential, upgrade))
    }

    fn begin_shutdown(&self) {
        self.shared.registry().shutting_down = true;
        self.shared.handshakes.close();
    }

    fn shutdown_graceful(&self, writer_healthy: bool) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            struct ForceClose<'a>(&'a Shared);
            impl Drop for ForceClose<'_> {
                fn drop(&mut self) {
                    self.0.force_close();
                }
            }
            self.begin_shutdown();
            let _force_close = ForceClose(&self.shared);
            if writer_healthy {
                let _ = tokio::time::timeout(
                    Duration::from_millis(1200),
                    self.shared
                        .wait_until(|| self.shared.receipt_count.load(Ordering::Relaxed) == 0),
                )
                .await;
            }
            {
                let mut registry = self.shared.registry();
                registry.nodes.clear();
                for socket in registry.sockets.values() {
                    signal_close(&socket.close, CLOSE_AWAY);
                }
            }
            let _ = tokio::time::timeout(
                Duration::from_millis(500),
                self.shared
                    .wait_until(|| self.shared.registry().sockets.is_empty()),
            )
            .await;
        })
    }
}

#[cfg(test)]
mod tests;
