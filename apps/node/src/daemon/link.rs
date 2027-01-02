use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use efferian_protocol::{
    BRIDGE_CLOSE_EPOCH_MISMATCH, BRIDGE_CLOSE_HISTORY_CHANGED, BRIDGE_CLOSE_INCOMPATIBLE_PROTOCOL,
    BRIDGE_CLOSE_NODE_REVOKED, BridgeCodecError, BridgeEnvelope, BridgeMessage, BridgeReceiver,
    ZeroizingBytes, decode_bridge_frame, encode_bridge_frame,
};
use futures_util::{
    SinkExt, StreamExt,
    stream::{SplitSink, SplitStream},
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch},
    task::JoinHandle,
    time::Instant,
};
use tokio_tungstenite::tungstenite::{
    Error as WsError, Message, Utf8Bytes,
    error::ProtocolError,
    protocol::{CloseFrame, frame::coding::CloseCode},
};

use crate::{
    Error,
    executor::{Completed, Stop},
    hub::{Hub, ManagedHub, Socket},
    storage::Identity,
};

const TIMEOUT: Duration = Duration::from_secs(10);
const CLOSE_TIMEOUT: Duration = Duration::from_millis(250);
// Covers both the writer's `CLOSE_TIMEOUT` frame-send window and the reader's
// `CLOSE_TIMEOUT` fatal-close drain window plus scheduling headroom.
const CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_millis(550);
const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const INITIAL_BACKOFF: Duration = Duration::from_millis(250);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const READ_IDLE: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum End {
    Reconnect,
    Revoked,
    HistoryChanged,
    Incompatible,
}

impl End {
    fn from_close(frame: Option<&CloseFrame>) -> Self {
        match frame.map(|frame| u16::from(frame.code)) {
            Some(BRIDGE_CLOSE_NODE_REVOKED) => Self::Revoked,
            Some(BRIDGE_CLOSE_HISTORY_CHANGED) => Self::HistoryChanged,
            Some(BRIDGE_CLOSE_INCOMPATIBLE_PROTOCOL) => Self::Incompatible,
            _ => Self::Reconnect,
        }
    }

    pub fn error(self) -> Option<Error> {
        match self {
            Self::Reconnect => None,
            Self::Revoked => Some(Error::Revoked),
            Self::HistoryChanged => Some(Error::Fatal("Node bridge history changed (4004)")),
            Self::Incompatible => Some(Error::Fatal(
                "incompatible Node bridge handshake or protocol (4005)",
            )),
        }
    }
}

pub(super) fn capacity(concurrency: usize) -> usize {
    (concurrency * 2).max(16) + 8
}

pub(super) struct Connector<'a> {
    hub: &'a Hub,
    capacity: usize,
    // A closing writer can still own its frame while a reconnect begins.
    receipt_slot: Arc<Semaphore>,
    backoff: Duration,
}

impl<'a> Connector<'a> {
    pub fn new(hub: &'a Hub, concurrency: usize) -> Self {
        Self {
            hub,
            capacity: capacity(concurrency),
            receipt_slot: Arc::new(Semaphore::new(1)),
            backoff: Duration::ZERO,
        }
    }

    pub fn reset_backoff(&mut self) {
        self.backoff = INITIAL_BACKOFF;
    }

    async fn attempt(&mut self) -> Result<(Socket, Option<ManagedHub>), Error> {
        if !self.backoff.is_zero() {
            let max = self.backoff.as_millis() as u64;
            let mut random = [0; 8];
            let delay = if getrandom::fill(&mut random).is_ok() {
                u64::from_ne_bytes(random) % (max + 1)
            } else {
                max
            };
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        self.backoff = (self.backoff * 2).clamp(INITIAL_BACKOFF, MAX_BACKOFF);
        self.hub.connect().await
    }

    // Only the reader can admit a HelloAck into the queue. The first call
    // gates opening the database, and retries share the same validation.
    pub async fn next(
        &mut self,
        control: &watch::Sender<Stop>,
    ) -> Result<Option<(Link, u64)>, Error> {
        let mut stop = control.subscribe();
        loop {
            let (socket, managed_hub) = tokio::select! {
                biased;
                _ = super::control_end(&mut stop) => return stopped(control),
                result = self.attempt() => match result {
                    Ok(socket) => socket,
                    Err(error @ (Error::HubConnection | Error::HubStatus(_))) => {
                        diagnostic!("Node bridge connection: {error}");
                        continue;
                    }
                    Err(error) => return Err(error),
                }
            };
            let mut link = Link::start(
                socket,
                managed_hub,
                self.capacity,
                Arc::clone(&self.receipt_slot),
                self.hub.identity().clone(),
                control.clone(),
            );
            let mut end = link.end_signal();
            let hello = tokio::select! {
                biased;
                _ = Link::ended(&mut end) => None,
                _ = super::control_end(&mut stop) => None,
                message = tokio::time::timeout(HELLO_TIMEOUT, link.inbound.recv()) => message.ok().flatten(),
            };
            if hello.is_none() && link.outcome().is_none() {
                link.close(CloseCode::Away).await;
            }
            if let Some(error) = link.finish_if_closed().await {
                return Err(error);
            }
            if *control.borrow() != Stop::Running {
                return stopped(control);
            }
            if let Some(hello) = hello {
                return Ok(Some((link, hello.frame.epoch)));
            }
        }
    }
}

fn stopped(control: &watch::Sender<Stop>) -> Result<Option<(Link, u64)>, Error> {
    if *control.borrow() == Stop::Revoked {
        Err(Error::Revoked)
    } else {
        Ok(None)
    }
}

pub(super) struct Received {
    pub frame: BridgeEnvelope,
    pub _bytes: OwnedSemaphorePermit,
}

pub(super) struct Link {
    pub managed_hub: Option<ManagedHub>,
    outbound: mpsc::Sender<Outgoing>,
    pub receipt_slot: Arc<Semaphore>,
    pub inbound: mpsc::Receiver<Received>,
    #[cfg(test)]
    pub inbound_enqueued: Arc<std::sync::atomic::AtomicUsize>,
    end: watch::Receiver<Option<End>>,
    close: watch::Sender<Option<CloseRequest>>,
    task: JoinHandle<()>,
}

pub(super) struct LinkOpenGuard {
    end: watch::Receiver<Option<End>>,
    close: watch::Sender<Option<CloseRequest>>,
    outbound: mpsc::Sender<Outgoing>,
}

impl LinkOpenGuard {
    pub fn while_open<T>(&self, decide: impl FnOnce() -> T) -> Option<T> {
        let end = self.end.borrow();
        let close = self.close.borrow();
        if end.is_some() || close.is_some() || self.outbound.is_closed() {
            None
        } else {
            Some(decide())
        }
    }
}

struct Outgoing {
    frame: ZeroizingBytes,
    // Keep at most one encoded output buffer in the queue or writer. Once
    // flushed, ACK credit remains occupied but the next result can be encoded.
    _slot: Option<OwnedSemaphorePermit>,
}

impl Link {
    fn start(
        socket: Socket,
        managed_hub: Option<ManagedHub>,
        capacity: usize,
        receipt_slot: Arc<Semaphore>,
        identity: Identity,
        stop: watch::Sender<Stop>,
    ) -> Self {
        let (outbound, outgoing) = mpsc::channel(capacity);
        let (incoming, inbound) = mpsc::channel(capacity);
        #[cfg(test)]
        let inbound_enqueued = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        #[cfg(test)]
        let reader_enqueued = Arc::clone(&inbound_enqueued);
        let (ended, end) = watch::channel(None);
        let (close, closing) = watch::channel(None);
        let close_from_reader = close.clone();
        let task = tokio::spawn(async move {
            let (sink, stream) = socket.split();
            let (flush, control) = mpsc::channel(1);
            let reader = read(
                stream,
                &incoming,
                flush,
                &identity,
                &ended,
                #[cfg(test)]
                &reader_enqueued,
            );
            let writer = write(sink, outgoing, control, closing);
            tokio::pin!(reader, writer);
            let (end, close_request) = tokio::select! {
                biased;
                end = &mut reader => end,
                () = &mut writer => {
                    // This side can no longer vouch for a live session, even
                    // during the final read for a simultaneous fatal close.
                    close_from_reader.send_replace(Some(CloseRequest::Initiate(CloseCode::Away)));
                    // A simultaneous write failure must not mask a terminal peer response.
                    let end = tokio::time::timeout(CLOSE_TIMEOUT, reader).await
                        .map_or(End::Reconnect, |(reason, _)| reason);
                    (end, None)
                }
            };
            ended.send_replace(Some(end));
            if end != End::Reconnect {
                // Out of band: neither the work queue nor the database writer
                // can delay cancellation of active processes and HTTP requests.
                stop.send_replace(Stop::Revoked);
            }
            if let Some(request) = close_request {
                close_from_reader.send_replace(Some(request));
                let _ = tokio::time::timeout(CLOSE_TIMEOUT, writer).await;
            }
        });
        Self {
            managed_hub,
            outbound,
            receipt_slot,
            inbound,
            #[cfg(test)]
            inbound_enqueued,
            end,
            close,
            task,
        }
    }

    pub fn send(&self, epoch: u64, message: BridgeMessage) -> Result<(), Error> {
        let frame = encode_bridge_frame(&BridgeEnvelope { epoch, message })
            .map_err(|_| Error::Invalid("invalid outgoing bridge frame"))?;
        self.enqueue(Outgoing { frame, _slot: None })
    }

    pub fn send_receipt(&self, epoch: u64, receipt: &Completed) -> Result<(), Error> {
        let slot = Arc::clone(&self.receipt_slot)
            .try_acquire_owned()
            .map_err(|_| Error::Invalid("Node receipt encoder busy"))?;
        let frame = receipt
            .encode_frame(epoch)
            .map_err(|_| Error::Invalid("invalid outgoing receipt frame"))?;
        self.enqueue(Outgoing {
            frame,
            _slot: Some(slot),
        })
    }

    fn enqueue(&self, outgoing: Outgoing) -> Result<(), Error> {
        if self.is_closed() {
            return Err(Error::HubConnection);
        }
        self.outbound
            .try_send(outgoing)
            .map_err(|_| Error::HubConnection)
    }

    pub fn outcome(&self) -> Option<End> {
        *self.end.borrow()
    }

    pub fn is_closed(&self) -> bool {
        self.outcome().is_some() || self.task.is_finished()
    }

    // Both ends announce closure on these watches. Keep their read guards
    // only for the synchronous decision, never over a network or Store wait.
    pub fn while_open<T>(&self, decide: impl FnOnce() -> T) -> Option<T> {
        let end = self.end.borrow();
        let close = self.close.borrow();
        if end.is_some() || close.is_some() || self.task.is_finished() || self.outbound.is_closed()
        {
            None
        } else {
            Some(decide())
        }
    }

    pub fn open_guard(&self) -> LinkOpenGuard {
        LinkOpenGuard {
            end: self.end.clone(),
            close: self.close.clone(),
            outbound: self.outbound.clone(),
        }
    }

    pub async fn ended(end: &mut watch::Receiver<Option<End>>) {
        let _ = end.wait_for(Option::is_some).await;
    }

    pub fn end_signal(&self) -> watch::Receiver<Option<End>> {
        self.end.clone()
    }

    pub async fn finish_if_closed(&mut self) -> Option<Error> {
        self.outcome()?;
        if !self.task.is_finished() {
            let _ = tokio::time::timeout(CLOSE_DRAIN_TIMEOUT, &mut self.task).await;
        }
        self.outcome()?.error()
    }

    pub async fn close(&mut self, code: CloseCode) {
        if self.task.is_finished() {
            self.inbound.close();
            return;
        }
        self.close.send_replace(Some(CloseRequest::Initiate(code)));
        if tokio::time::timeout(CLOSE_DRAIN_TIMEOUT, &mut self.task)
            .await
            .is_err()
        {
            self.inbound.close();
            self.task.abort();
            let _ = (&mut self.task).await;
        }
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Clone, Copy)]
enum CloseRequest {
    Reply,
    Initiate(CloseCode),
}

type Disconnect = (End, Option<CloseRequest>);
const INCOMPATIBLE: Disconnect = (
    End::Incompatible,
    Some(CloseRequest::Initiate(CloseCode::Library(
        BRIDGE_CLOSE_INCOMPATIBLE_PROTOCOL,
    ))),
);
const HISTORY_CHANGED: Disconnect = (
    End::HistoryChanged,
    Some(CloseRequest::Initiate(CloseCode::Library(
        BRIDGE_CLOSE_HISTORY_CHANGED,
    ))),
);

async fn read(
    mut stream: SplitStream<Socket>,
    incoming: &mpsc::Sender<Received>,
    flush: mpsc::Sender<()>,
    identity: &Identity,
    ended: &watch::Sender<Option<End>>,
    #[cfg(test)] inbound_enqueued: &std::sync::atomic::AtomicUsize,
) -> Disconnect {
    let budget = Arc::new(Semaphore::new(32 * 1024));
    let mut epoch = None;
    let mut drain_until = None;
    loop {
        let remaining = drain_until.map_or(READ_IDLE, |until: Instant| {
            until.saturating_duration_since(Instant::now())
        });
        if remaining.is_zero() {
            break;
        }
        let Ok(Some(message)) = tokio::time::timeout(remaining, stream.next()).await else {
            break;
        };
        let message = match message {
            Ok(message) => message,
            Err(WsError::Capacity(_) | WsError::Utf8(_)) if epoch.is_none() => return INCOMPATIBLE,
            Err(WsError::Protocol(error)) if epoch.is_none() && is_frame_protocol_error(&error) => {
                return INCOMPATIBLE;
            }
            Err(_) => break,
        };
        let bytes = match &message {
            Message::Text(text) => text.as_bytes(),
            Message::Binary(data) => data,
            Message::Ping(_) => {
                let _ = flush.try_send(());
                continue;
            }
            Message::Pong(_) => continue,
            Message::Close(frame) => {
                return (End::from_close(frame.as_ref()), Some(CloseRequest::Reply));
            }
            Message::Frame(_) => break,
        };
        let frame = match decode_bridge_frame(bytes, BridgeReceiver::Node) {
            Ok(frame) => frame,
            Err(BridgeCodecError::UnsupportedVersion(_) | BridgeCodecError::EpochMismatch) => {
                return INCOMPATIBLE;
            }
            Err(_) if epoch.is_none() => return INCOMPATIBLE,
            Err(_) => {
                return (
                    End::Reconnect,
                    Some(CloseRequest::Initiate(CloseCode::Protocol)),
                );
            }
        };
        // Check installation identity before the retryable epoch fence, even
        // on a repeated hello or while draining after queue overflow.
        let size_kib = match &frame.message {
            BridgeMessage::HelloAck(hello) => {
                if hello.history_id != identity.history_id {
                    return HISTORY_CHANGED;
                }
                if hello.hub_id != identity.hub_id
                    || hello.node_id != identity.node_id
                    || frame.epoch == 0
                {
                    return INCOMPATIBLE;
                }
                epoch.get_or_insert(frame.epoch);
                0
            }
            _ if epoch.is_none() => return INCOMPATIBLE,
            BridgeMessage::ExecuteReq(request) => {
                if request.request_key.origin_history_id != identity.history_id {
                    return HISTORY_CHANGED;
                }
                bytes.len().div_ceil(1024) as u32
            }
            _ => 0,
        };
        if epoch != Some(frame.epoch) {
            return (End::Reconnect, Some(CloseRequest::Initiate(EPOCH_MISMATCH)));
        }
        if drain_until.is_some() {
            continue;
        }
        if let Ok(permit) = Arc::clone(&budget).try_acquire_many_owned(size_kib)
            && incoming
                .try_send(Received {
                    frame,
                    _bytes: permit,
                })
                .is_ok()
        {
            #[cfg(test)]
            inbound_enqueued.fetch_add(1, std::sync::atomic::Ordering::Release);
            continue;
        }
        // Stop admission at the first overflow. A fatal response may already
        // follow the dropped frame, so keep reading only for the close budget.
        ended.send_replace(Some(End::Reconnect));
        drain_until = Some(Instant::now() + CLOSE_TIMEOUT);
    }
    (End::Reconnect, None)
}

async fn write(
    mut sink: SplitSink<Socket, Message>,
    mut outgoing: mpsc::Receiver<Outgoing>,
    mut control: mpsc::Receiver<()>,
    mut closing: watch::Receiver<Option<CloseRequest>>,
) {
    loop {
        let result = tokio::select! {
            biased;
            request = close_requested(&mut closing) => {
                let _ = tokio::time::timeout(CLOSE_TIMEOUT, async {
                    match request {
                        // Tungstenite queued the reply while reading the peer's Close.
                        CloseRequest::Reply => sink.flush().await,
                        CloseRequest::Initiate(code) => sink.send(Message::Close(Some(CloseFrame {
                            code, reason: "".into(),
                        }))).await,
                    }
                }).await;
                return;
            }
            Some(()) = control.recv() => tokio::time::timeout(TIMEOUT, sink.flush()).await,
            outbound = outgoing.recv() => {
                let Some(Outgoing { frame, _slot }) = outbound else { return };
                let Ok(text) = Utf8Bytes::try_from(Bytes::from_owner(frame)) else { return };
                tokio::time::timeout(TIMEOUT, sink.send(Message::Text(text))).await
            }
        };
        if !matches!(result, Ok(Ok(()))) {
            return;
        }
    }
}

pub(super) const EPOCH_MISMATCH: CloseCode = CloseCode::Library(BRIDGE_CLOSE_EPOCH_MISMATCH);

fn is_frame_protocol_error(error: &ProtocolError) -> bool {
    matches!(
        error,
        ProtocolError::NonZeroReservedBits
            | ProtocolError::UnmaskedFrameFromClient
            | ProtocolError::MaskedFrameFromServer
            | ProtocolError::FragmentedControlFrame
            | ProtocolError::ControlFrameTooBig
            | ProtocolError::UnknownControlFrameType(_)
            | ProtocolError::UnknownDataFrameType(_)
            | ProtocolError::UnexpectedContinueFrame
            | ProtocolError::ExpectedFragment(_)
            | ProtocolError::InvalidOpcode(_)
            | ProtocolError::InvalidCloseSequence
    )
}

async fn close_requested(closing: &mut watch::Receiver<Option<CloseRequest>>) -> CloseRequest {
    closing
        .wait_for(Option::is_some)
        .await
        .ok()
        .and_then(|code| *code)
        .unwrap_or(CloseRequest::Initiate(CloseCode::Away))
}
