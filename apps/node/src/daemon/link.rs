use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use efferian_protocol::{
    BRIDGE_CLOSE_EPOCH_MISMATCH, BRIDGE_CLOSE_NODE_REVOKED, BridgeEnvelope, BridgeMessage,
    BridgeReceiver, decode_bridge_frame, encode_bridge_frame,
};
use futures_util::{
    SinkExt, StreamExt,
    stream::{SplitSink, SplitStream},
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch},
    task::JoinHandle,
};
use tokio_tungstenite::tungstenite::{
    Message, Utf8Bytes,
    protocol::{CloseFrame, frame::coding::CloseCode},
};
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, executor::Stop, hub::Socket};

const TIMEOUT: Duration = Duration::from_secs(10);
const READ_IDLE: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum End {
    Reconnect,
    Revoked,
}

pub(super) struct Received {
    pub frame: BridgeEnvelope,
    _bytes: Option<OwnedSemaphorePermit>,
}

pub(super) struct Link {
    outbound: mpsc::Sender<Zeroizing<Vec<u8>>>,
    pub inbound: mpsc::Receiver<Received>,
    end: watch::Receiver<Option<End>>,
    close: watch::Sender<Option<CloseCode>>,
    task: JoinHandle<()>,
}

impl Link {
    pub fn start(socket: Socket, capacity: usize, stop: watch::Sender<Stop>) -> Self {
        let (outbound, outgoing) = mpsc::channel(capacity);
        let (incoming, inbound) = mpsc::channel(capacity);
        let (ended, end) = watch::channel(None);
        let (close, closing) = watch::channel(None);
        let close_from_reader = close.clone();
        let task = tokio::spawn(async move {
            let (sink, stream) = socket.split();
            let (flush, control) = mpsc::channel(1);
            let reader = read(stream, incoming, flush);
            let writer = write(sink, outgoing, control, closing);
            tokio::pin!(writer);
            let (end, reply, code) = tokio::select! {
                biased;
                end = reader => end,
                () = &mut writer => {
                    ended.send_replace(Some(End::Reconnect));
                    return;
                }
            };
            if end == End::Revoked {
                stop.send_replace(Stop::Revoked);
            }
            ended.send_replace(Some(end));
            if end == End::Revoked {
                diagnostic!("Node bridge received Close 4003");
            }
            if let Some(code) = code {
                close_from_reader.send_replace(Some(code));
            }
            // Tungstenite has already queued a reply to a received Close.
            if reply || code.is_some() {
                let _ = tokio::time::timeout(Duration::from_millis(250), writer).await;
            }
        });
        Self {
            outbound,
            inbound,
            end,
            close,
            task,
        }
    }

    pub fn send(&self, epoch: u64, message: BridgeMessage) -> Result<(), Error> {
        let mut envelope = BridgeEnvelope { epoch, message };
        let frame = encode_bridge_frame(&envelope);
        if let BridgeMessage::ExecuteRes(payload) = &mut envelope.message {
            payload.stdout_b64.zeroize();
            payload.stderr_b64.zeroize();
        }
        self.outbound
            .try_send(frame.map_err(|_| Error::Invalid("invalid outgoing bridge frame"))?)
            .map_err(|_| Error::HubConnection)
    }

    pub fn outcome(&self) -> Option<End> {
        *self.end.borrow()
    }

    pub async fn ended(end: &mut watch::Receiver<Option<End>>) -> End {
        end.wait_for(Option::is_some)
            .await
            .ok()
            .and_then(|end| *end)
            .unwrap_or(End::Reconnect)
    }

    pub fn end_signal(&self) -> watch::Receiver<Option<End>> {
        self.end.clone()
    }

    pub async fn close(&mut self, code: CloseCode) {
        self.close.send_replace(Some(code));
        let _ = tokio::time::timeout(Duration::from_millis(300), &mut self.task).await;
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn read(
    mut stream: SplitStream<Socket>,
    incoming: mpsc::Sender<Received>,
    flush: mpsc::Sender<()>,
) -> (End, bool, Option<CloseCode>) {
    let budget = Arc::new(Semaphore::new(32 * 1024));
    let mut epoch = None;
    while let Ok(Some(Ok(message))) = tokio::time::timeout(READ_IDLE, stream.next()).await {
        let bytes = match &message {
            Message::Text(text) => text.as_bytes(),
            Message::Binary(data) => data,
            Message::Ping(_) => {
                let _ = flush.try_send(());
                continue;
            }
            Message::Pong(_) => continue,
            Message::Close(frame) => {
                let _ = flush.try_send(());
                let revoked = frame
                    .as_ref()
                    .is_some_and(|frame| u16::from(frame.code) == BRIDGE_CLOSE_NODE_REVOKED);
                return (
                    if revoked {
                        End::Revoked
                    } else {
                        End::Reconnect
                    },
                    true,
                    None,
                );
            }
            Message::Frame(_) => return (End::Reconnect, false, None),
        };
        let Ok(frame) = decode_bridge_frame(bytes, BridgeReceiver::Node) else {
            return (End::Reconnect, false, None);
        };
        if let Some(expected) = epoch {
            if frame.epoch != expected {
                return (End::Reconnect, false, Some(EPOCH_MISMATCH));
            }
        } else {
            epoch = Some(frame.epoch);
        }
        let held = if matches!(&frame.message, BridgeMessage::ExecuteReq(_)) {
            match Arc::clone(&budget).try_acquire_many_owned(bytes.len().div_ceil(1024) as u32) {
                Ok(permit) => Some(permit),
                Err(_) => return (End::Reconnect, false, None),
            }
        } else {
            None
        };
        if incoming
            .try_send(Received {
                frame,
                _bytes: held,
            })
            .is_err()
        {
            return (End::Reconnect, false, None);
        }
    }
    (End::Reconnect, false, None)
}

async fn write(
    mut sink: SplitSink<Socket, Message>,
    mut outgoing: mpsc::Receiver<Zeroizing<Vec<u8>>>,
    mut control: mpsc::Receiver<()>,
    mut closing: watch::Receiver<Option<CloseCode>>,
) {
    loop {
        let result = tokio::select! {
            biased;
            code = close_requested(&mut closing) => {
                let _ = tokio::time::timeout(Duration::from_millis(250), sink.send(Message::Close(Some(CloseFrame {
                    code, reason: "".into(),
                })))).await;
                return;
            }
            Some(()) = control.recv() => tokio::time::timeout(TIMEOUT, sink.flush()).await,
            frame = outgoing.recv() => {
                let Some(frame) = frame else { return };
                let Ok(text) = Utf8Bytes::try_from(Bytes::copy_from_slice(&frame)) else { return };
                tokio::time::timeout(TIMEOUT, sink.send(Message::Text(text))).await
            }
        };
        if !matches!(result, Ok(Ok(()))) {
            return;
        }
    }
}

pub(super) const EPOCH_MISMATCH: CloseCode = CloseCode::Library(BRIDGE_CLOSE_EPOCH_MISMATCH);

async fn close_requested(closing: &mut watch::Receiver<Option<CloseCode>>) -> CloseCode {
    closing
        .wait_for(Option::is_some)
        .await
        .ok()
        .and_then(|code| *code)
        .unwrap_or(CloseCode::Away)
}
