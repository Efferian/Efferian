use std::sync::{Arc, Mutex, Weak};
use std::{
    collections::HashMap,
    future::pending,
    pin::Pin,
    task::{Poll, ready},
};

use bytes::{Bytes, BytesMut};
use efferian_protocol::ExecutionId;
use futures_util::{Stream, StreamExt, stream};
use rmcp::model::{RequestId, ServerJsonRpcMessage, ServerResult};
use sse_stream::{Error as SseError, Sse, SseStream as Parser};

use super::{Client, MAX_RESPONSE_BYTES, decode};
use crate::upstream_dispatch::{pool::lock, request::RequestTracker};

pub(super) type SseStream = stream::BoxStream<'static, Result<Sse, SseError>>;

#[derive(Clone)]
pub(super) struct Resume {
    pub tracker: Arc<RequestTracker>,
    pub id: RequestId,
}

pub(super) struct ResumeRegistry {
    entries: Mutex<HashMap<ExecutionId, Registration>>,
    capacity: usize,
}

struct Registration {
    tracker: Weak<RequestTracker>,
    id: RequestId,
    upstream_id: Arc<str>,
}

#[derive(Default)]
pub(in crate::upstream_dispatch) struct ResumeRegistration(Mutex<Option<Weak<ResumeRegistry>>>);

impl ResumeRegistry {
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: Mutex::default(),
            capacity,
        }
    }

    pub fn lookup(&self, key: &str) -> Option<(Arc<str>, Resume)> {
        let key = ExecutionId::parse(key).ok()?;
        let (tracker, id, upstream_id) = {
            let entries = lock(&self.entries);
            let entry = entries.get(&key)?;
            (
                entry.tracker.upgrade()?,
                entry.id.clone(),
                Arc::clone(&entry.upstream_id),
            )
        };
        tracker
            .can_resume()
            .then_some((upstream_id, Resume { tracker, id }))
    }

    fn bind(self: &Arc<Self>, id: &str, request: &Resume) -> Result<String, HubSseByteError> {
        if id.is_empty() {
            request.tracker.resume.clear(&request.tracker);
            return Ok(String::new());
        }
        let key = request.tracker.resume_key();
        let mut current = lock(&request.tracker.resume.0);
        let mut entries = lock(&self.entries);
        if let Some(previous) = entries
            .iter()
            .find(|(other, entry)| {
                **other != key
                    && entry.upstream_id.as_ref() == id
                    && entry.tracker.strong_count() > 0
            })
            .and_then(|(_, entry)| entry.tracker.upgrade())
        {
            drop(entries);
            drop(current);
            previous.reject_stream();
            return Err(HubSseByteError::InvalidEvent);
        }
        if !entries.contains_key(&key) && entries.len() >= self.capacity {
            return Err(HubSseByteError::InvalidEvent);
        }
        entries.insert(
            key,
            Registration {
                tracker: Arc::downgrade(&request.tracker),
                id: request.id.clone(),
                upstream_id: Arc::from(id),
            },
        );
        *current = Some(Arc::downgrade(self));
        // The SDK's reconnect callback supplies only the last ID, so give
        // it a request-local key. The wire header uses the untouched peer ID.
        Ok(key.to_string())
    }
}

impl ResumeRegistration {
    pub(in crate::upstream_dispatch) fn clear(&self, owner: &RequestTracker) {
        let current = lock(&self.0).take();
        if let Some(registry) = current.and_then(|registry| registry.upgrade()) {
            let mut entries = lock(&registry.entries);
            let key = owner.resume_key();
            if entries
                .get(&key)
                .is_some_and(|entry| std::ptr::eq(entry.tracker.as_ptr(), owner))
            {
                entries.remove(&key);
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
enum HubSseByteError {
    #[error("upstream SSE event exceeded its byte limit")]
    EventTooLarge,
    #[error("upstream SSE response was cancelled")]
    Cancelled,
    #[error("upstream SSE response was interrupted")]
    Transport,
    #[error("invalid upstream SSE event")]
    InvalidEvent,
}

pub(super) fn bounded(
    client: Arc<Client>,
    response: reqwest::Response,
    resume: Option<Resume>,
    limit: usize,
) -> SseStream {
    let source = Box::pin(response.bytes_stream());
    let generation = client.generation.io_ct.clone();
    let rejection = resume
        .as_ref()
        .map(|item| item.tracker.stream_rejection().clone());
    let wire = stream::unfold(
        Some((source, WireBytes::new(limit.min(MAX_RESPONSE_BYTES)))),
        move |state| {
            let generation = generation.clone();
            let rejection = rejection.clone();
            async move {
                let (mut source, mut wire) = state?;
                let next = tokio::select! {
                    biased;
                    () = generation.cancelled() => Some(Err(HubSseByteError::Cancelled)),
                    () = async {
                        if let Some(rejection) = rejection { rejection.cancelled().await } else { pending().await }
                    } => Some(Err(HubSseByteError::InvalidEvent)),
                    next = wire.next_piece(&mut source) => next,
                }?;
                let state = next.is_ok().then_some((source, wire));
                Some((next, state))
            }
        },
    ).boxed();
    let mut parser = Parser::from_bytes_stream(wire);
    stream::poll_fn(move |cx| {
        // Drop trailing bytes once the terminal response has been delivered.
        // The returned stream retains the client and its physical slot.
        if resume
            .as_ref()
            .is_some_and(|resume| resume.tracker.completed())
        {
            return Poll::Ready(None);
        }
        let Some(frame) = ready!(Pin::new(&mut parser).poll_next(cx)) else {
            return Poll::Ready(None);
        };
        let outcome = match frame {
            Ok(frame) => filter_frame(&client, resume.as_ref(), frame),
            Err(SseError::Body(error)) => Err(error
                .downcast::<HubSseByteError>()
                .map_or(HubSseByteError::InvalidEvent, |error| *error)),
            Err(_) => Err(HubSseByteError::InvalidEvent),
        };
        Poll::Ready(Some(outcome.map_err(|error| {
            if let Some(resume) = &resume {
                match error {
                    HubSseByteError::EventTooLarge | HubSseByteError::InvalidEvent => {
                        resume.tracker.reject_stream()
                    }
                    HubSseByteError::Cancelled => resume.tracker.stop_resume(),
                    HubSseByteError::Transport => {}
                }
            }
            SseError::Body(Box::new(error))
        })))
    })
    .boxed()
}

struct WireBytes {
    remaining: Bytes,
    trailing_cr: bool,
    budget: EventBudget,
}

impl WireBytes {
    fn new(limit: usize) -> Self {
        Self {
            remaining: Bytes::new(),
            trailing_cr: false,
            budget: EventBudget::new(limit),
        }
    }

    async fn next_piece(
        &mut self,
        source: &mut (impl Stream<Item = Result<Bytes, reqwest::Error>> + Unpin),
    ) -> Option<Result<Bytes, HubSseByteError>> {
        while self.remaining.is_empty() {
            match source.next().await {
                Some(Ok(chunk)) if chunk.is_empty() => {}
                Some(Ok(chunk)) => self.push(chunk),
                Some(Err(_)) => return Some(Err(HubSseByteError::Transport)),
                None if std::mem::take(&mut self.trailing_cr) => {
                    self.remaining = Bytes::from_static(b"\r");
                }
                None => return None,
            }
        }
        Some(
            self.budget
                .prefix(&self.remaining)
                .map(|end| self.remaining.split_to(end)),
        )
    }

    fn push(&mut self, mut chunk: Bytes) {
        // Do not pass CR to the parser before an optional LF has been counted.
        if self.trailing_cr {
            let mut joined = BytesMut::with_capacity(chunk.len() + 1);
            joined.extend_from_slice(b"\r");
            joined.extend_from_slice(&chunk);
            chunk = joined.freeze();
        }
        self.trailing_cr = chunk.last() == Some(&b'\r');
        if self.trailing_cr {
            chunk.truncate(chunk.len() - 1);
        }
        self.remaining = chunk;
    }
}

fn filter_frame(
    client: &Client,
    resume: Option<&Resume>,
    mut frame: Sse,
) -> Result<Sse, HubSseByteError> {
    let is_message = matches!(frame.event.as_deref(), None | Some("" | "message"));
    let message = if let Some(data) = frame
        .data
        .as_ref()
        .filter(|data| is_message && !data.trim().is_empty())
    {
        Some(decode(data.as_bytes()).map_err(|_| HubSseByteError::InvalidEvent)?)
    } else {
        None
    };
    if let Some(resume) = resume {
        let terminal = message
            .as_ref()
            .map(|message| client.validate_terminal(message, resume))
            .transpose()
            .map_err(|_| HubSseByteError::InvalidEvent)?
            .unwrap_or_default();
        if let Some(id) = &frame.id
            && (terminal || resume.tracker.can_resume())
        {
            frame.id = Some(client.resumes.bind(id, resume)?);
        }
        if terminal {
            resume
                .tracker
                .received(frame.data.as_ref().map_or(0, String::len));
        }
    } else if let Some(ServerJsonRpcMessage::Response(response)) = &message
        && matches!(response.result, ServerResult::ListToolsResult(_))
    {
        return Err(HubSseByteError::InvalidEvent);
    }
    frame.retry = frame.retry.map(|retry| retry.min(5_000));
    Ok(frame)
}

struct EventBudget {
    limit: usize,
    size: usize,
    line_is_empty: bool,
}

impl EventBudget {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            size: 0,
            line_is_empty: true,
        }
    }

    fn prefix(&mut self, bytes: &[u8]) -> Result<usize, HubSseByteError> {
        let mut offset = 0;
        while offset < bytes.len() {
            let byte = bytes[offset];
            let line_end = matches!(byte, b'\r' | b'\n');
            let width = if byte == b'\r' && bytes.get(offset + 1) == Some(&b'\n') {
                2
            } else {
                1
            };
            self.size += width;
            if self.size > self.limit {
                return Err(HubSseByteError::EventTooLarge);
            }
            offset += width;
            if line_end && self.line_is_empty {
                self.size = 0;
                // The parser buffers all frames from one chunk before yielding
                // any. Keep parsing each completed event independently.
                return Ok(offset);
            }
            self.line_is_empty = line_end;
        }
        Ok(offset)
    }
}
