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
use rmcp::model::{RequestId, ServerJsonRpcMessage};
use sse_stream::{Error as SseError, Sse, SseStream as Parser};

use super::{Client, MAX_RESPONSE_BYTES, decode, validate_bootstrap};
use crate::upstream_dispatch::{pool::lock, request::RequestTracker};

pub(super) type SseStream = stream::BoxStream<'static, Result<Sse, SseError>>;

#[derive(Clone)]
pub(super) struct Resume {
    pub tracker: Arc<RequestTracker>,
    pub id: RequestId,
}

pub(super) enum StreamRequest {
    Bootstrap(RequestId),
    Tracked(Resume),
}

impl StreamRequest {
    fn tracked(&self) -> Option<&Resume> {
        match self {
            Self::Bootstrap(_) => None,
            Self::Tracked(resume) => Some(resume),
        }
    }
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
    request: StreamRequest,
    limit: usize,
) -> SseStream {
    let source = Box::pin(response.bytes_stream());
    let generation = client.generation.io_ct.clone();
    let rejection = request
        .tracked()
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
        let resume = request.tracked();
        if resume.is_some_and(|resume| resume.tracker.completed()) {
            return Poll::Ready(None);
        }
        let Some(frame) = ready!(Pin::new(&mut parser).poll_next(cx)) else {
            return Poll::Ready(None);
        };
        let outcome = match frame {
            Ok(frame) => filter_frame(&client, &request, frame),
            Err(SseError::Body(error)) => Err(error
                .downcast::<HubSseByteError>()
                .map_or(HubSseByteError::InvalidEvent, |error| *error)),
            Err(_) => Err(HubSseByteError::InvalidEvent),
        };
        Poll::Ready(Some(outcome.map_err(|error| {
            if let Some(resume) = resume {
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
    eof: bool,
    budget: EventBudget,
}

impl WireBytes {
    fn new(limit: usize) -> Self {
        Self {
            remaining: Bytes::new(),
            eof: false,
            budget: EventBudget::new(limit),
        }
    }

    async fn next_piece(
        &mut self,
        source: &mut (impl Stream<Item = Result<Bytes, reqwest::Error>> + Unpin),
    ) -> Option<Result<Bytes, HubSseByteError>> {
        loop {
            if !self.remaining.is_empty() {
                match self.budget.prefix(&self.remaining, self.eof) {
                    Ok(0) => {}
                    Ok(end) => return Some(Ok(self.remaining.split_to(end))),
                    Err(error) => return Some(Err(error)),
                }
            }
            if self.eof {
                return None;
            }
            match source.next().await {
                Some(Ok(chunk)) if chunk.is_empty() => {}
                Some(Ok(chunk)) => self.push(chunk),
                Some(Err(_)) => return Some(Err(HubSseByteError::Transport)),
                None => self.eof = true,
            }
        }
    }

    fn push(&mut self, chunk: Bytes) {
        self.remaining = if self.remaining.is_empty() {
            chunk
        } else {
            let mut joined = BytesMut::with_capacity(self.remaining.len() + chunk.len());
            joined.extend_from_slice(&self.remaining);
            joined.extend_from_slice(&chunk);
            joined.freeze()
        };
    }
}

fn filter_frame(
    client: &Client,
    request: &StreamRequest,
    mut frame: Sse,
) -> Result<Sse, HubSseByteError> {
    let is_message = matches!(frame.event.as_deref(), None | Some("" | "message"));
    if !is_message && matches!(request, StreamRequest::Bootstrap(_)) {
        // The SDK's bootstrap reader treats every nonempty data field as RPC.
        frame.data = None;
    }
    let mut message = if let Some(data) = frame
        .data
        .as_ref()
        .filter(|data| is_message && !data.trim().is_empty())
    {
        Some(decode(data.as_bytes()).map_err(|_| HubSseByteError::InvalidEvent)?)
    } else {
        None
    };
    if let StreamRequest::Tracked(resume) = request {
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
    } else if let (StreamRequest::Bootstrap(id), Some(message)) = (request, &mut message) {
        validate_bootstrap(message, id).map_err(|_| HubSseByteError::InvalidEvent)?;
        if matches!(message, ServerJsonRpcMessage::Error(_)) {
            frame.data =
                Some(serde_json::to_string(message).map_err(|_| HubSseByteError::InvalidEvent)?);
        }
    }
    frame.retry = frame.retry.map(|retry| retry.min(5_000));
    Ok(frame)
}

struct EventBudget {
    limit: usize,
    size: usize,
    line_is_empty: bool,
    after_cr: Option<bool>,
}

impl EventBudget {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            size: 0,
            line_is_empty: true,
            after_cr: None,
        }
    }

    fn prefix(&mut self, bytes: &[u8], eof: bool) -> Result<usize, HubSseByteError> {
        let mut offset = 0;
        if let Some(ended_event) = self.after_cr.take()
            && bytes.first() == Some(&b'\n')
        {
            offset = 1;
            if !ended_event {
                self.spend(1)?;
            }
        }
        while offset < bytes.len() {
            let byte = bytes[offset];
            let line_end = matches!(byte, b'\r' | b'\n');
            let ends_event = line_end && self.line_is_empty;
            let trailing_cr = byte == b'\r' && offset + 1 == bytes.len();
            let width = if byte == b'\r' && bytes.get(offset + 1) == Some(&b'\n') {
                2
            } else {
                1
            };
            // A bare CR ends the line immediately. Wait for the optional LF
            // only if it would decide whether this completed frame fits.
            if ends_event && trailing_cr && !eof && self.size + width == self.limit {
                return Ok(offset);
            }
            self.spend(width)?;
            if trailing_cr {
                self.after_cr = Some(ends_event);
            }
            offset += width;
            if ends_event {
                self.size = 0;
                // The parser buffers all frames from one chunk before yielding
                // any. Keep parsing each completed event independently.
                return Ok(offset);
            }
            self.line_is_empty = line_end;
        }
        Ok(offset)
    }

    fn spend(&mut self, bytes: usize) -> Result<(), HubSseByteError> {
        self.size += bytes;
        if self.size > self.limit {
            return Err(HubSseByteError::EventTooLarge);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trailing_cr_can_finish_now_when_an_optional_lf_fits() {
        let mut budget = EventBudget::new(4);
        assert!(matches!(budget.prefix(b"x\r\r", false), Ok(3)));
        assert!(matches!(budget.prefix(b"\nx\n\n", false), Ok(4)));
    }

    #[test]
    fn the_last_cr_counts_an_optional_lf_at_the_exact_frame_cap() {
        let mut budget = EventBudget::new(3);
        assert!(matches!(budget.prefix(b"x\n\r", false), Ok(2)));
        assert!(matches!(
            budget.prefix(b"\r\n", false),
            Err(HubSseByteError::EventTooLarge)
        ));

        let mut budget = EventBudget::new(3);
        assert!(matches!(budget.prefix(b"x\n\r", false), Ok(2)));
        assert!(matches!(budget.prefix(b"\r", true), Ok(1)));
    }
}
