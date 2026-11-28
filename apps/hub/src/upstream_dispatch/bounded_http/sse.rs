use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};

use bytes::{Bytes, BytesMut};
use futures_util::{StreamExt, stream};
use rmcp::model::{RequestId, ServerJsonRpcMessage};
use sse_stream::{Error as SseError, Sse, SseStream as Parser};

use super::{Client, MAX_RESPONSE_BYTES, decode};
use crate::upstream_dispatch::{
    UpstreamDispatchError as Failure, pool::lock, request::RequestTracker,
};

pub(super) type SseStream = stream::BoxStream<'static, Result<Sse, SseError>>;

#[derive(Clone)]
pub(super) struct Resume {
    pub tracker: Arc<RequestTracker>,
    pub id: RequestId,
}

pub(super) struct ResumeRegistry {
    entries: Mutex<HashMap<Arc<str>, Registration>>,
    capacity: usize,
}

struct Registration {
    tracker: Weak<RequestTracker>,
    id: RequestId,
}

type CurrentRegistration = (Weak<ResumeRegistry>, Arc<str>);

#[derive(Default)]
pub(in crate::upstream_dispatch) struct ResumeRegistration(Mutex<Option<CurrentRegistration>>);

impl ResumeRegistry {
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: Mutex::default(),
            capacity,
        }
    }

    pub fn lookup(&self, event_id: &str) -> Option<Resume> {
        let (tracker, id) = {
            let entries = lock(&self.entries);
            let entry = entries.get(event_id)?;
            (entry.tracker.upgrade()?, entry.id.clone())
        };
        tracker.can_resume().then_some(Resume { tracker, id })
    }

    fn bind(self: &Arc<Self>, event_id: &str, request: &Resume) -> Result<(), HubSseByteError> {
        request.tracker.resume.clear(&request.tracker);
        if event_id.is_empty() {
            return Ok(());
        }
        let event_id: Arc<str> = Arc::from(event_id);
        let mut current = lock(&request.tracker.resume.0);
        let mut entries = lock(&self.entries);
        if let Some(previous) = entries
            .get(&event_id)
            .and_then(|entry| entry.tracker.upgrade())
        {
            drop(entries);
            drop(current);
            previous.record(Failure::InvalidResponse);
            previous.stop_resume();
            return Err(HubSseByteError::InvalidEvent);
        }
        if entries.len() >= self.capacity {
            entries.retain(|_, entry| entry.tracker.strong_count() > 0);
            if entries.len() >= self.capacity {
                return Err(HubSseByteError::InvalidEvent);
            }
        }
        entries.insert(
            Arc::clone(&event_id),
            Registration {
                tracker: Arc::downgrade(&request.tracker),
                id: request.id.clone(),
            },
        );
        *current = Some((Arc::downgrade(self), event_id));
        Ok(())
    }
}

impl ResumeRegistration {
    pub(in crate::upstream_dispatch) fn clear(&self, owner: &RequestTracker) {
        let current = lock(&self.0).take();
        if let Some((registry, id)) = current
            && let Some(registry) = registry.upgrade()
        {
            let mut entries = lock(&registry.entries);
            if entries
                .get(&id)
                .is_some_and(|entry| std::ptr::eq(entry.tracker.as_ptr(), owner))
            {
                entries.remove(&id);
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
    let bytes = Box::pin(response.bytes_stream());
    let ct = client.generation.io_ct.clone();
    let wire = stream::unfold(
        Some((
            bytes,
            ct,
            EventBudget::new(limit.min(MAX_RESPONSE_BYTES)),
            false,
        )),
        |state| async move {
            let (mut bytes, ct, mut budget, mut trailing_cr) = state?;
            let chunk = loop {
                let next = tokio::select! {
                    biased;
                    () = ct.cancelled() => return Some((Err(HubSseByteError::Cancelled), None)),
                    next = bytes.next() => next,
                };
                let mut chunk = match next {
                    Some(Ok(chunk)) if chunk.is_empty() => continue,
                    Some(Ok(chunk)) => chunk,
                    Some(Err(_)) => return Some((Err(HubSseByteError::Transport), None)),
                    None if trailing_cr => {
                        let end = budget.accept(b"\r").then(|| Bytes::from_static(b"\r"));
                        return Some((end.ok_or(HubSseByteError::EventTooLarge), None));
                    }
                    None => return None,
                };
                // The parser recognizes bare CR immediately. Hold a trailing
                // CR until its optional LF has been counted in the same event.
                if trailing_cr {
                    let mut joined = BytesMut::with_capacity(chunk.len() + 1);
                    joined.extend_from_slice(b"\r");
                    joined.extend_from_slice(&chunk);
                    chunk = joined.freeze();
                }
                trailing_cr = chunk.last() == Some(&b'\r');
                if trailing_cr {
                    chunk.truncate(chunk.len() - 1);
                }
                if !chunk.is_empty() {
                    break chunk;
                }
            };
            if !budget.accept(&chunk) {
                return Some((Err(HubSseByteError::EventTooLarge), None));
            }
            Some((Ok(chunk), Some((bytes, ct, budget, trailing_cr))))
        },
    )
    .boxed();
    let parser = Parser::from_bytes_stream(wire);
    parser
        .map(move |frame| {
            // Holding the transport through the returned stream also holds its slot.
            let outcome = match frame {
                Ok(frame) => filter_frame(&client, resume.as_ref(), frame),
                Err(SseError::Body(source)) => {
                    let error = match source.downcast::<HubSseByteError>() {
                        Ok(error) => *error,
                        Err(_) => HubSseByteError::InvalidEvent,
                    };
                    Err(error)
                }
                Err(_) => Err(HubSseByteError::InvalidEvent),
            };
            outcome.map_err(|error| {
                if let Some(resume) = &resume {
                    match error {
                        HubSseByteError::EventTooLarge | HubSseByteError::InvalidEvent => {
                            resume.tracker.record(Failure::InvalidResponse);
                            resume.tracker.stop_resume();
                        }
                        HubSseByteError::Cancelled => resume.tracker.stop_resume(),
                        HubSseByteError::Transport => {}
                    }
                }
                SseError::Body(Box::new(error))
            })
        })
        .boxed()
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
            client.resumes.bind(id, resume)?;
        }
        if terminal {
            resume
                .tracker
                .received(frame.data.as_ref().map_or(0, String::len));
        }
    } else if let Some(ServerJsonRpcMessage::Response(response)) = &message
        && matches!(
            response.result,
            rmcp::model::ServerResult::ListToolsResult(_)
        )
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
    cr: Option<bool>,
}

impl EventBudget {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            size: 0,
            line_is_empty: true,
            cr: None,
        }
    }

    fn accept(&mut self, bytes: &[u8]) -> bool {
        for &byte in bytes {
            if let Some(was_boundary) = self.cr.take() {
                if byte == b'\n' {
                    self.size += 1;
                    if self.size > self.limit {
                        return false;
                    }
                    if was_boundary {
                        self.size = 0;
                    }
                    continue;
                }
                if was_boundary {
                    self.size = 0;
                }
            }
            self.size += 1;
            if self.size > self.limit {
                return false;
            }
            match byte {
                b'\r' => {
                    self.cr = Some(self.line_is_empty);
                    self.line_is_empty = true;
                }
                b'\n' => {
                    if self.line_is_empty {
                        self.size = 0;
                    }
                    self.line_is_empty = true;
                }
                _ => self.line_is_empty = false,
            }
        }
        true
    }
}
