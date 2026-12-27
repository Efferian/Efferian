use bytes::{Bytes, BytesMut};
use futures_util::{Stream, StreamExt, stream};
use rmcp::model::{RequestId, ServerJsonRpcMessage};
use sse_stream::{Error as SseError, Sse, SseStream as Parser};

use super::{MAX_RESPONSE_BYTES, decode, validate_reply};

pub(super) type SseStream = stream::BoxStream<'static, Result<Sse, SseError>>;

#[derive(Debug, thiserror::Error)]
enum HubSseByteError {
    #[error("upstream SSE event exceeded its byte limit")]
    EventTooLarge,
    #[error("upstream SSE response was interrupted")]
    Transport,
    #[error("invalid upstream SSE event")]
    InvalidEvent,
}

pub(super) fn bounded(response: reqwest::Response, id: RequestId, limit: usize) -> SseStream {
    let source = Box::pin(response.bytes_stream());
    let wire = stream::unfold(
        Some((source, WireBytes::new(limit.min(MAX_RESPONSE_BYTES)))),
        |state| async move {
            let (mut source, mut wire) = state?;
            let next = wire.next_piece(&mut source).await?;
            let state = next.is_ok().then_some((source, wire));
            Some((next, state))
        },
    )
    .boxed();
    let parser = Parser::from_bytes_stream(wire);
    stream::unfold(Some((parser, id)), |state| async move {
        let (mut parser, id) = state?;
        let mut frame = match parser.next().await? {
            Ok(frame) => frame,
            Err(error) => return Some((Err(error), None)),
        };
        match filter_frame(&mut frame, &id) {
            Ok(terminal) => Some((Ok(frame), (!terminal).then_some((parser, id)))),
            Err(error) => Some((Err(SseError::Body(Box::new(error))), None)),
        }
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

// End the stream at the first response for this RPC. A trailing frame
// can never answer another in-flight request.
fn filter_frame(frame: &mut Sse, id: &RequestId) -> Result<bool, HubSseByteError> {
    frame.retry = frame.retry.map(|retry| retry.min(5_000));
    if !matches!(frame.event.as_deref(), None | Some("" | "message")) {
        // The SDK treats every nonempty data field during bootstrap as RPC.
        frame.data = None;
        return Ok(false);
    }
    let Some(data) = frame.data.as_ref().filter(|data| !data.trim().is_empty()) else {
        return Ok(false);
    };
    let mut message = decode(data.as_bytes()).map_err(|_| HubSseByteError::InvalidEvent)?;
    let terminal = validate_reply(&mut message, id).map_err(|_| HubSseByteError::InvalidEvent)?;
    if matches!(message, ServerJsonRpcMessage::Error(_)) {
        frame.data =
            Some(serde_json::to_string(&message).map_err(|_| HubSseByteError::InvalidEvent)?);
    }
    Ok(terminal)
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
