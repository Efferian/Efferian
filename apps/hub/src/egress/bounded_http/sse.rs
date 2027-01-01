use bytes::{Bytes, BytesMut};
use futures_util::{Stream, StreamExt, stream};
use sse_stream::{Error as SseError, Sse, SseStream as Parser};

use super::{MAX_RESPONSE_BYTES, MAX_SSE_NON_FINAL_FRAMES, MAX_SSE_RESPONSE_BYTES};

pub(super) type SseStream = stream::BoxStream<'static, Result<Sse, SseError>>;

#[derive(Debug, thiserror::Error)]
pub(super) enum HubSseByteError {
    #[error("upstream SSE event exceeded its byte limit")]
    EventTooLarge,
    #[error("upstream SSE response exceeded its total byte limit")]
    ResponseTooLarge,
    #[error("upstream SSE response exceeded its frame limit")]
    TooManyFrames,
    #[error("upstream SSE response timed out")]
    Timeout,
    #[error("upstream SSE response was interrupted")]
    Transport,
}

pub(super) fn is_timeout(error: &SseError) -> bool {
    match error {
        SseError::Body(body) => matches!(
            body.downcast_ref::<HubSseByteError>(),
            Some(HubSseByteError::Timeout)
        ),
        _ => false,
    }
}

pub(super) fn bounded(response: reqwest::Response, limit: usize) -> SseStream {
    let source = Box::pin(response.bytes_stream());
    let wire = stream::unfold(
        Some((
            source,
            WireBytes::new(
                limit.min(MAX_RESPONSE_BYTES),
                MAX_SSE_RESPONSE_BYTES,
                MAX_SSE_NON_FINAL_FRAMES + 1,
            ),
        )),
        |state| async move {
            let (mut source, mut wire) = state?;
            let next = wire.next_piece(&mut source).await?;
            let state = next.is_ok().then_some((source, wire));
            Some((next, state))
        },
    )
    .boxed();
    Parser::from_bytes_stream(wire).boxed()
}

struct WireBytes {
    remaining: Bytes,
    eof: bool,
    budget: EventBudget,
}

impl WireBytes {
    fn new(limit: usize, total_limit: usize, max_events: usize) -> Self {
        Self {
            remaining: Bytes::new(),
            eof: false,
            budget: EventBudget::new(limit, total_limit, max_events),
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
                Some(Err(error)) => {
                    return Some(Err(if error.is_timeout() {
                        HubSseByteError::Timeout
                    } else {
                        HubSseByteError::Transport
                    }));
                }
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

struct EventBudget {
    limit: usize,
    total_limit: usize,
    max_events: usize,
    size: usize,
    total: usize,
    events: usize,
    line_is_empty: bool,
    after_cr: Option<bool>,
}

impl EventBudget {
    fn new(limit: usize, total_limit: usize, max_events: usize) -> Self {
        Self {
            limit,
            total_limit,
            max_events,
            size: 0,
            total: 0,
            events: 0,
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
            if ended_event {
                self.spend_total(1)?;
            } else {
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
            // only if it would decide whether this completed frame or total
            // response fits.
            if ends_event
                && trailing_cr
                && !eof
                && (self.size + width == self.limit || self.total + width == self.total_limit)
            {
                return Ok(offset);
            }
            self.spend(width)?;
            if trailing_cr {
                self.after_cr = Some(ends_event);
            }
            offset += width;
            if ends_event {
                self.events += 1;
                if self.events > self.max_events {
                    return Err(HubSseByteError::TooManyFrames);
                }
                self.size = 0;
                // The parser buffers all frames from one chunk before yielding
                // any. Keep parsing each completed event independently.
                return Ok(offset);
            }
            self.line_is_empty = line_end;
        }
        Ok(offset)
    }

    fn spend_total(&mut self, bytes: usize) -> Result<(), HubSseByteError> {
        self.total = self.total.saturating_add(bytes);
        if self.total > self.total_limit {
            return Err(HubSseByteError::ResponseTooLarge);
        }
        Ok(())
    }

    fn spend(&mut self, bytes: usize) -> Result<(), HubSseByteError> {
        self.spend_total(bytes)?;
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
        let mut budget = EventBudget::new(4, 1024, 65);
        assert!(matches!(budget.prefix(b"x\r\r", false), Ok(3)));
        assert!(matches!(budget.prefix(b"\nx\n\n", false), Ok(4)));
    }

    #[test]
    fn the_last_cr_counts_an_optional_lf_at_the_exact_frame_cap() {
        let mut budget = EventBudget::new(3, 1024, 65);
        assert!(matches!(budget.prefix(b"x\n\r", false), Ok(2)));
        assert!(matches!(
            budget.prefix(b"\r\n", false),
            Err(HubSseByteError::EventTooLarge)
        ));

        let mut budget = EventBudget::new(3, 1024, 65);
        assert!(matches!(budget.prefix(b"x\n\r", false), Ok(2)));
        assert!(matches!(budget.prefix(b"\r", true), Ok(1)));
    }

    #[test]
    fn split_crlf_counts_lf_toward_total_limit_and_event_cap_blocks_blank_lines() {
        // Split \r + \n across chunks must still count \n against total_limit.
        let mut budget = EventBudget::new(16, 4, 65);
        assert!(matches!(budget.prefix(b"x\r\r", false), Ok(3)));
        assert!(matches!(budget.prefix(b"\n", false), Ok(1)));
        assert!(matches!(
            budget.prefix(b"y", false),
            Err(HubSseByteError::ResponseTooLarge)
        ));

        // At exact total_limit - 1, wait for optional \n so total_limit + 1 is rejected.
        let mut exact = EventBudget::new(16, 3, 65);
        assert!(matches!(exact.prefix(b"x\n\r", false), Ok(2)));
        assert!(matches!(
            exact.prefix(b"\r\n", false),
            Err(HubSseByteError::ResponseTooLarge)
        ));

        // Event boundary counter stops comment-only blocks and blank lines at max_events.
        let mut frames = EventBudget::new(1024, 4096, 2);
        assert!(matches!(frames.prefix(b":k\n\n", false), Ok(4)));
        assert!(matches!(frames.prefix(b"\n", false), Ok(1)));
        assert!(matches!(
            frames.prefix(b"\n", false),
            Err(HubSseByteError::TooManyFrames)
        ));
    }
}
