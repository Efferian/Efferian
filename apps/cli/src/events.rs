use std::{
    fmt::Display,
    io::{self, Write},
};

use clap::{ArgAction, Args};
use efferian_client::{ClientError, HubClient};
use efferian_protocol::{EventKind, EventStreamFrame, error_codes};
use serde::{Deserialize, Serialize, de::value::StrDeserializer};
use serde_json::Value;

use crate::{CliError, Result};

#[derive(Args)]
pub(crate) struct EventsArgs {
    /// Resume from a cursor returned by a page or event frame.
    #[arg(long, value_name = "CURSOR")]
    after: Option<String>,
    /// Filter event kinds (comma-separated or repeatable).
    #[arg(long, value_delimiter = ',', value_parser = parse_kind)]
    kinds: Vec<EventKind>,
    /// Follow live events. Use --follow=false to read one page.
    #[arg(long, default_value_t = true, action = ArgAction::Set, num_args = 0..=1,
        require_equals = true, default_missing_value = "true")]
    follow: bool,
    /// Page size when --follow=false (default 50).
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=500))]
    limit: Option<u32>,
}

fn parse_kind(value: &str) -> std::result::Result<EventKind, serde::de::value::Error> {
    EventKind::deserialize(StrDeserializer::new(value))
}

impl EventsArgs {
    pub(crate) async fn run(self, client: &HubClient) -> Result<()> {
        if self.follow {
            if self.limit.is_some() {
                return Err(CliError::message("--limit requires --follow=false"));
            }
            return follow(client, self.after, &self.kinds).await;
        }

        let after = self.after.as_deref();
        let page = client
            .events(after, self.limit, &self.kinds)
            .await
            .map_err(|error| event_error(&error, after))?;
        write_json_line(io::stdout().lock(), &page).map_err(|error| cursor_error(error, after))
    }
}

struct FollowState {
    confirmed: Option<String>,
    retry_used: bool,
}

impl FollowState {
    fn deliver(&mut self, frame: &EventStreamFrame, out: impl Write) -> Result<()> {
        match frame {
            EventStreamFrame::Ping => Ok(()),
            EventStreamFrame::ResyncRequired {
                oldest_available_seq,
                latest_seq,
            } => Err(resync_error(
                error_codes::RESYNC_REQUIRED,
                Some(*oldest_available_seq),
                Some(*latest_seq),
            )),
            EventStreamFrame::Event { next_cursor, .. } => {
                if self.confirmed.as_ref() == Some(next_cursor) {
                    return Err(self.error("event stream repeated the confirmed cursor"));
                }
                // A failed write or flush leaves the previous position safe to resume.
                write_json_line(out, frame).map_err(|error| self.error(error))?;
                self.confirmed = Some(next_cursor.clone());
                self.retry_used = false;
                Ok(())
            }
        }
    }

    fn error(&self, message: impl Display) -> CliError {
        cursor_error(message, self.confirmed.as_deref())
    }
}

async fn follow(client: &HubClient, after: Option<String>, kinds: &[EventKind]) -> Result<()> {
    let mut state = FollowState {
        confirmed: after,
        retry_used: false,
    };
    loop {
        let error = match client
            .stream_events(state.confirmed.as_deref(), kinds)
            .await
        {
            Err(error) => error,
            Ok(mut stream) => loop {
                match stream.next_frame().await {
                    Ok(Some(frame)) => state.deliver(&frame, io::stdout().lock())?,
                    Ok(None) => return Err(state.error("event stream closed")),
                    Err(error) => break error,
                }
            },
        };
        if !error.is_transport() || state.retry_used {
            return Err(event_error(&error, state.confirmed.as_deref()));
        }
        if state.confirmed.is_none() {
            return Err(state.error(format_args!(
                "{error}. No cursor was established. Restart explicitly to choose where to resume"
            )));
        }
        state.retry_used = true;
    }
}

fn event_error(error: &ClientError, confirmed: Option<&str>) -> CliError {
    if error.status().is_some_and(|status| status.as_u16() == 410)
        && let Some(problem) = error.problem()
        && problem.status == 410
        && problem.code == error_codes::RESYNC_REQUIRED
    {
        return resync_error(
            error,
            problem
                .extensions
                .get("oldest_available_seq")
                .and_then(Value::as_i64),
            problem.extensions.get("latest_seq").and_then(Value::as_i64),
        );
    }
    cursor_error(error, confirmed)
}

fn cursor_error(message: impl Display, confirmed: Option<&str>) -> CliError {
    match confirmed {
        Some(cursor) => CliError::message(format!(
            "{message}. Last confirmed cursor is {}",
            cursor.escape_debug()
        )),
        None => CliError::message(message.to_string()),
    }
}

fn resync_error(message: impl Display, oldest: Option<i64>, latest: Option<i64>) -> CliError {
    let oldest = oldest.map_or_else(|| "unknown".to_owned(), |seq| seq.to_string());
    let latest = latest.map_or_else(|| "unknown".to_owned(), |seq| seq.to_string());
    CliError::message(format!(
        "{message} (oldest_available_seq={oldest}, latest_seq={latest}). Read current resources or explicitly choose a new cursor"
    ))
}

fn write_json_line(mut out: impl Write, value: &impl Serialize) -> Result<()> {
    let encoded = serde_json::to_string(value)?;
    crate::support::write_terminal_safe(&mut out, &encoded)?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use efferian_protocol::{ActorId, Event, EventEnvelope, EventId, HistoryId, HubId, TokenId};

    struct FailedFlush(Vec<u8>);

    impl Write for FailedFlush {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("flush failed"))
        }
    }

    #[test]
    fn flush_failure_preserves_the_previous_position_and_retry_budget() -> Result<()> {
        let hub = HubId::new();
        let frame = EventStreamFrame::Event {
            event: EventEnvelope {
                seq: 9,
                event_id: EventId::new(),
                source_id: hub,
                history_id: HistoryId::new(),
                revision: None,
                actor_id: ActorId::Hub(hub),
                created_at_ms: 123,
                event: Event::TokenRevoked(TokenId::new_user_or_agent()),
            },
            next_cursor: "new-cursor".to_owned(),
        };
        let mut state = FollowState {
            confirmed: Some("previous-cursor".to_owned()),
            retry_used: true,
        };
        let mut out = FailedFlush(Vec::new());
        let Err(error) = state.deliver(&frame, &mut out) else {
            return Err(CliError::message("flush failure was ignored"));
        };
        assert_eq!(out.0.last(), Some(&b'\n'));
        assert_eq!(serde_json::from_slice::<EventStreamFrame>(&out.0)?, frame);
        assert!(error.to_string().contains("flush failed"));
        assert!(error.to_string().contains("previous-cursor"));
        assert_eq!(state.confirmed.as_deref(), Some("previous-cursor"));
        assert!(state.retry_used);
        Ok(())
    }
}
