use std::time::Duration;

use bytes::Bytes;
use efferian_protocol::{EventCursor, EventEnvelope, EventKind, EventStreamFrame};
use reqwest::{Method, Response, StatusCode, header::ACCEPT};
use serde::{Deserialize, Serialize};

use crate::{
    ClientError, HubClient,
    transport::{Auth, RequestTimeout, deadline_after, decode_object, expect_status_before},
};

const MAX_FRAME_BYTES: usize = 1024 * 1024;
const NDJSON: &str = "application/x-ndjson";

/// A page of authorized events and the cursor through the scanned outbox.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct EventsPage {
    pub items: Vec<EventEnvelope>,
    /// Last position scanned, even if some of those events were hidden.
    pub next_cursor: String,
    /// Position of the latest event in the same read snapshot.
    pub head_cursor: String,
    #[serde(deserialize_with = "efferian_protocol::deserialize_nonneg_i64")]
    pub access_revision: u64,
    pub oldest_available_seq: i64,
    pub latest_seq: i64,
    pub has_more: bool,
}

/// An open NDJSON response. Dropping it stops receiving frames.
pub struct EventStream {
    response: Option<Response>,
    pending: Bytes,
    line: Vec<u8>,
    idle_timeout: Duration,
}

impl HubClient {
    /// Read one page. Use `next_cursor` to continue, even if the page has no visible events.
    pub async fn events(
        &self,
        after: Option<&str>,
        limit: Option<u32>,
        kinds: &[EventKind],
    ) -> Result<EventsPage, ClientError> {
        let request = self
            .request(Method::GET, &["events"], Auth::Api)
            .await?
            .query(&EventsQuery::new(after, limit, kinds));
        let page: EventsPage = self.json(request, &[StatusCode::OK]).await?;
        EventCursor::parse(&page.next_cursor).map_err(|_| ClientError::InvalidCursor)?;
        EventCursor::parse(&page.head_cursor).map_err(|_| ClientError::InvalidCursor)?;
        Ok(page)
    }

    /// Open a stream after the supplied cursor.
    pub async fn stream_events(
        &self,
        after: Option<&str>,
        kinds: &[EventKind],
    ) -> Result<EventStream, ClientError> {
        let deadline = deadline_after(self.handshake_timeout())?;
        let request = self
            .request(Method::GET, &["events", "stream"], Auth::Api)
            .await?
            .header(ACCEPT, NDJSON)
            .query(&EventsQuery::new(after, None, kinds));
        let send_budget = deadline
            .checked_duration_since(tokio::time::Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(ClientError::Timeout("opening the connection"))?;
        let response = self
            .send(request, RequestTimeout::Opening(send_budget))
            .await?;
        let response = expect_status_before(response, &[StatusCode::OK], deadline).await?;

        Ok(EventStream {
            response: Some(response),
            pending: Bytes::new(),
            line: Vec::new(),
            idle_timeout: self.event_idle_timeout(),
        })
    }
}

impl EventStream {
    /// Receive one frame. A resync frame or any error ends the stream.
    pub async fn next_frame(&mut self) -> Result<Option<EventStreamFrame>, ClientError> {
        let result = self.read_frame().await;
        if result.is_err()
            || matches!(
                result,
                Ok(None | Some(EventStreamFrame::ResyncRequired { .. }))
            )
        {
            self.response = None;
            self.pending = Bytes::new();
            self.line.clear();
        }
        result
    }

    async fn read_frame(&mut self) -> Result<Option<EventStreamFrame>, ClientError> {
        let Some(response) = &mut self.response else {
            return Ok(None);
        };
        loop {
            if self.pending.is_empty() {
                let chunk = tokio::time::timeout(self.idle_timeout, response.chunk())
                    .await
                    .map_err(|_| ClientError::Timeout("waiting for event stream bytes"))?
                    .map_err(ClientError::http)?;
                let Some(chunk) = chunk else {
                    return if self.line.is_empty() {
                        Ok(None)
                    } else {
                        Err(ClientError::TruncatedEventFrame)
                    };
                };
                self.pending = chunk;
            }

            let newline = self.pending.iter().position(|byte| *byte == b'\n');
            let count = newline.unwrap_or(self.pending.len());
            if count > MAX_FRAME_BYTES - self.line.len() {
                return Err(ClientError::ResponseTooLarge {
                    limit: MAX_FRAME_BYTES,
                });
            }
            self.line.extend_from_slice(&self.pending.split_to(count));
            if newline.is_some() {
                let _ = self.pending.split_to(1);
                let frame: EventStreamFrame = decode_object(&self.line)?;
                self.line.clear();
                if let EventStreamFrame::Event { next_cursor, event } = &frame {
                    let cursor =
                        EventCursor::parse(next_cursor).map_err(|_| ClientError::InvalidCursor)?;
                    if cursor.seq != event.seq
                        || event.seq <= 0
                        || cursor.hub_id != event.source_id
                        || cursor.history_id != event.history_id
                    {
                        return Err(ClientError::InvalidCursor);
                    }
                }
                return Ok(Some(frame));
            }
        }
    }
}

#[derive(Serialize)]
struct EventsQuery<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    after: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit: Option<u32>,
    #[serde(skip_serializing_if = "String::is_empty")]
    kinds: String,
}

impl<'a> EventsQuery<'a> {
    fn new(after: Option<&'a str>, limit: Option<u32>, kinds: &[EventKind]) -> Self {
        Self {
            after,
            limit,
            kinds: kinds
                .iter()
                .map(|kind| kind.as_str())
                .collect::<Vec<_>>()
                .join(","),
        }
    }
}
