use std::time::Duration;

use bytes::Bytes;
use efferian_protocol::{EventEnvelope, EventKind, EventStreamFrame};
use reqwest::{Method, Response, StatusCode, header::ACCEPT};
use serde::{Deserialize, Serialize};

use crate::{
    ClientError, HubClient,
    transport::{Auth, RequestTimeout, expect_status},
};

const MAX_FRAME_BYTES: usize = 1024 * 1024;
const NDJSON: &str = "application/x-ndjson";

/// A page of authorized events and the cursor through the scanned outbox.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct EventsPage {
    pub items: Vec<EventEnvelope>,
    pub next_seq: i64,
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
    /// Read one page. Use `next_seq` to continue, even if the page has no visible events.
    pub async fn events(
        &self,
        after: Option<i64>,
        limit: Option<u32>,
        kinds: &[EventKind],
    ) -> Result<EventsPage, ClientError> {
        let request = self
            .request(Method::GET, &["events"], Auth::Api)?
            .query(&EventsQuery::new(after, limit, kinds));
        self.json(request, &[StatusCode::OK]).await
    }

    /// Open a stream after the supplied cursor.
    pub async fn stream_events(
        &self,
        after: Option<i64>,
        kinds: &[EventKind],
    ) -> Result<EventStream, ClientError> {
        let request = self
            .request(Method::GET, &["events", "stream"], Auth::Api)?
            .header(ACCEPT, NDJSON)
            .query(&EventsQuery::new(after, None, kinds));
        let response = self.send(request, RequestTimeout::Handshake).await?;
        let response = expect_status(response, &[StatusCode::OK]).await?;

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
                let frame =
                    serde_json::from_slice(&self.line).map_err(ClientError::invalid_json)?;
                self.line.clear();
                return Ok(Some(frame));
            }
        }
    }
}

#[derive(Serialize)]
struct EventsQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    after: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit: Option<u32>,
    #[serde(skip_serializing_if = "String::is_empty")]
    kinds: String,
}

impl EventsQuery {
    fn new(after: Option<i64>, limit: Option<u32>, kinds: &[EventKind]) -> Self {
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
