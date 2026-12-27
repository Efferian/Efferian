use std::future::{Future, pending};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use bytes::Bytes;
use efferian_authz::{AuthContext, can_observe_event};
use efferian_protocol::{EventCursor, EventStreamFrame};
use futures_util::{Stream, StreamExt, stream::try_unfold};
use hyper::body::{Body as HttpBody, Frame};
use tokio::sync::{broadcast, watch};
use tokio::time::{Instant, Interval, MissedTickBehavior, Sleep};

use super::{AuthorizedPage, CATCH_UP_LIMIT, EventReader, PageError};
use crate::storage::{EventsPageRaw, EventsReadError, RevocationWatch, StorageClock, StoredEvent};

const PING_INTERVAL: Duration = Duration::from_secs(15);

pub(super) fn body(
    reader: Arc<EventReader>,
    shutdown: watch::Receiver<bool>,
    revocations: RevocationWatch,
    events: broadcast::Receiver<Arc<StoredEvent>>,
    initial: AuthorizedPage,
) -> Body {
    let mut ping = tokio::time::interval_at(Instant::now() + PING_INTERVAL, PING_INTERVAL);
    ping.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let cursor = reader.cursor(&initial);
    let context = Arc::new(initial.scope);
    let expiry = context
        .token
        .expires_at_ms
        .map(|deadline| expiry_sleep(reader.clock.as_ref(), deadline));
    let feed = Feed {
        opening: Arc::clone(&context),
        reader: Arc::clone(&reader),
        events,
        cursor,
        page: Some(Page::new(initial.events.latest_seq, initial.events)),
    };
    let stream = EventStream {
        context,
        revocations,
        shutdown,
        ping,
        expiry,
        clock: reader.clock.clone(),
        // Keep the pending read and its event when a ping or an unrelated
        // revocation wins the select. No connection is held between frames.
        feed: Box::pin(try_unfold(feed, Feed::next)),
    };
    Body::new(NdjsonBody {
        next: Some(Box::pin(stream.next_frame())),
    })
}

type NextFrame = Pin<Box<dyn Future<Output = Option<(EventStream, EventStreamFrame)>> + Send>>;

struct NdjsonBody {
    next: Option<NextFrame>,
}

impl HttpBody for NdjsonBody {
    type Data = Bytes;
    type Error = serde_json::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        let Some(next) = &mut this.next else {
            return Poll::Ready(None);
        };
        let frame = std::task::ready!(next.as_mut().poll(cx));
        this.next = None;
        let Some((stream, frame)) = frame else {
            return Poll::Ready(None);
        };
        let result = serde_json::to_vec(&frame).map(|mut bytes| {
            bytes.push(b'\n');
            Frame::data(Bytes::from(bytes))
        });
        if result.is_ok() && !matches!(frame, EventStreamFrame::ResyncRequired { .. }) {
            this.next = Some(Box::pin(stream.next_frame()));
        }
        Poll::Ready(Some(result))
    }

    fn is_end_stream(&self) -> bool {
        self.next.is_none()
    }
}

struct EventStream {
    context: Arc<AuthContext>,
    revocations: RevocationWatch,
    shutdown: watch::Receiver<bool>,
    clock: Arc<dyn StorageClock>,
    ping: Interval,
    expiry: Option<Pin<Box<Sleep>>>,
    feed: Pin<Box<dyn Stream<Item = Result<EventStreamFrame, PageError>> + Send>>,
}

impl EventStream {
    async fn next_frame(mut self) -> Option<(Self, EventStreamFrame)> {
        let frame = loop {
            tokio::select! {
                biased;
                _ = self.shutdown.wait_for(|stopped| *stopped) => return None,
                signal = self.revocations.recv() => {
                    if signal.map_or(true, |signal| signal.affects_caller(&self.context)) {
                        return None;
                    }
                }
                _ = poll_expiry(&mut self.expiry) => {
                    let deadline = self.context.token.expires_at_ms?;
                    if !self.context.token.is_active(self.clock.wall_now_ms()) {
                        return None;
                    }
                    self.expiry = Some(expiry_sleep(self.clock.as_ref(), deadline));
                }
                _ = self.ping.tick() => break EventStreamFrame::Ping {},
                item = self.feed.next() => match item? {
                    Ok(frame) => break frame,
                    Err(PageError::Events(EventsReadError::ResyncRequired {
                        oldest_available_seq,
                        latest_seq,
                    })) => {
                        break EventStreamFrame::ResyncRequired { oldest_available_seq, latest_seq };
                    }
                    Err(_) => return None,
                }
            }
            tokio::task::consume_budget().await;
        };
        if !self.can_send_frame() {
            return None;
        }
        Some((self, frame))
    }

    fn can_send_frame(&mut self) -> bool {
        use broadcast::error::TryRecvError;

        if *self.shutdown.borrow() || !self.context.token.is_active(self.clock.wall_now_ms()) {
            return false;
        }
        loop {
            match self.revocations.try_recv() {
                Ok(signal) if signal.affects_caller(&self.context) => return false,
                Ok(_) => {}
                Err(TryRecvError::Empty) => return true,
                Err(TryRecvError::Lagged(_) | TryRecvError::Closed) => return false,
            }
        }
    }
}

fn expiry_sleep(clock: &dyn StorageClock, deadline: i64) -> Pin<Box<Sleep>> {
    let remaining = u64::try_from(deadline.saturating_sub(clock.wall_now_ms())).unwrap_or(0);
    Box::pin(tokio::time::sleep(Duration::from_millis(remaining)))
}

async fn poll_expiry(sleep: &mut Option<Pin<Box<Sleep>>>) {
    match sleep.as_mut() {
        Some(timer) => timer.as_mut().await,
        None => pending().await,
    }
}

struct Feed {
    opening: Arc<AuthContext>,
    reader: Arc<EventReader>,
    events: broadcast::Receiver<Arc<StoredEvent>>,
    cursor: EventCursor,
    page: Option<Page>,
}

struct Page {
    through: i64,
    scanned_through: i64,
    has_more: bool,
    items: std::vec::IntoIter<StoredEvent>,
}

impl Page {
    fn new(through: i64, page: EventsPageRaw) -> Self {
        Self {
            through,
            scanned_through: page.scanned_through,
            has_more: page.has_more,
            items: page.items.into_iter(),
        }
    }
}

impl Feed {
    async fn next(mut self) -> Result<Option<(EventStreamFrame, Self)>, PageError> {
        loop {
            tokio::task::consume_budget().await;
            if let Some(page) = &mut self.page {
                if let Some(event) = page.items.next() {
                    if let Some(frame) = self.observe(&event).await? {
                        return Ok(Some((frame, self)));
                    }
                    continue;
                }
                let more = page.has_more.then_some(page.through);
                self.cursor.seq = page.scanned_through;
                self.page = None;
                if let Some(through) = more {
                    self.read_page(Some(through)).await?;
                    continue;
                }
            }

            match self.events.recv().await {
                Ok(event) => {
                    if let Some(frame) = self.observe(&event).await? {
                        return Ok(Some((frame, self)));
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => self.read_page(None).await?,
                Err(broadcast::error::RecvError::Closed) => return Ok(None),
            }
        }
    }

    async fn read_page(&mut self, through: Option<i64>) -> Result<(), PageError> {
        let page = self
            .reader
            .read(Some(self.cursor.clone()), through, CATCH_UP_LIMIT)
            .await?
            .events;
        self.page = Some(Page::new(through.unwrap_or(page.latest_seq), page));
        Ok(())
    }

    async fn observe(
        &mut self,
        event: &StoredEvent,
    ) -> Result<Option<EventStreamFrame>, PageError> {
        if event.envelope.history_id != self.cursor.history_id
            || event.envelope.source_id != self.cursor.hub_id
            || event.envelope.seq <= self.cursor.seq
        {
            return Ok(None);
        }
        self.cursor.seq = event.envelope.seq;
        // A grant cannot widen an open stream. A buffered or live event still
        // needs fresh authorization after backpressure, even without a signal.
        if !self.reader.includes(event.auth.kind)
            || !can_observe_event(&self.opening, &event.auth)
            || !self.reader.can_still_observe(event.auth).await?
        {
            return Ok(None);
        }
        let next_cursor = self
            .cursor
            .encode()
            .map_err(|_| EventsReadError::InvalidCursor)?;
        Ok(Some(EventStreamFrame::Event {
            event: event.envelope.clone(),
            next_cursor,
        }))
    }
}
