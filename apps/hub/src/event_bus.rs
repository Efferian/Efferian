//! Durable catch-up and live NDJSON from the same committed outbox.

mod stream;

use std::collections::HashSet;
use std::sync::Arc;

use axum::{
    Json,
    extract::State,
    response::{IntoResponse, Response},
};
use efferian_authz::{AuthContext, EventAuthTarget, can_observe_event};
use efferian_protocol::{
    EventCursor, EventEnvelope, EventKind, EventStreamFrame, ProblemDetails, TokenId, error_codes,
    event_scope_digest,
};
use http::StatusCode;
use serde::{Deserialize, Serialize, de::value::StrDeserializer};
use utoipa::{PartialSchema, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::http::{ApiCaller, ApiError, ApiQuery, ApiResult, AppState, RouteGroups};
use crate::storage::{EventsPageRaw, EventsReadError, StorageClock, StorageError, StorageHandle};
use crate::vault::auth::{CredentialError, VerifiedCredential, refresh_api};

const CATCH_UP_LIMIT: u32 = 500;
const NDJSON: &str = "application/x-ndjson";

pub(crate) fn routes() -> RouteGroups {
    let mut application = OpenApiRouter::new().routes(routes!(list));
    // Utoipa collects schemas from bodies, so register this query-only enum.
    application
        .get_openapi_mut()
        .components
        .get_or_insert_with(Default::default)
        .schemas
        .insert(EventKind::name().into_owned(), EventKind::schema());
    RouteGroups {
        application,
        event_stream: OpenApiRouter::new().routes(routes!(subscribe)),
        ..RouteGroups::default()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListQuery {
    after: Option<String>,
    limit: Option<u32>,
    kinds: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StreamQuery {
    after: Option<String>,
    kinds: Option<String>,
}

#[derive(Serialize, ToSchema)]
struct EventsPage {
    items: Vec<EventEnvelope>,
    /// Last scanned position, including rows hidden by access checks or filters.
    #[schema(schema_with = crate::http::cursor_schema)]
    next_cursor: String,
    /// End of the current snapshot, which may be beyond the scanned rows.
    #[schema(schema_with = crate::http::cursor_schema)]
    head_cursor: String,
    access_revision: u64,
    oldest_available_seq: i64,
    latest_seq: i64,
    has_more: bool,
}

#[utoipa::path(
    get,
    path = "/v1/events",
    tag = "Events",
    security(("api_bearer" = [])),
    params(
        ("after" = Option<String>, Query, description = "Opaque event cursor for this Hub, history, principal and filter. Omit to start at the retained prefix."),
        ("limit" = Option<u32>, Query, minimum = 1, maximum = 500, description = "Maximum outbox rows to scan (default 50)"),
        ("kinds" = Option<Vec<EventKind>>, Query, style = Form, explode = false, min_items = 1, description = "Comma-separated event kinds"),
    ),
    responses(
        (status = 200, body = EventsPage, description = "Authorized outbox page"),
        (status = 410, body = ProblemDetails, content_type = "application/problem+json",
            description = "resync_required for a different history or scope, or a position outside the retained range. The extensions contain oldest_available_seq and latest_seq.")
    )
)]
async fn list(
    State(state): State<AppState>,
    ApiCaller(caller): ApiCaller,
    ApiQuery(query): ApiQuery<ListQuery>,
) -> ApiResult<Json<EventsPage>> {
    let reader = EventReader::new(&state, caller.credential, query.kinds.as_deref(), false)?;
    let first = reader
        .first_page(query.after.as_deref(), query.limit.unwrap_or(50))
        .await?;
    let mut cursor = reader.cursor(&first);
    let page = first.events;
    cursor.seq = page.scanned_through;
    let next_cursor = cursor.encode().map_err(|_| ApiError::internal())?;
    cursor.seq = page.latest_seq;
    let head_cursor = cursor.encode().map_err(|_| ApiError::internal())?;
    Ok(Json(EventsPage {
        items: page.items.into_iter().map(|event| event.envelope).collect(),
        next_cursor,
        head_cursor,
        access_revision: page.access_revision,
        oldest_available_seq: page.oldest_available_seq,
        latest_seq: page.latest_seq,
        has_more: page.has_more,
    }))
}

#[utoipa::path(
    get,
    path = "/v1/events/stream",
    tag = "Events",
    security(("api_bearer" = [])),
    params(
        ("after" = Option<String>, Query, description = "Opaque event cursor for this Hub, history, principal and filter. Omit to start at the retained prefix."),
        ("kinds" = Option<Vec<EventKind>>, Query, style = Form, explode = false, min_items = 1, description = "Comma-separated event kinds")
    ),
    responses(
        (status = 200, body = EventStreamFrame, content_type = "application/x-ndjson",
            description = "One event, ping or resync frame per line", headers(
                ("X-Accel-Buffering" = String, description = "no"),
                ("Cache-Control" = String, description = "no-store")
            )),
        (status = 410, body = ProblemDetails, content_type = "application/problem+json",
            description = "resync_required before streaming for a different history or scope, or a position outside the retained range. The extensions contain oldest_available_seq and latest_seq."),
        (status = 429, body = ProblemDetails, content_type = "application/problem+json", description = "Event stream limit reached")
    )
)]
async fn subscribe(
    State(state): State<AppState>,
    ApiCaller(caller): ApiCaller,
    ApiQuery(query): ApiQuery<StreamQuery>,
) -> ApiResult<Response> {
    let reader = EventReader::new(&state, caller.credential, query.kinds.as_deref(), true)?;
    // Subscribe to both channels before fixing the initial database snapshot.
    let revocations = state.storage.subscribe_revocations()?;
    let events = state.storage.subscribe_events()?;
    let page = reader
        .first_page(query.after.as_deref(), CATCH_UP_LIMIT)
        .await?;
    let body = stream::body(reader, state.shutdown_receiver(), revocations, events, page);
    Ok((
        [
            ("content-type", NDJSON),
            ("x-accel-buffering", "no"),
            ("cache-control", "no-store"),
        ],
        body,
    )
        .into_response())
}

struct EventReader {
    storage: StorageHandle,
    clock: Arc<dyn StorageClock>,
    credential: VerifiedCredential<TokenId>,
    kinds: Option<HashSet<EventKind>>,
    scope_digest: String,
    stream_lane: bool,
}

struct AuthorizedPage {
    scope: AuthContext,
    events: EventsPageRaw,
}

impl EventReader {
    fn new(
        state: &AppState,
        credential: VerifiedCredential<TokenId>,
        kinds: Option<&str>,
        stream_lane: bool,
    ) -> ApiResult<Arc<Self>> {
        let kinds = kinds
            .map(|value| {
                value
                    .split(',')
                    .map(|kind| {
                        EventKind::deserialize(StrDeserializer::<serde::de::value::Error>::new(
                            kind,
                        ))
                    })
                    .collect::<Result<HashSet<_>, _>>()
            })
            .transpose()
            .map_err(|_| ApiError::bad_input())?;
        let scope_digest = event_scope_digest(kinds.as_ref()).map_err(|_| ApiError::internal())?;
        Ok(Arc::new(Self {
            storage: state.storage.clone(),
            clock: state.clock.clone(),
            credential,
            kinds,
            scope_digest,
            stream_lane,
        }))
    }

    fn includes(&self, kind: EventKind) -> bool {
        self.kinds
            .as_ref()
            .is_none_or(|kinds| kinds.contains(&kind))
    }

    fn cursor(&self, first: &AuthorizedPage) -> EventCursor {
        EventCursor {
            hub_id: *self.storage.hub_id(),
            history_id: first.events.history_id,
            subject: first.scope.caller.principal_id,
            scope_digest: self.scope_digest.clone(),
            seq: first.events.started_after,
        }
    }

    async fn first_page(
        self: &Arc<Self>,
        after: Option<&str>,
        limit: u32,
    ) -> Result<AuthorizedPage, PageError> {
        if !(1..=CATCH_UP_LIMIT).contains(&limit) {
            return Err(EventsReadError::InvalidCursor.into());
        }
        let after = after
            .map(EventCursor::parse)
            .transpose()
            .map_err(|_| EventsReadError::InvalidCursor)?;
        self.read(after, None, limit).await
    }

    async fn read(
        self: &Arc<Self>,
        after: Option<EventCursor>,
        through: Option<i64>,
        limit: u32,
    ) -> Result<AuthorizedPage, PageError> {
        let reader = Arc::clone(self);
        let read_fn = move |conn: &rusqlite::Connection| {
            let scope = refresh_api(conn, &reader.credential, reader.clock.wall_now_ms())?;
            let events = StorageHandle::read_events_page_filtered(
                conn,
                after.as_ref().map(|cursor| cursor.seq),
                through,
                limit,
                |hub, history| {
                    hub == *reader.storage.hub_id()
                        && history == *reader.storage.history_id()
                        && after.as_ref().is_none_or(|cursor| {
                            cursor
                                .validate_scope(
                                    hub,
                                    history,
                                    scope.caller.principal_id,
                                    &reader.scope_digest,
                                )
                                .is_ok()
                        })
                },
                |auth| reader.includes(auth.kind) && can_observe_event(&scope, auth),
            )?;
            Ok(AuthorizedPage { scope, events })
        };
        if self.stream_lane {
            self.storage.read_stream_snapshot(read_fn).await
        } else {
            self.storage.read_snapshot(read_fn).await
        }
    }

    /// The commit that removed access may still be waiting for its notification.
    async fn can_still_observe(
        self: &Arc<Self>,
        target: EventAuthTarget,
    ) -> Result<bool, CredentialError> {
        let reader = Arc::clone(self);
        self.storage
            .read_stream_snapshot(move |conn| {
                let scope = refresh_api(conn, &reader.credential, reader.clock.wall_now_ms())?;
                Ok(can_observe_event(&scope, &target))
            })
            .await
    }
}

#[derive(Debug, thiserror::Error)]
enum PageError {
    #[error(transparent)]
    Credential(#[from] CredentialError),
    #[error(transparent)]
    Events(#[from] EventsReadError),
}

impl From<StorageError> for PageError {
    fn from(error: StorageError) -> Self {
        EventsReadError::from(error).into()
    }
}

impl From<PageError> for ApiError {
    fn from(error: PageError) -> Self {
        match error {
            PageError::Credential(error) => error.into(),
            PageError::Events(EventsReadError::InvalidCursor) => Self::bad_input(),
            PageError::Events(EventsReadError::Storage(error)) => error.into(),
            PageError::Events(EventsReadError::ResyncRequired {
                oldest_available_seq,
                latest_seq,
            }) => Self::new(StatusCode::GONE, error_codes::RESYNC_REQUIRED)
                .with_extension("oldest_available_seq", oldest_available_seq.into())
                .with_extension("latest_seq", latest_seq.into()),
        }
    }
}

#[cfg(test)]
mod tests;
