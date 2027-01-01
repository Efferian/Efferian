use std::error::Error;
use std::str::FromStr;

use efferian_authz::{AuthContext, EventAuthTarget};
use efferian_protocol::{
    ActorId, AggregateId, AggregateType, EditionId, Event, EventEnvelope, EventId, EventKind,
    ExecutionEventPayload, ExecutionState, GrantId, HistoryId, HubId, NodeId, PrincipalId,
    ProfileId, TokenId,
};
use rusqlite::types::Type;
use rusqlite::{Connection, Row, params};
use serde::Deserialize;
use serde::de::{DeserializeOwned, IntoDeserializer, value::Error as DeError};
use tokio::sync::broadcast;

use super::actor::WriteTx;
use super::{StorageError, StorageHandle};

#[derive(Clone, Debug)]
pub struct StoredEvent {
    pub envelope: EventEnvelope,
    pub auth: EventAuthTarget,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationSignal {
    pub reason: RevocationReason,
    pub affected_principals: Vec<PrincipalId>,
    pub affected_nodes: Vec<NodeId>,
}

impl RevocationSignal {
    /// Match reductions that invalidate a request's cached authorization.
    pub(crate) fn affects_caller(&self, ctx: &AuthContext) -> bool {
        self.affects_identity(ctx.caller.principal_id, ctx.token.token_id)
    }

    pub(crate) fn affects_identity(&self, principal_id: PrincipalId, token_id: TokenId) -> bool {
        match self.reason {
            RevocationReason::ProfileDisabled(_) | RevocationReason::EditionExpired(_, _) => false,
            RevocationReason::TokenRevoked(revoked) => revoked == token_id,
            RevocationReason::PrincipalDisabled(_)
            | RevocationReason::GrantRevoked(_)
            | RevocationReason::PrincipalPermissionsReduced(_) => {
                self.affected_principals.contains(&principal_id)
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevocationReason {
    ProfileDisabled(ProfileId),
    EditionExpired(ProfileId, EditionId),
    TokenRevoked(TokenId),
    PrincipalDisabled(PrincipalId),
    GrantRevoked(GrantId),
    PrincipalPermissionsReduced(PrincipalId),
}

struct EmptyPayload;

impl<'de> Deserialize<'de> for EmptyPayload {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct EmptyMapVisitor;

        impl<'de> serde::de::Visitor<'de> for EmptyMapVisitor {
            type Value = EmptyPayload;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an empty JSON object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                if map.next_key::<serde::de::IgnoredAny>()?.is_some() {
                    return Err(serde::de::Error::custom("unexpected event payload field"));
                }
                Ok(EmptyPayload)
            }
        }

        deserializer.deserialize_map(EmptyMapVisitor)
    }
}

impl WriteTx<'_> {
    /// Persist the event and capture its authorization target in the same savepoint.
    pub(crate) fn append_event(
        &mut self,
        actor_id: ActorId,
        event: Event,
    ) -> Result<(), StorageError> {
        let stored = insert_event(
            self.conn(),
            self.hub_id,
            self.history_id,
            self.now_ms(),
            self.config.event_ttl_ms,
            actor_id,
            event,
        )?;
        self.stage_event(stored);
        Ok(())
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "single SQL event insert helper shared with finish_active savepoint"
)]
pub(super) fn insert_event(
    conn: &Connection,
    hub_id: HubId,
    history_id: HistoryId,
    now: i64,
    event_ttl_ms: i64,
    actor_id: ActorId,
    event: Event,
) -> Result<StoredEvent, StorageError> {
    let kind = event.kind();
    let aggregate_id = event.aggregate_id();
    let mut auth = EventAuthTarget {
        kind,
        owner_principal_id: None,
        caller_principal_id: None,
        owner_at_accept: None,
        profile_id: None,
        edition_id: None,
        node_id: None,
        upstream_id: None,
    };
    let mut origin_history_id = None;
    let mut revision = None;
    let payload = match &event {
        Event::ExecutionStarted(payload)
        | Event::ExecutionFinished(payload)
        | Event::ExecutionCancelled(payload)
        | Event::ExecutionLateReceipt(payload) => {
            efferian_protocol::validate_error_code(payload.error_code.as_deref())
                .map_err(|_| StorageError::InvalidDatabase("invalid execution error code"))?;
            let mut stmt = conn.prepare_cached(
                "SELECT origin_history_id, caller_principal_id, owner_at_accept, profile_id,
                        edition_id, node_id, upstream_id, revision, tool_id, public_name, state
                 FROM executions WHERE execution_id = ?1",
            )?;
            let matches = stmt.query_row([payload.execution_id.to_string()], |row| {
                origin_history_id = Some(id::<HistoryId>(row, 0)?);
                auth.caller_principal_id = Some(id(row, 1)?);
                auth.owner_at_accept = opt_id(row, 2)?;
                auth.profile_id = opt_id(row, 3)?;
                auth.edition_id = opt_id(row, 4)?;
                auth.node_id = opt_id(row, 5)?;
                auth.upstream_id = opt_id(row, 6)?;
                revision = Some(row.get::<_, u64>(7)?);
                let state = scalar::<ExecutionState>(row, 10)?;
                // A late receipt reports the observed terminal state without
                // replacing the already recorded unknown outcome.
                let state_matches = if kind == EventKind::ExecutionLateReceipt {
                    state == ExecutionState::Unknown && payload.state.is_terminal()
                } else {
                    state == payload.state
                };
                Ok(state_matches
                    && payload.tool_id == id(row, 8)?
                    && payload.public_name == row.get_ref(9)?.as_str()?
                    && execution_matches(payload, &auth, origin_history_id, revision))
            })?;
            if !matches {
                return Err(StorageError::InvalidDatabase("event projection mismatch"));
            }
            serde_json::to_string(payload).map_err(json_write_error)?
        }
        Event::NodeConnected(node_id)
        | Event::NodeDisconnected(node_id)
        | Event::NodeRevoked(node_id) => {
            let mut stmt = conn
                .prepare_cached("SELECT managed_by_principal_id FROM nodes WHERE node_id = ?1")?;
            auth.owner_principal_id =
                stmt.query_row([node_id.to_string()], |row| opt_id(row, 0))?;
            auth.node_id = Some(*node_id);
            "{}".to_owned()
        }
        Event::ProfilePublished(profile_id) => {
            // Capture the active pointer in the same savepoint as the switch.
            // Catch-up must still work after GC has removed this edition.
            auth.edition_id = Some(
                conn.prepare_cached(
                    "SELECT e.edition_id FROM profiles p JOIN profile_editions e
                 ON e.profile_id = p.profile_id AND e.edition_id = p.active_edition_id
                 WHERE p.profile_id = ?1 AND e.history_id = ?2 AND e.version = p.last_version
                   AND e.archive_expires_at_ms IS NULL",
                )?
                .query_row(
                    params![profile_id.to_string(), history_id.to_string()],
                    |row| id(row, 0),
                )?,
            );
            auth.profile_id = Some(*profile_id);
            "{}".to_owned()
        }
        Event::PrincipalRevoked(principal_id) => {
            auth.owner_principal_id = Some(*principal_id);
            "{}".to_owned()
        }
        Event::TokenRevoked(token_id) => {
            let mut stmt =
                conn.prepare_cached("SELECT principal_id FROM auth_tokens WHERE token_id = ?1")?;
            auth.owner_principal_id =
                Some(stmt.query_row([token_id.to_string()], |row| id(row, 0))?);
            "{}".to_owned()
        }
    };

    let event_id = EventId::new();
    let aggregate_type = scalar_text(aggregate_id.aggregate_type())?;
    let seq = {
        let mut insert = conn.prepare_cached(
            "INSERT INTO events(event_id, history_id, origin_history_id, kind, aggregate_type,
                 aggregate_id, actor_id, owner_principal_id, caller_principal_id, owner_at_accept,
                 profile_id, edition_id, node_id, upstream_id, revision,
                 created_at_ms, expires_at_ms, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12,
                     ?13, ?14, ?15, ?16, ?17, ?18) RETURNING seq",
        )?;
        let seq = insert.query_row(
            params![
                event_id.to_string(),
                history_id.to_string(),
                origin_history_id.map(|id| id.to_string()),
                kind.as_str(),
                aggregate_type,
                aggregate_id.to_string(),
                actor_id.to_string(),
                auth.owner_principal_id.map(|id| id.to_string()),
                auth.caller_principal_id.map(|id| id.to_string()),
                auth.owner_at_accept.map(|id| id.to_string()),
                auth.profile_id.map(|id| id.to_string()),
                auth.edition_id.map(|id| id.to_string()),
                auth.node_id.map(|id| id.to_string()),
                auth.upstream_id.map(|id| id.to_string()),
                revision,
                now,
                now.saturating_add(event_ttl_ms),
                payload,
            ],
            |row| row.get::<_, i64>(0),
        )?;
        let mut update_head = conn.prepare_cached(
            "UPDATE hub_meta SET events_head_seq = MAX(events_head_seq, ?1) WHERE id = 1",
        )?;
        update_head.execute([seq])?;
        seq
    };
    Ok(StoredEvent {
        envelope: EventEnvelope {
            seq,
            event_id,
            source_id: hub_id,
            history_id,
            revision,
            actor_id,
            created_at_ms: now,
            event,
        },
        auth,
    })
}

#[derive(Debug)]
pub struct EventsPageRaw {
    pub items: Vec<StoredEvent>,
    pub history_id: HistoryId,
    pub access_revision: u64,
    pub(crate) started_after: i64,
    pub scanned_through: i64,
    pub oldest_available_seq: i64,
    pub latest_seq: i64,
    pub has_more: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum EventsReadError {
    #[error("invalid event cursor or page size")]
    InvalidCursor,
    #[error("event cursor requires resync (oldest {oldest_available_seq}, latest {latest_seq})")]
    ResyncRequired {
        oldest_available_seq: i64,
        latest_seq: i64,
    },
    #[error(transparent)]
    Storage(#[from] StorageError),
}

impl From<rusqlite::Error> for EventsReadError {
    fn from(error: rusqlite::Error) -> Self {
        StorageError::from(error).into()
    }
}

impl StorageHandle {
    #[cfg(test)]
    pub(crate) async fn read_events(
        &self,
        after: Option<i64>,
        upper_bound: Option<i64>,
        limit: u32,
    ) -> Result<EventsPageRaw, EventsReadError> {
        self.read_snapshot(move |conn| {
            Self::read_events_page_filtered(conn, after, upper_bound, limit, |_, _| true, |_| true)
        })
        .await
    }

    /// The caller refreshes authorization in this snapshot. Check scope and
    /// position against its bounds before decoding any rows, even on an empty page.
    pub(crate) fn read_events_page_filtered(
        conn: &Connection,
        after: Option<i64>,
        upper_bound: Option<i64>,
        limit: u32,
        accepts_scope: impl FnOnce(HubId, HistoryId) -> bool,
        accept: impl Fn(&EventAuthTarget) -> bool,
    ) -> Result<EventsPageRaw, EventsReadError> {
        if after.is_some_and(|seq| seq < 0)
            || !(1..=500).contains(&limit)
            || upper_bound.is_some_and(|upper| upper < after.unwrap_or(0))
        {
            return Err(EventsReadError::InvalidCursor);
        }

        let mut meta = conn.prepare_cached(
            "SELECT hub_id, history_id, MAX(history_floor_seq, events_pruned_through_seq),
                    events_head_seq, access_revision FROM hub_meta WHERE id = 1",
        )?;
        let (hub_id, history_id, floor, head, access_revision) = meta.query_row([], |row| {
            Ok((
                id(row, 0)?,
                id(row, 1)?,
                row.get::<_, i64>(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })?;
        let oldest_available_seq = floor.saturating_add(1);
        let after = after.unwrap_or(floor);
        let upper = upper_bound.unwrap_or(head);
        if !accepts_scope(hub_id, history_id) || after < floor || upper > head || after > upper {
            return Err(EventsReadError::ResyncRequired {
                oldest_available_seq,
                latest_seq: head,
            });
        }

        let mut stmt = conn.prepare_cached(
            "SELECT seq, event_id, origin_history_id, kind, aggregate_type, aggregate_id, actor_id,
                    created_at_ms, payload_json, owner_principal_id, caller_principal_id,
                    owner_at_accept, profile_id, edition_id, node_id, upstream_id, revision
             FROM events WHERE history_id = ?1 AND seq > ?2 AND seq <= ?3 ORDER BY seq LIMIT ?4",
        )?;
        let mut rows = stmt.query(params![history_id.to_string(), after, upper, limit])?;
        let mut items = Vec::new();
        let mut raw_count = 0usize;
        let mut last = upper;
        while let Some(row) = rows.next()? {
            raw_count += 1;
            last = row.get(0)?;
            let kind: EventKind = scalar(row, 3)?;
            let auth = EventAuthTarget {
                kind,
                owner_principal_id: opt_id(row, 9)?,
                caller_principal_id: opt_id(row, 10)?,
                owner_at_accept: opt_id(row, 11)?,
                profile_id: opt_id(row, 12)?,
                edition_id: opt_id(row, 13)?,
                node_id: opt_id(row, 14)?,
                upstream_id: opt_id(row, 15)?,
            };
            if accept(&auth) {
                items.push(read_event_with_auth(row, hub_id, history_id, auth)?);
            }
        }
        let has_more = raw_count == limit as usize && last < upper;
        Ok(EventsPageRaw {
            items,
            history_id,
            access_revision,
            started_after: after,
            scanned_through: if has_more { last } else { upper },
            oldest_available_seq,
            latest_seq: head,
            has_more,
        })
    }
}

/// A revocation receiver reports a terminal receive error on either a gap or
/// closure, so cached permissions cannot become usable again after a gap.
pub struct RevocationWatch {
    receiver: Option<broadcast::Receiver<std::sync::Arc<RevocationSignal>>>,
}

impl RevocationWatch {
    pub(super) fn new(receiver: broadcast::Receiver<std::sync::Arc<RevocationSignal>>) -> Self {
        Self {
            receiver: Some(receiver),
        }
    }

    pub async fn recv(
        &mut self,
    ) -> Result<std::sync::Arc<RevocationSignal>, broadcast::error::RecvError> {
        let receiver = self
            .receiver
            .as_mut()
            .ok_or(broadcast::error::RecvError::Closed)?;
        let result = receiver.recv().await;
        if result.is_err() {
            self.receiver = None;
        }
        result
    }

    pub fn try_recv(
        &mut self,
    ) -> Result<std::sync::Arc<RevocationSignal>, broadcast::error::TryRecvError> {
        use broadcast::error::TryRecvError;
        let receiver = self.receiver.as_mut().ok_or(TryRecvError::Closed)?;
        let result = receiver.try_recv();
        if matches!(result, Err(TryRecvError::Closed | TryRecvError::Lagged(_))) {
            self.receiver = None;
        }
        result
    }
}

fn execution_matches(
    payload: &ExecutionEventPayload,
    auth: &EventAuthTarget,
    origin: Option<HistoryId>,
    revision: Option<u64>,
) -> bool {
    origin == Some(payload.origin_history_id)
        && revision.is_some_and(|n| n > 0)
        && auth.caller_principal_id.is_some()
        && auth.owner_principal_id.is_none()
        && auth.node_id == payload.node_id
        && auth.upstream_id == payload.upstream_id
        && auth.profile_id == payload.profile_id
        && auth.edition_id == payload.edition_id
        && auth.node_id.is_some() != auth.upstream_id.is_some()
        && auth.profile_id.is_some() == auth.edition_id.is_some()
}

fn read_event_with_auth(
    row: &Row<'_>,
    source_id: HubId,
    history_id: HistoryId,
    auth: EventAuthTarget,
) -> rusqlite::Result<StoredEvent> {
    let seq: i64 = row.get(0)?;
    let event_id: EventId = id(row, 1)?;
    let origin = opt_id(row, 2)?;
    let kind = auth.kind;
    let aggregate_type: AggregateType = scalar(row, 4)?;
    let aggregate_id: AggregateId = id(row, 5)?;
    let actor_id: ActorId = id(row, 6)?;
    let created_at_ms: i64 = row.get(7)?;
    let payload_str = row.get_ref(8)?.as_str()?;
    let revision = row.get(16)?;

    if aggregate_type != aggregate_id.aggregate_type() {
        return Err(invalid_text_msg(
            4,
            "event aggregate type does not match the ID",
        ));
    }

    let event = match aggregate_id {
        AggregateId::Execution(exec_id) => {
            let payload: ExecutionEventPayload =
                serde_json::from_str(payload_str).map_err(|error| invalid_text(8, error))?;
            if payload.execution_id != exec_id
                || !execution_matches(&payload, &auth, origin, revision)
            {
                return Err(invalid_text_msg(8, "execution event projection mismatch"));
            }
            match kind {
                EventKind::ExecutionStarted => Event::ExecutionStarted(payload),
                EventKind::ExecutionFinished => Event::ExecutionFinished(payload),
                EventKind::ExecutionCancelled => Event::ExecutionCancelled(payload),
                EventKind::ExecutionLateReceipt => Event::ExecutionLateReceipt(payload),
                _ => return Err(invalid_text_msg(3, "invalid execution event kind")),
            }
        }
        _ => {
            let _: EmptyPayload =
                serde_json::from_str(payload_str).map_err(|error| invalid_text(8, error))?;
            if origin.is_some()
                || auth.caller_principal_id.is_some()
                || auth.owner_at_accept.is_some()
                || auth.upstream_id.is_some()
                || auth.edition_id.is_some() != (kind == EventKind::ProfilePublished)
            {
                return Err(invalid_text_msg(9, "unexpected execution projection"));
            }
            match (kind, aggregate_id) {
                (EventKind::NodeConnected, AggregateId::Node(id))
                    if auth.node_id == Some(id) && auth.profile_id.is_none() =>
                {
                    Event::NodeConnected(id)
                }
                (EventKind::NodeDisconnected, AggregateId::Node(id))
                    if auth.node_id == Some(id) && auth.profile_id.is_none() =>
                {
                    Event::NodeDisconnected(id)
                }
                (EventKind::NodeRevoked, AggregateId::Node(id))
                    if auth.node_id == Some(id) && auth.profile_id.is_none() =>
                {
                    Event::NodeRevoked(id)
                }
                (EventKind::ProfilePublished, AggregateId::Profile(id))
                    if auth.profile_id == Some(id)
                        && auth.node_id.is_none()
                        && auth.owner_principal_id.is_none() =>
                {
                    Event::ProfilePublished(id)
                }
                (EventKind::AuthRevoked, AggregateId::Principal(id))
                    if auth.owner_principal_id == Some(id)
                        && auth.node_id.is_none()
                        && auth.profile_id.is_none() =>
                {
                    Event::PrincipalRevoked(id)
                }
                (EventKind::AuthRevoked, AggregateId::Token(id))
                    if auth.owner_principal_id.is_some()
                        && auth.node_id.is_none()
                        && auth.profile_id.is_none() =>
                {
                    Event::TokenRevoked(id)
                }
                _ => {
                    return Err(invalid_text_msg(
                        3,
                        "event kind, aggregate or projection mismatch",
                    ));
                }
            }
        }
    };
    Ok(StoredEvent {
        envelope: EventEnvelope {
            seq,
            event_id,
            source_id,
            history_id,
            revision,
            actor_id,
            created_at_ms,
            event,
        },
        auth,
    })
}

pub(crate) fn id<T: FromStr>(row: &Row<'_>, column: usize) -> rusqlite::Result<T>
where
    T::Err: Error + Send + Sync + 'static,
{
    row.get_ref(column)?
        .as_str()?
        .parse()
        .map_err(|error| invalid_text(column, error))
}

pub(crate) fn opt_id<T: FromStr>(row: &Row<'_>, column: usize) -> rusqlite::Result<Option<T>>
where
    T::Err: Error + Send + Sync + 'static,
{
    if row.get_ref(column)? == rusqlite::types::ValueRef::Null {
        Ok(None)
    } else {
        id(row, column).map(Some)
    }
}

pub(crate) fn json<T: DeserializeOwned>(row: &Row<'_>, column: usize) -> rusqlite::Result<T> {
    serde_json::from_str(row.get_ref(column)?.as_str()?)
        .map_err(|error| invalid_text(column, error))
}

pub(crate) fn scalar<T: DeserializeOwned>(row: &Row<'_>, column: usize) -> rusqlite::Result<T> {
    let text = row.get_ref(column)?.as_str()?;
    T::deserialize(text.into_deserializer()).map_err(|error: DeError| invalid_text(column, error))
}

pub(crate) fn optional_scalar<T: DeserializeOwned>(
    row: &Row<'_>,
    column: usize,
) -> rusqlite::Result<Option<T>> {
    if row.get_ref(column)? == rusqlite::types::ValueRef::Null {
        Ok(None)
    } else {
        scalar(row, column).map(Some)
    }
}

pub(crate) fn scalar_text<T: serde::Serialize>(value: T) -> rusqlite::Result<String> {
    match serde_json::to_value(value).map_err(json_write_error)? {
        serde_json::Value::String(text) => Ok(text),
        _ => Err(rusqlite::Error::ToSqlConversionFailure(Box::new(
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "expected string scalar serialization",
            ),
        ))),
    }
}

pub(super) fn json_write_error(error: serde_json::Error) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(Box::new(error))
}

fn invalid_text(index: usize, error: impl Error + Send + Sync + 'static) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(index, Type::Text, Box::new(error))
}

pub(crate) fn invalid_text_msg(index: usize, message: &'static str) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        index,
        Type::Text,
        Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            message,
        )),
    )
}
