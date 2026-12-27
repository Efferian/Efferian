//! Opaque continuation positions. A cursor identifies a query, never authorizes it.
use std::collections::{BTreeMap, HashSet};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    API_CONTRACT_VERSION, DigestError, EventKind, HistoryId, HubId, PrincipalId,
    canonical_json_sha256, digest::is_sha256_hex,
};

pub const MAX_CURSOR_BYTES: usize = 512;
const PREFIX: &str = "cur2_";

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CursorError {
    #[error("invalid cursor format")]
    InvalidFormat,
    #[error("cursor belongs to a different history or query")]
    StaleOrMismatched,
}

pub fn event_scope_digest(kinds: Option<&HashSet<EventKind>>) -> Result<String, DigestError> {
    let kinds = kinds.map(|kinds| {
        let mut names: Vec<_> = kinds.iter().map(|kind| kind.as_str()).collect();
        names.sort_unstable();
        names
    });
    canonical_json_sha256(&json!({"route": "events", "kinds": kinds}))
}

pub fn page_scope_digest(
    route: &str,
    filters: &BTreeMap<&str, &str>,
) -> Result<String, DigestError> {
    canonical_json_sha256(&json!({"route": route, "filters": filters}))
}

// Flat scalar fields in canonical key order. Borrow strings on each event sent
// and own them only on input. Exactly one of after_id and seq must be present.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireCursor<S> {
    #[serde(skip_serializing_if = "Option::is_none")]
    after_id: Option<S>,
    history_id: HistoryId,
    hub_id: HubId,
    scope_digest: S,
    #[serde(skip_serializing_if = "Option::is_none")]
    seq: Option<i64>,
    subject: PrincipalId,
    v: u32,
}

impl<S: AsRef<str> + Serialize> WireCursor<S> {
    fn canonical_bytes(&self) -> Result<Vec<u8>, CursorError> {
        let valid_position = match (&self.after_id, self.seq) {
            (None, Some(seq)) => seq >= 0,
            (Some(id), None) => {
                let id = id.as_ref();
                (1..=128).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_graphic())
            }
            _ => false,
        };
        if self.v != API_CONTRACT_VERSION
            || !is_sha256_hex(self.scope_digest.as_ref())
            || !valid_position
        {
            return Err(CursorError::InvalidFormat);
        }
        serde_json::to_vec(self).map_err(|_| CursorError::InvalidFormat)
    }

    fn encode(&self) -> Result<String, CursorError> {
        let mut token = String::with_capacity(MAX_CURSOR_BYTES);
        token.push_str(PREFIX);
        URL_SAFE_NO_PAD.encode_string(self.canonical_bytes()?, &mut token);
        if token.len() > MAX_CURSOR_BYTES {
            return Err(CursorError::InvalidFormat);
        }
        Ok(token)
    }

    fn validate_scope(
        &self,
        hub_id: HubId,
        history_id: HistoryId,
        subject: PrincipalId,
        scope_digest: &str,
    ) -> Result<(), CursorError> {
        if self.hub_id != hub_id
            || self.history_id != history_id
            || self.subject != subject
            || self.scope_digest.as_ref() != scope_digest
        {
            return Err(CursorError::StaleOrMismatched);
        }
        Ok(())
    }
}

impl WireCursor<String> {
    fn parse(token: &str) -> Result<Self, CursorError> {
        if token.len() > MAX_CURSOR_BYTES {
            return Err(CursorError::InvalidFormat);
        }
        let raw = token
            .strip_prefix(PREFIX)
            .ok_or(CursorError::InvalidFormat)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(raw)
            .map_err(|_| CursorError::InvalidFormat)?;
        let wire: Self = serde_json::from_slice(&bytes).map_err(|_| CursorError::InvalidFormat)?;
        if wire.canonical_bytes()? != bytes {
            return Err(CursorError::InvalidFormat);
        }
        Ok(wire)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventCursor {
    pub hub_id: HubId,
    pub history_id: HistoryId,
    pub subject: PrincipalId,
    pub scope_digest: String,
    pub seq: i64,
}

impl EventCursor {
    fn wire(&self) -> WireCursor<&str> {
        WireCursor {
            after_id: None,
            history_id: self.history_id,
            hub_id: self.hub_id,
            scope_digest: &self.scope_digest,
            seq: Some(self.seq),
            subject: self.subject,
            v: API_CONTRACT_VERSION,
        }
    }

    pub fn encode(&self) -> Result<String, CursorError> {
        self.wire().encode()
    }

    pub fn parse(token: &str) -> Result<Self, CursorError> {
        let wire = WireCursor::parse(token)?;
        Ok(Self {
            hub_id: wire.hub_id,
            history_id: wire.history_id,
            subject: wire.subject,
            scope_digest: wire.scope_digest,
            seq: wire.seq.ok_or(CursorError::InvalidFormat)?,
        })
    }

    pub fn validate_scope(
        &self,
        hub_id: HubId,
        history_id: HistoryId,
        subject: PrincipalId,
        scope_digest: &str,
    ) -> Result<i64, CursorError> {
        self.wire()
            .validate_scope(hub_id, history_id, subject, scope_digest)?;
        Ok(self.seq)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageCursor {
    pub hub_id: HubId,
    pub history_id: HistoryId,
    pub subject: PrincipalId,
    pub scope_digest: String,
    pub after_id: String,
}

impl PageCursor {
    fn wire(&self) -> WireCursor<&str> {
        WireCursor {
            after_id: Some(&self.after_id),
            history_id: self.history_id,
            hub_id: self.hub_id,
            scope_digest: &self.scope_digest,
            seq: None,
            subject: self.subject,
            v: API_CONTRACT_VERSION,
        }
    }

    pub fn encode(&self) -> Result<String, CursorError> {
        self.wire().encode()
    }

    pub fn parse(token: &str) -> Result<Self, CursorError> {
        let wire = WireCursor::parse(token)?;
        Ok(Self {
            hub_id: wire.hub_id,
            history_id: wire.history_id,
            subject: wire.subject,
            scope_digest: wire.scope_digest,
            after_id: wire.after_id.ok_or(CursorError::InvalidFormat)?,
        })
    }

    pub fn validate_scope(
        &self,
        hub_id: HubId,
        history_id: HistoryId,
        subject: PrincipalId,
        scope_digest: &str,
    ) -> Result<&str, CursorError> {
        self.wire()
            .validate_scope(hub_id, history_id, subject, scope_digest)?;
        Ok(&self.after_id)
    }
}
