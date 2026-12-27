use std::collections::{BTreeMap, HashSet};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use efferian_protocol::*;
use serde_json::json;

type Result = std::result::Result<(), Box<dyn std::error::Error>>;

fn token(raw: &[u8]) -> String {
    format!("cur2_{}", URL_SAFE_NO_PAD.encode(raw))
}

#[test]
fn event_cursor_roundtrip_and_rejections() -> Result {
    let cursor = EventCursor {
        hub_id: HubId::new(),
        history_id: HistoryId::new(),
        subject: PrincipalId::new_user(),
        scope_digest: event_scope_digest(None)?,
        seq: 7,
    };
    let expected = json!({
        "subject":cursor.subject, "seq":7, "history_id":cursor.history_id,
        "hub_id":cursor.hub_id, "scope_digest":cursor.scope_digest, "v":2
    });
    let encoded = cursor.encode()?;
    let canonical = String::from_utf8(canonical_json_bytes(&expected)?)?;
    assert_eq!(encoded, token(canonical.as_bytes()));
    assert_eq!(EventCursor::parse(&encoded)?, cursor);
    assert_eq!(PageCursor::parse(&encoded), Err(CursorError::InvalidFormat));
    let check =
        |hub, history, subject, scope: &str| cursor.validate_scope(hub, history, subject, scope);
    let (hub, history, subject, scope) = (
        cursor.hub_id,
        cursor.history_id,
        cursor.subject,
        cursor.scope_digest.as_str(),
    );
    assert_eq!(check(hub, history, subject, scope), Ok(7));
    for result in [
        check(HubId::new(), history, subject, scope),
        check(hub, HistoryId::new(), subject, scope),
        check(hub, history, PrincipalId::new_user(), scope),
        check(hub, history, subject, &"1".repeat(64)),
    ] {
        assert_eq!(result, Err(CursorError::StaleOrMismatched));
    }

    // The final byte '}' is encoded as fQ. Changing Q to R adds non-zero
    // trailing bits but would decode to the same bytes with a lax parser.
    let bad_bits = format!(
        "{}R",
        encoded.strip_suffix('Q').ok_or("trailing bits fixture")?
    );
    for raw in [
        &bad_bits,
        "7",
        "0",
        "cur1_AAAA",
        "cur2_",
        "cur2_invalid+$",
        &format!("{encoded}="),
        &format!(" {encoded}"),
        &"a".repeat(513),
        &token(b"[]"),
        &token(b"{}"),
        &token(format!("{canonical} ").as_bytes()),
        &token(format!("{canonical}{{}}").as_bytes()),
        &token(
            canonical
                .replace("\"seq\":7", "\"seq\":7,\"seq\":7")
                .as_bytes(),
        ),
        &token(serde_json::to_string(&expected)?.as_bytes()),
    ] {
        assert_eq!(
            EventCursor::parse(raw),
            Err(CursorError::InvalidFormat),
            "{raw}"
        );
    }
    for (field, invalid) in [
        ("v", json!(1)),
        ("seq", json!(-1)),
        ("seq", json!("7")),
        ("seq", json!(null)),
        ("scope_digest", json!("G".repeat(64))),
        ("scope_digest", json!("1".repeat(63))),
        ("extra", json!(true)),
        ("after_id", json!(null)),
        ("after_id", json!("also-a-position")),
    ] {
        let mut bad = expected.clone();
        bad[field] = invalid;
        let raw = token(&canonical_json_bytes(&bad)?);
        assert_eq!(
            EventCursor::parse(&raw),
            Err(CursorError::InvalidFormat),
            "{field}"
        );
    }
    for seq in [0, i64::MAX] {
        let valid = EventCursor {
            seq,
            ..cursor.clone()
        };
        assert_eq!(EventCursor::parse(&valid.encode()?)?, valid);
    }
    assert_eq!(
        EventCursor {
            seq: -1,
            ..cursor.clone()
        }
        .encode(),
        Err(CursorError::InvalidFormat)
    );
    assert_eq!(
        EventCursor {
            scope_digest: "A".repeat(64),
            ..cursor
        }
        .encode(),
        Err(CursorError::InvalidFormat)
    );
    Ok(())
}

#[test]
fn page_cursor_roundtrip_and_rejections() -> Result {
    let principal = PrincipalId::new_user().to_string();
    let filters = BTreeMap::from([("principal_id", principal.as_str())]);
    let cursor = PageCursor {
        hub_id: HubId::new(),
        history_id: HistoryId::new(),
        subject: PrincipalId::new_user(),
        scope_digest: page_scope_digest("tokens", &filters)?,
        after_id: TokenId::new_service().to_string(),
    };
    let expected = json!({
        "subject":cursor.subject, "after_id":cursor.after_id, "history_id":cursor.history_id,
        "hub_id":cursor.hub_id, "scope_digest":cursor.scope_digest, "v":2
    });
    let encoded = cursor.encode()?;
    assert_eq!(encoded, token(&canonical_json_bytes(&expected)?));
    assert_eq!(PageCursor::parse(&encoded)?, cursor);
    assert_eq!(
        EventCursor::parse(&encoded),
        Err(CursorError::InvalidFormat)
    );
    let (hub, history, subject, scope) = (
        cursor.hub_id,
        cursor.history_id,
        cursor.subject,
        cursor.scope_digest.as_str(),
    );
    assert_eq!(
        cursor.validate_scope(hub, history, subject, scope)?,
        cursor.after_id
    );
    for result in [
        cursor.validate_scope(HubId::new(), history, subject, scope),
        cursor.validate_scope(hub, HistoryId::new(), subject, scope),
        cursor.validate_scope(hub, history, PrincipalId::new_user(), scope),
        cursor.validate_scope(
            hub,
            history,
            subject,
            &page_scope_digest("tokens", &BTreeMap::new())?,
        ),
        cursor.validate_scope(
            hub,
            history,
            subject,
            &page_scope_digest("principals", &filters)?,
        ),
        cursor.validate_scope(
            hub,
            history,
            subject,
            &page_scope_digest("tokens", &BTreeMap::from([("principal_id", "different")]))?,
        ),
    ] {
        assert_eq!(result, Err(CursorError::StaleOrMismatched));
    }
    for id in [&cursor.after_id, &principal, &NodeId::new().to_string()] {
        assert_eq!(PageCursor::parse(id), Err(CursorError::InvalidFormat));
    }
    let at_limit = PageCursor {
        after_id: "a".repeat(127),
        ..cursor.clone()
    };
    let encoded = at_limit.encode()?;
    assert_eq!(encoded.len(), MAX_CURSOR_BYTES);
    assert_eq!(PageCursor::parse(&encoded)?, at_limit);
    for after_id in [
        "",
        " ",
        "line\nbreak",
        "a\u{7f}",
        "é",
        &"a".repeat(128),
        &"a".repeat(129),
    ] {
        let bad = PageCursor {
            after_id: after_id.to_owned(),
            ..cursor.clone()
        };
        assert_eq!(bad.encode(), Err(CursorError::InvalidFormat));
        let mut raw = expected.clone();
        raw["after_id"] = json!(after_id);
        assert_eq!(
            PageCursor::parse(&token(&canonical_json_bytes(&raw)?)),
            Err(CursorError::InvalidFormat)
        );
    }
    Ok(())
}

#[test]
fn event_scopes_sort_and_deduplicate_kinds_but_preserve_filter_presence() -> Result {
    let kinds = HashSet::from([EventKind::AuthRevoked, EventKind::ExecutionStarted]);
    let alternate = HashSet::from([
        EventKind::ExecutionStarted,
        EventKind::AuthRevoked,
        EventKind::AuthRevoked,
    ]);
    let digest = event_scope_digest(Some(&kinds))?;
    assert_eq!(digest, event_scope_digest(Some(&alternate))?);
    assert_eq!(
        digest,
        canonical_json_sha256(
            &json!({"route":"events","kinds":["auth.revoked","execution.started"]})
        )?
    );
    let unfiltered = event_scope_digest(None)?;
    assert_eq!(
        unfiltered,
        canonical_json_sha256(&json!({"route":"events","kinds":null}))?
    );
    assert_ne!(digest, unfiltered);
    assert_ne!(
        unfiltered,
        event_scope_digest(Some(&HashSet::from([
            EventKind::AuthRevoked,
            EventKind::ExecutionStarted,
            EventKind::ExecutionFinished,
            EventKind::ExecutionCancelled,
            EventKind::ExecutionLateReceipt,
            EventKind::NodeConnected,
            EventKind::NodeDisconnected,
            EventKind::NodeRevoked,
            EventKind::ProfilePublished,
        ])))?
    );
    Ok(())
}
