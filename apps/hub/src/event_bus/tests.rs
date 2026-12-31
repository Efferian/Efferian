use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::response::Response;
use efferian_protocol::{
    API_CONTRACT_VERSION, ActorId, Event, EventCursor, EventStreamFrame, ExecutionEventPayload,
    ExecutionId, ExecutionState, HEADER_CONTRACT_VERSION, HEADER_HUB_ID, HistoryId, HubId, NodeId,
    PrincipalId, ProfileId, RequestId, TokenId, ToolId,
};
use futures_util::FutureExt;
use http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use rusqlite::params;
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tokio::time::{advance, pause, timeout};
use tower_service::Service;

use crate::config::Config;
use crate::storage::{RevocationReason, RevocationSignal, StorageError, WriteTxError};
use crate::test_support::{TestHub, TestResult};

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

async fn open_stream(hub: &TestHub, path: &str, token: &str) -> TestResult<Response> {
    Ok(hub
        .router
        .clone()
        .call(
            Request::builder()
                .uri(path)
                .header("host", "localhost:8080")
                .header(HEADER_CONTRACT_VERSION, API_CONTRACT_VERSION.to_string())
                .header(HEADER_HUB_ID, hub.state.storage.hub_id().to_string())
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())?,
        )
        .await?)
}

async fn stream(hub: &TestHub, path: &str, token: &str) -> TestResult<Body> {
    let response = open_stream(hub, path, token).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "application/x-ndjson");
    assert_eq!(response.headers()["x-accel-buffering"], "no");
    assert_eq!(response.headers()["cache-control"], "no-store");
    Ok(response.into_body())
}

async fn ndjson(body: &mut Body) -> TestResult<Option<Value>> {
    decode_frame(timeout(TEST_TIMEOUT, body.frame()).await?)
}

fn decode_frame(
    frame: Option<Result<hyper::body::Frame<bytes::Bytes>, axum::Error>>,
) -> TestResult<Option<Value>> {
    let Some(frame) = frame.transpose()? else {
        return Ok(None);
    };
    let bytes = frame.into_data().map_err(|_| "expected a data frame")?;
    assert!(bytes.ends_with(b"\n"));
    let _: EventStreamFrame = serde_json::from_slice(&bytes)?;
    Ok(Some(serde_json::from_slice(&bytes)?))
}

async fn append(hub: &TestHub, events: impl IntoIterator<Item = Event>) -> TestResult {
    let actor = ActorId::Hub(*hub.state.storage.hub_id());
    let events: Vec<_> = events.into_iter().collect();
    let author = hub.admin_id;
    hub.state
        .storage
        .execute_work::<_, Infallible, _>(0, move |tx| {
            for event in events {
                if let Event::ProfilePublished(profile) = &event {
                    let edition = efferian_protocol::EditionId::new().to_string();
                    let key = profile.to_string();
                    if tx.conn().execute(
                        "INSERT INTO profiles(profile_id, slug, active_edition_id, last_edition_id,
                            last_version, created_at_ms, updated_at_ms)
                         VALUES (?1, ?1, ?2, ?2, 1, 0, 0) ON CONFLICT(profile_id) DO NOTHING",
                        params![key, edition],
                    )? == 1 {
                        tx.conn().execute(
                            "INSERT INTO profile_editions(edition_id, profile_id, history_id, version,
                                discovery_mode, published_by, published_at_ms, bindings_json, dependencies_json)
                             VALUES (?1, ?2, ?3, 1, 'full', ?4, 0, '[]', '{}')",
                            params![edition, key, tx.history_id.to_string(), author.to_string()],
                        )?;
                    }
                }
                tx.append_event(actor, event)?;
            }
            Ok(())
        })
        .await?;
    Ok(())
}

async fn mint(
    hub: &TestHub,
    principal: PrincipalId,
    expires_at_ms: Option<i64>,
) -> TestResult<(TokenId, String)> {
    let (status, result) = hub
        .request_admin(
            Method::POST,
            "/v1/tokens",
            Some(json!({
                "principal_id": principal,
                "label": "events",
                "expires_at_ms": expires_at_ms
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{result}");
    let token_id = serde_json::from_value(result["token_id"].clone())?;
    let token = result["token"].as_str().ok_or("missing token")?.to_owned();
    Ok((token_id, token))
}

async fn create_principal(hub: &TestHub, name: &str, definition: Value) -> TestResult<PrincipalId> {
    let (status, result) = hub
        .request_admin(
            Method::PUT,
            &format!("/v1/principals/{name}"),
            Some(definition),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{result}");
    Ok(serde_json::from_value(
        result["principal"]["principal_id"].clone(),
    )?)
}

async fn prune_through(hub: &TestHub, cursor: i64) -> TestResult {
    // Commit a deterministic prefix prune without changing the real broadcaster.
    hub.write(move |conn| {
        conn.execute("DELETE FROM events WHERE seq <= ?1", [cursor])?;
        conn.execute(
            "UPDATE hub_meta SET events_pruned_through_seq = ?1 WHERE id = 1",
            [cursor],
        )?;
        Ok(())
    })
    .await
}

fn cursor(value: &Value) -> TestResult<EventCursor> {
    Ok(EventCursor::parse(value.as_str().ok_or("missing cursor")?)?)
}

async fn assert_resync(
    hub: &TestHub,
    token: &str,
    after: &EventCursor,
    kinds: &str,
    oldest: i64,
    latest: i64,
) -> TestResult {
    for path in ["/v1/events", "/v1/events/stream"] {
        let uri = format!("{path}?after={}{kinds}", after.encode()?);
        let (status, problem) =
            timeout(TEST_TIMEOUT, hub.request(Method::GET, &uri, token, None)).await??;
        assert_eq!(status, StatusCode::GONE, "{path}: {problem}");
        assert_eq!(problem["code"], "resync_required");
        assert_eq!(
            problem["extensions"],
            json!({"oldest_available_seq": oldest, "latest_seq": latest})
        );
    }
    Ok(())
}

#[tokio::test]
async fn json_and_ndjson_advance_past_hidden_events() -> TestResult {
    let hub = TestHub::start("event-pages", Config::default(), 10_000).await?;
    let member = create_principal(&hub, "member", json!({"kind": "member"})).await?;
    let (_, token) = mint(&hub, member, None).await?;
    let (status, empty) = hub.request(Method::GET, "/v1/events", &token, None).await?;
    assert_eq!(status, StatusCode::OK);
    let initial = cursor(&empty["next_cursor"])?;
    assert_eq!(initial.seq, 0);
    assert_eq!(initial.subject, member);
    assert_eq!(initial.history_id, *hub.state.storage.history_id());
    assert_eq!(initial.hub_id, *hub.state.storage.hub_id());
    assert_eq!(
        empty,
        json!({
            "items": [], "next_cursor": initial.encode()?, "head_cursor": initial.encode()?,
            "access_revision": 1, "oldest_available_seq": 1, "latest_seq": 0, "has_more": false
        })
    );

    let visible = Event::PrincipalRevoked(member);
    let hidden = Event::PrincipalRevoked(hub.admin_id);
    append(&hub, [visible.clone(), hidden, visible.clone()]).await?;

    let (status, all) = hub.request(Method::GET, "/v1/events", &token, None).await?;
    assert_eq!(status, StatusCode::OK);
    let items = all["items"].as_array().ok_or("missing events")?;
    assert_eq!(
        items.iter().map(|event| &event["seq"]).collect::<Vec<_>>(),
        [&json!(1), &json!(3)]
    );
    assert_eq!(cursor(&all["next_cursor"])?.seq, 3);
    assert_eq!(all["head_cursor"], all["next_cursor"]);
    let (_, first) = hub
        .request(Method::GET, "/v1/events?limit=1", &token, None)
        .await?;
    let uri = format!(
        "/v1/events?after={}&limit=1",
        cursor(&first["next_cursor"])?.encode()?
    );
    let (status, page) = hub.request(Method::GET, &uri, &token, None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["items"], json!([]));
    assert_eq!(cursor(&page["next_cursor"])?.seq, 2);
    assert_eq!(page["head_cursor"], all["head_cursor"]);
    assert_eq!(page["has_more"], true);
    let uri = format!(
        "/v1/events?after={}",
        cursor(&page["next_cursor"])?.encode()?
    );
    let (_, final_page) = hub.request(Method::GET, &uri, &token, None).await?;
    assert_eq!(final_page["items"], json!([items[1]]));
    assert_eq!(final_page["has_more"], false);

    let mut body = stream(
        &hub,
        "/v1/events/stream?kinds=profile.published,auth.revoked",
        &token,
    )
    .await?;
    append(&hub, [visible]).await?;
    for event in items {
        let frame = ndjson(&mut body).await?.ok_or("expected event")?;
        assert_eq!(&frame["event"], event);
        let after = cursor(&frame["next_cursor"])?;
        assert_eq!(after.seq, event["seq"].as_i64().ok_or("missing seq")?);
        assert_eq!(after.subject, member);
        assert_ne!(after.scope_digest, initial.scope_digest);
        let uri = format!(
            "/v1/events?after={}&kinds=auth.revoked,profile.published,auth.revoked",
            after.encode()?
        );
        let (status, next) = hub.request(Method::GET, &uri, &token, None).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(next["latest_seq"], 4);
    }
    let live = ndjson(&mut body).await?.ok_or("expected event")?;
    assert_eq!(live["event"]["seq"], 4);
    assert_eq!(cursor(&live["next_cursor"])?.seq, 4);
    drop(body);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn events_cursor_scope_mismatch() -> TestResult {
    let hub = TestHub::start("event-scope", Config::default(), 10_000).await?;
    let member = create_principal(&hub, "member", json!({"kind": "member"})).await?;
    let (_, token) = mint(&hub, member, None).await?;
    let (_, page) = hub
        .request_admin(Method::GET, "/v1/events?kinds=auth.revoked", None)
        .await?;
    let after = cursor(&page["next_cursor"])?;
    let (_, sibling) = mint(&hub, hub.admin_id, None).await?;
    let uri = format!("/v1/events?after={}&kinds=auth.revoked", after.encode()?);
    let (status, same_subject) = hub.request(Method::GET, &uri, &sibling, None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(same_subject, page);
    assert_resync(&hub, &hub.admin_token, &after, "", 1, 0).await?;
    assert_resync(&hub, &token, &after, "&kinds=auth.revoked", 1, 0).await?;
    let other = EventCursor {
        hub_id: HubId::new(),
        ..after
    };
    assert_resync(&hub, &hub.admin_token, &other, "&kinds=auth.revoked", 1, 0).await?;

    for suffix in [
        "after=-1",
        "after=0",
        "after=7",
        "after=cur2_broken",
        "kinds=",
        "kinds=unknown",
        "kinds=auth.revoked,",
        "kinds=%20auth.revoked",
    ] {
        for path in ["/v1/events", "/v1/events/stream"] {
            let uri = format!("{path}?{suffix}");
            let (status, problem) =
                timeout(TEST_TIMEOUT, hub.request(Method::GET, &uri, &token, None)).await??;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {problem}");
            assert_eq!(problem["code"], "invalid_input");
        }
    }
    for suffix in ["limit=0", "limit=501"] {
        let (status, _) = hub
            .request(Method::GET, &format!("/v1/events?{suffix}"), &token, None)
            .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn history_only_control_and_floor() -> TestResult {
    let hub = TestHub::start("event-history", Config::default(), 10_000).await?;
    let token = &hub.admin_token;
    append(
        &hub,
        std::iter::repeat_n(Event::PrincipalRevoked(hub.admin_id), 9),
    )
    .await?;
    let (_, first) = hub
        .request_admin(Method::GET, "/v1/events?limit=7", None)
        .await?;
    let position = cursor(&first["next_cursor"])?;
    let history = position.history_id;
    assert_eq!(position.seq, 7);
    assert_eq!(cursor(&first["head_cursor"])?.seq, 9);
    assert_eq!(first["has_more"], true);
    assert_eq!(first["access_revision"], 0);
    // Keep Hub, caller, filter and sequence identical, changing only history.
    let old_history = HistoryId::new();
    let stale = EventCursor {
        history_id: old_history,
        ..position.clone()
    };
    assert_resync(&hub, token, &stale, "", 1, 9).await?;
    let uri = format!("/v1/events?after={}", position.encode()?);
    let (_, tail) = hub.request_admin(Method::GET, &uri, None).await?;
    assert_eq!(tail["items"][0]["seq"], 8);
    assert_eq!(tail["items"][1]["seq"], 9);
    assert_eq!(tail["items"][1]["history_id"], history.to_string());
    assert_eq!(tail["next_cursor"], first["head_cursor"]);
    let uri = format!("/v1/events/stream?after={}", position.encode()?);
    let mut body = stream(&hub, &uri, token).await?;
    for seq in [8, 9] {
        let frame = ndjson(&mut body).await?.ok_or("missing tail event")?;
        assert_eq!(frame["event"]["seq"], seq);
        assert_eq!(cursor(&frame["next_cursor"])?.seq, seq);
    }
    drop(body);

    hub.write(move |conn| {
        conn.execute("UPDATE hub_meta SET history_floor_seq = 4 WHERE id = 1", [])?;
        // A foreign row in the selected range must not appear in either feed.
        conn.execute(
            "UPDATE events SET history_id = ?1 WHERE seq = 5",
            [old_history.to_string()],
        )?;
        Ok(())
    })
    .await?;
    for seq in [0, 3, 10] {
        let cursor = EventCursor {
            seq,
            ..position.clone()
        };
        assert_resync(&hub, token, &cursor, "", 5, 9).await?;
    }
    let floor = EventCursor {
        seq: 4,
        ..position.clone()
    };
    let (_, from_start) = hub.request_admin(Method::GET, "/v1/events", None).await?;
    let (_, at_floor) = hub
        .request_admin(
            Method::GET,
            &format!("/v1/events?after={}", floor.encode()?),
            None,
        )
        .await?;
    assert_eq!(from_start, at_floor);
    assert_eq!(from_start["items"][0]["seq"], 6);
    let mut body = stream(&hub, "/v1/events/stream", token).await?;
    assert_eq!(
        ndjson(&mut body).await?.ok_or("missing first")?["event"]["seq"],
        6
    );
    drop(body);
    prune_through(&hub, 7).await?;
    assert_resync(&hub, token, &floor, "", 8, 9).await?;
    let (_, from_prune) = hub.request_admin(Method::GET, "/v1/events", None).await?;
    assert_eq!(from_prune["items"], tail["items"]);
    assert_eq!(from_prune["oldest_available_seq"], 8);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn foreign_broadcast_cannot_advance_a_stream_and_duplicates_are_skipped() -> TestResult {
    use crate::vault::auth::{ParsedBearer, authenticate_api};

    let hub = TestHub::start("event-foreign", Config::default(), 10_000).await?;
    let request = Request::builder()
        .header("authorization", format!("Bearer {}", hub.admin_token))
        .body(())?;
    let bearer = ParsedBearer::from_headers(request.headers())?;
    let vault = Arc::clone(&hub.state.vault);
    let auth = hub
        .state
        .storage
        .read_auth_snapshot(move |conn| authenticate_api(&vault, conn, bearer, 10_000))
        .await?;
    let reader = super::EventReader::new(&hub.state, auth.credential, None, true)?;
    let mut published = hub.state.storage.subscribe_events()?;
    let (sender, events) = tokio::sync::broadcast::channel(8);
    let initial = reader.first_page(None, 500).await?;
    let mut body = super::stream::body(
        reader,
        hub.state.shutdown_receiver(),
        hub.state.storage.subscribe_revocations()?,
        events,
        initial,
    );
    append(
        &hub,
        [
            Event::PrincipalRevoked(hub.admin_id),
            Event::ProfilePublished(ProfileId::new()),
        ],
    )
    .await?;
    let first = published.recv().await?;
    let second = published.recv().await?;
    let mut foreign = (*first).clone();
    foreign.envelope.history_id = HistoryId::new();
    foreign.envelope.seq = 20;
    sender.send(Arc::new(foreign))?;
    sender.send(Arc::clone(&first))?;
    sender.send(first)?;
    sender.send(second)?;
    drop(sender);
    for seq in [1, 2] {
        let frame = ndjson(&mut body).await?.ok_or("missing event")?;
        assert_eq!(frame["event"]["seq"], seq);
        let cursor = cursor(&frame["next_cursor"])?;
        assert_eq!(cursor.history_id, *hub.state.storage.history_id());
        assert_eq!(cursor.seq, seq);
    }
    assert_eq!(ndjson(&mut body).await?, None);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn broadcast_lag_catches_up_or_resyncs_even_from_zero() -> TestResult {
    let hub = TestHub::start("event-lag", Config::default(), 10_000).await?;
    let path = "/v1/events/stream?kinds=profile.published";
    let mut recoverable = stream(&hub, path, &hub.admin_token).await?;
    let mut gapped = stream(&hub, path, &hub.admin_token).await?;

    let hidden = Event::PrincipalRevoked(hub.admin_id);
    let visible = Event::ProfilePublished(ProfileId::new());
    let events = std::iter::repeat_n(hidden, 1_025).chain([visible.clone()]);
    append(&hub, events).await?;
    assert_eq!(
        ndjson(&mut recoverable)
            .await?
            .ok_or("expected recovered frame")?["event"]["seq"],
        1_026
    );
    append(&hub, [visible]).await?;
    assert_eq!(
        ndjson(&mut recoverable)
            .await?
            .ok_or("expected live frame")?["event"]["seq"],
        1_027
    );
    drop(recoverable);

    prune_through(&hub, 1).await?;
    assert_eq!(
        ndjson(&mut gapped).await?,
        Some(json!({"type": "resync_required", "oldest_available_seq": 2, "latest_seq": 1_027}))
    );
    assert_eq!(ndjson(&mut gapped).await?, None);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn revocation_before_broadcast_and_buffered_send() -> TestResult {
    for mode in ["buffered", "live", "lagged"] {
        let hub = TestHub::start("event-refresh", Config::default(), 10_000).await?;
        let (first, reduced) = mint(&hub, hub.admin_id, None).await?;
        let (second, expanded) = mint(&hub, hub.admin_id, None).await?;
        let (third, revoked) = mint(&hub, hub.admin_id, None).await?;
        hub.write(move |conn| {
            conn.execute(
                "UPDATE auth_tokens SET limits_json = '[]' WHERE token_id = ?1",
                [second.to_string()],
            )?;
            Ok(())
        })
        .await?;
        let hidden = Event::ProfilePublished(ProfileId::new());
        if mode == "buffered" {
            append(&hub, [hidden.clone()]).await?;
        }
        let mut restricted = stream(&hub, "/v1/events/stream", &reduced).await?;
        let mut widened = stream(&hub, "/v1/events/stream", &expanded).await?;
        let mut closed = stream(&hub, "/v1/events/stream", &revoked).await?;

        // Model the interval between COMMIT and notification. No access_revision
        // change, no signal, and no lag unless deliberately induced below.
        hub.write(move |conn| {
            conn.execute(
                "UPDATE auth_tokens SET limits_json = '[]' WHERE token_id = ?1",
                [first.to_string()],
            )?;
            conn.execute(
                "UPDATE auth_tokens SET limits_json = NULL WHERE token_id = ?1",
                [second.to_string()],
            )?;
            conn.execute(
                "UPDATE auth_tokens SET revoked_at_ms = 10000 WHERE token_id = ?1",
                [third.to_string()],
            )?;
            Ok(())
        })
        .await?;
        let count = if mode == "lagged" { 1_025 } else { 1 };
        append(
            &hub,
            std::iter::repeat_n(hidden, count).chain([Event::PrincipalRevoked(hub.admin_id)]),
        )
        .await?;

        // A newly gained right cannot widen an open stream. A lost right
        // cannot survive in a buffered page, a live event or a lag catch-up.
        for body in [&mut restricted, &mut widened] {
            let frame = ndjson(body).await?.ok_or("missing permitted event")?;
            assert_eq!(frame["event"]["kind"], "auth.revoked", "{mode}");
            assert_eq!(
                frame["event"]["seq"],
                count + 1 + usize::from(mode == "buffered")
            );
        }
        assert_eq!(ndjson(&mut closed).await?, None, "{mode}");
        let (_, new_page) = hub
            .request(Method::GET, "/v1/events", &expanded, None)
            .await?;
        assert_eq!(new_page["items"][0]["kind"], "profile.published");
        assert_eq!(new_page["access_revision"], 0);
        drop(restricted);
        drop(widened);
        hub.shutdown().await;
    }
    Ok(())
}

#[tokio::test]
async fn a_prune_between_initial_catch_up_pages_emits_one_resync() -> TestResult {
    let hub = TestHub::start("event-page-prune", Config::default(), 10_000).await?;
    let visible = Event::ProfilePublished(ProfileId::new());
    let hidden = Event::PrincipalRevoked(hub.admin_id);
    append(
        &hub,
        [visible.clone()]
            .into_iter()
            .chain(std::iter::repeat_n(hidden, 500))
            .chain([visible]),
    )
    .await?;
    let mut body = stream(
        &hub,
        "/v1/events/stream?kinds=profile.published",
        &hub.admin_token,
    )
    .await?;
    assert_eq!(
        ndjson(&mut body).await?.ok_or("expected initial event")?["event"]["seq"],
        1
    );
    prune_through(&hub, 501).await?;
    assert_eq!(
        ndjson(&mut body).await?,
        Some(json!({"type": "resync_required", "oldest_available_seq": 502, "latest_seq": 502}))
    );
    assert_eq!(ndjson(&mut body).await?, None);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn live_frame_waits_for_refresh() -> TestResult {
    for revoke in [false, true] {
        let hub = TestHub::start("event-live-readers", Config::default(), 10_000).await?;
        let (id, token) = mint(&hub, hub.admin_id, None).await?;
        let (sibling, _) = mint(&hub, hub.admin_id, None).await?;
        let mut body = stream(&hub, "/v1/events/stream", &token).await?;

        // All six general readers must remain available while the stream is idle.
        let release = Arc::new(Semaphore::new(0));
        let (ready, mut waiting) = tokio::sync::mpsc::channel(6);
        let mut blockers = Vec::new();
        for _ in 0..6 {
            let storage = hub.state.storage.clone();
            let release = Arc::clone(&release);
            let ready = ready.clone();
            let rt = tokio::runtime::Handle::current();
            blockers.push(tokio::spawn(async move {
                storage
                    .read_snapshot::<_, StorageError>(move |_| {
                        let _ = ready.blocking_send(());
                        rt.block_on(release.acquire())
                            .map_err(|_| StorageError::ShuttingDown)?
                            .forget();
                        Ok(())
                    })
                    .await
            }));
        }
        let result: TestResult = async {
            for _ in 0..6 {
                timeout(TEST_TIMEOUT, waiting.recv())
                    .await?
                    .ok_or("missing reader barrier")?;
            }
            append(&hub, [Event::ProfilePublished(ProfileId::new())]).await?;
            // Poll once, without waiting on a timeout or releasing a reader.
            if body.frame().now_or_never().is_some() {
                return Err("live frame bypassed a saturated refresh lane".into());
            }
            // The control lane is independent of the saturated general lane.
            let to_revoke = if revoke { id } else { sibling };
            let (status, _) = timeout(
                TEST_TIMEOUT,
                hub.request_admin(
                    Method::POST,
                    &format!("/v1/tokens/{to_revoke}/revoke"),
                    None,
                ),
            )
            .await??;
            if status != StatusCode::NO_CONTENT {
                return Err("control lane did not revoke the token".into());
            }
            if revoke {
                if ndjson(&mut body).await?.is_some() {
                    return Err("revocation did not stop the pending read".into());
                }
            } else {
                if body.frame().now_or_never().is_some() {
                    return Err("unrelated revocation interrupted the pending read".into());
                }
                pause();
                advance(Duration::from_secs(16)).await;
                tokio::time::resume();
                if ndjson(&mut body).await? != Some(json!({"type": "ping"})) {
                    return Err("expected only a ping while waiting for refresh".into());
                }
            }
            Ok(())
        }
        .await;
        // Never fail the test before releasing all blocked worker threads.
        release.add_permits(6);
        for blocker in blockers {
            blocker.await??;
        }
        result?;
        if !revoke {
            let frame = ndjson(&mut body).await?.ok_or("missing first event")?;
            assert_eq!(frame["event"]["seq"], 1);
            let frame = ndjson(&mut body).await?.ok_or("missing second event")?;
            assert_eq!(frame["event"]["seq"], 2);
            assert_eq!(frame["event"]["aggregate_id"], sibling.to_string());
        }
        drop(body);
        hub.shutdown().await;
    }
    Ok(())
}

#[tokio::test]
async fn ping_releases_stream_catchup_and_general_permits_during_backpressure() -> TestResult {
    let hub = TestHub::start("event-ping-permits", Config::default(), 10_000).await?;
    let (_, token) = mint(&hub, hub.admin_id, None).await?;
    let mut first = stream(&hub, "/v1/events/stream", &token).await?;
    let mut second = stream(&hub, "/v1/events/stream", &token).await?;

    let release = Arc::new(Semaphore::new(0));
    let (ready, mut waiting) = tokio::sync::mpsc::channel(6);
    let mut blockers = Vec::new();
    for _ in 0..6 {
        let storage = hub.state.storage.clone();
        let release = Arc::clone(&release);
        let ready = ready.clone();
        let rt = tokio::runtime::Handle::current();
        blockers.push(tokio::spawn(async move {
            storage
                .read_snapshot::<_, StorageError>(move |_| {
                    let _ = ready.blocking_send(());
                    rt.block_on(release.acquire())
                        .map_err(|_| StorageError::ShuttingDown)?
                        .forget();
                    Ok(())
                })
                .await
        }));
    }
    let result: TestResult = async {
        for _ in 0..6 {
            timeout(TEST_TIMEOUT, waiting.recv())
                .await?
                .ok_or("missing reader barrier")?;
        }
        append(&hub, [Event::ProfilePublished(ProfileId::new())]).await?;
        // Both streams enter read_stream_snapshot and wait on the saturated RO lane.
        if first.frame().now_or_never().is_some() || second.frame().now_or_never().is_some() {
            return Err("stream bypassed saturated RO pool".into());
        }
        // Trigger Ping on both streams and then stop polling them (simulating
        // two slow TCP clients stalled after receiving the Ping frame).
        pause();
        advance(Duration::from_secs(16)).await;
        tokio::time::resume();
        if ndjson(&mut first).await? != Some(json!({"type": "ping"})) {
            return Err("first stream did not emit ping".into());
        }
        if ndjson(&mut second).await? != Some(json!({"type": "ping"})) {
            return Err("second stream did not emit ping".into());
        }
        Ok(())
    }
    .await;
    release.add_permits(6);
    for blocker in blockers {
        blocker.await??;
    }
    result?;

    // Neither paused stream may hold a stream_catchup or general permit.
    // A third stream must open and read immediately while first/second stay unpolled.
    let mut third = timeout(TEST_TIMEOUT, stream(&hub, "/v1/events/stream", &token)).await??;
    let frame = timeout(TEST_TIMEOUT, ndjson(&mut third))
        .await??
        .ok_or("third stream missed initial event")?;
    assert_eq!(frame["event"]["seq"], 1);
    drop(third);

    // Once the slow clients resume reading, they still receive event 1 without loss or duplication.
    for (name, body) in [("first", &mut first), ("second", &mut second)] {
        let frame = timeout(TEST_TIMEOUT, ndjson(body))
            .await??
            .ok_or(format!("{name} stream missed pending event after ping"))?;
        assert_eq!(frame["event"]["seq"], 1);
    }
    drop((first, second));
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn pings_ignore_filtered_traffic_and_a_quiet_expired_stream_ends() -> TestResult {
    let hub = TestHub::start("event-ping", Config::default(), 10_000).await?;
    let (_, token) = mint(&hub, hub.admin_id, Some(30_000)).await?;
    // The actor runs on an OS thread. Keep Tokio from automatically advancing
    // a paused clock while awaiting a commit on that thread.
    let (release, keep_clock_manual) = tokio::sync::oneshot::channel::<()>();
    let blocker = tokio::task::spawn_blocking(move || keep_clock_manual.blocking_recv());
    pause();
    let mut body = stream(&hub, "/v1/events/stream?kinds=profile.published", &token).await?;
    assert!(body.frame().now_or_never().is_none());

    for elapsed in [5, 10, 15] {
        hub.clock.set(10_000 + elapsed * 1_000);
        append(&hub, [Event::PrincipalRevoked(hub.admin_id)]).await?;
        advance(Duration::from_secs(5)).await;
        if elapsed < 15 {
            assert!(body.frame().now_or_never().is_none());
        }
    }
    drop(release);
    let _ = blocker.await?;
    let ping = timeout(Duration::from_millis(10), body.frame()).await?;
    assert_eq!(decode_frame(ping)?, Some(json!({"type": "ping"})));

    let mut end = Box::pin(body.frame());
    assert!(futures_util::poll!(end.as_mut()).is_pending());
    hub.clock.set(30_000);
    advance(Duration::from_secs(5)).await;
    let frame = timeout(Duration::from_millis(10), end)
        .await
        .map_err(|_| "expired stream stayed open")?;
    assert_eq!(decode_frame(frame)?, None);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn scoped_revocation_targets_only_the_matching_token_and_lag_ends_a_stream() -> TestResult {
    let mut config = Config::default();
    config.max_event_streams_per_principal = 2;
    let hub = TestHub::start("event-revoked", config, 10_000).await?;
    let (revoked_token, first) = mint(&hub, hub.admin_id, None).await?;
    let (_, sibling) = mint(&hub, hub.admin_id, None).await?;
    append(&hub, [Event::ProfilePublished(ProfileId::new())]).await?;
    let mut revoked = stream(&hub, "/v1/events/stream", &first).await?;
    let mut active = stream(&hub, "/v1/events/stream", &sibling).await?;
    assert_limited(&hub).await?;

    let (status, reason) = hub
        .request_admin(
            Method::POST,
            &format!("/v1/tokens/{revoked_token}/revoke"),
            None,
        )
        .await?;
    assert_eq!(status, StatusCode::NO_CONTENT, "{reason}");
    assert_eq!(ndjson(&mut revoked).await?, None);
    drop(stream(&hub, "/v1/events/stream", &sibling).await?);
    assert_eq!(
        ndjson(&mut active).await?.ok_or("missing sibling frame")?["event"]["seq"],
        1
    );
    assert_eq!(
        ndjson(&mut active).await?.ok_or("missing sibling frame")?["event"]["kind"],
        "auth.revoked"
    );

    let profile_id = ProfileId::new();
    let reason = RevocationReason::TokenRevoked(TokenId::new_user_or_agent());
    let send = |count: usize| {
        hub.state.storage.execute_work(0, move |tx| {
            for _ in 0..count {
                tx.stage_revocation(RevocationSignal {
                    reason,
                    affected_principals: Vec::new(),
                    affected_nodes: Vec::new(),
                });
            }
            Ok::<_, WriteTxError<Infallible>>(())
        })
    };
    send(1).await?;
    append(&hub, [Event::ProfilePublished(profile_id)]).await?;
    assert_eq!(
        ndjson(&mut active)
            .await?
            .ok_or("unrelated token signal closed the stream")?["event"]["seq"],
        3
    );

    send(129).await?;
    append(&hub, [Event::ProfilePublished(profile_id)]).await?;
    assert_eq!(ndjson(&mut active).await?, None);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn execution_events_capture_current_revision_and_reject_mismatched_facts() -> TestResult {
    let hub = TestHub::start("event-observer", Config::default(), 10_000).await?;
    let observer = create_principal(
        &hub,
        "observer",
        json!({"kind": "service", "observe_executions": true}),
    )
    .await?;
    let (_, token) = mint(&hub, observer, None).await?;
    let execution_id = ExecutionId::new();
    let node_id = NodeId::new();
    let tool_id = ToolId::new();
    let admin = hub.admin_id;
    let history = *hub.state.storage.history_id();
    hub.write(move |conn| {
        conn.execute(
            "INSERT INTO nodes (node_id, name, history_id, credential_hmac, created_at_ms, updated_at_ms)
             VALUES (?1, 'probe', ?2, 'fixture', 10000, 10000)",
            params![node_id.to_string(), history.to_string()],
        )?;
        conn.execute(
            "INSERT INTO tools (tool_id, slug, kind, created_by, last_version, created_at_ms, updated_at_ms)
             VALUES (?1, 'probe', 'command', ?2, 1, 10000, 10000)",
            params![tool_id.to_string(), admin.to_string()],
        )?;
        conn.execute(
            "INSERT INTO tool_revisions (
                tool_id, version, definition_digest, input_schema_sha256, created_at_ms,
                stage_expires_at_ms, definition_json
             ) VALUES (?1, 1, ?2, ?2, 10000, 1000000, '{}')",
            params![tool_id.to_string(), "0".repeat(64)],
        )?;
        conn.execute(
            "INSERT INTO executions (
                execution_id, invoke_kind, origin_history_id, request_id, request_digest,
                caller_principal_id, caller_token_id, revision, tool_id, tool_version, public_name,
                executor_kind, node_id, node_session_epoch, state, deadline_at_ms, created_at_ms,
                result_expires_at_ms, expires_at_ms
             ) VALUES (?1, 'tool_test', ?2, ?3, ?4, ?5, ?6, 2, ?7, 1, 'probe', 'node', ?8, 1,
                       'running', 1000000, 10000, 1000000, 1000000)",
            params![
                execution_id.to_string(),
                history.to_string(),
                RequestId::new().to_string(),
                "0".repeat(64),
                admin.to_string(),
                TokenId::new_user_or_agent().to_string(),
                tool_id.to_string(),
                node_id.to_string()
            ],
        )?;
        Ok(())
    }).await?;
    let payload = ExecutionEventPayload {
        execution_id,
        origin_history_id: history,
        state: ExecutionState::Running,
        profile_id: None,
        edition_id: None,
        tool_id,
        public_name: "probe".to_owned(),
        node_id: Some(node_id),
        upstream_id: None,
        exit_code: None,
        error_code: None,
        duration_ms: None,
    };
    for mismatch in [
        ExecutionEventPayload {
            origin_history_id: HistoryId::new(),
            ..payload.clone()
        },
        ExecutionEventPayload {
            node_id: Some(NodeId::new()),
            ..payload.clone()
        },
        ExecutionEventPayload {
            tool_id: ToolId::new(),
            ..payload.clone()
        },
    ] {
        assert!(
            append(&hub, [Event::ExecutionStarted(mismatch)])
                .await
                .is_err()
        );
    }
    append(&hub, [Event::ExecutionStarted(payload.clone())]).await?;
    let (_, visible) = hub.request_admin(Method::GET, "/v1/events", None).await?;
    assert_eq!(visible["latest_seq"], 1);
    let first = &visible["items"][0];
    assert_eq!(first["aggregate_id"], execution_id.to_string());
    assert_eq!(first["revision"], 2);
    assert_eq!(first["history_id"], history.to_string());
    assert_eq!(first["payload"], json!(payload));
    let (_, page) = hub.request(Method::GET, "/v1/events", &token, None).await?;
    assert_eq!(page["items"], json!([]));
    assert_eq!(cursor(&page["next_cursor"])?.seq, 1);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn node_events_use_the_manager_recorded_when_they_were_written() -> TestResult {
    let hub = TestHub::start("event-node-manager", Config::default(), 10_000).await?;
    let orchestrator_body = json!({"kind": "service", "is_orchestrator": true});
    let old = create_principal(&hub, "old-manager", orchestrator_body.clone()).await?;
    let new = create_principal(&hub, "new-manager", orchestrator_body).await?;
    let (_, old_token) = mint(&hub, old, None).await?;
    let (_, new_token) = mint(&hub, new, None).await?;
    let (status, limited) = hub
        .request_admin(
            Method::POST,
            "/v1/tokens",
            Some(json!({"principal_id": old, "label": "no-targets", "limits": []})),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED);
    let limited_token = limited["token"].as_str().ok_or("missing token")?;
    let node = NodeId::new();
    hub.write(move |conn| {
        conn.execute(
            "INSERT INTO nodes (
                node_id, name, credential_hmac, history_id, managed_by_principal_id, created_at_ms, updated_at_ms
             ) SELECT ?1, 'probe', 'fixture', history_id, ?2, 10000, 10000 FROM hub_meta",
            params![node.to_string(), old.to_string()],
        )?;
        Ok(())
    }).await?;
    let mut live = stream(&hub, "/v1/events/stream", &old_token).await?;
    let mut denied = stream(&hub, "/v1/events/stream", limited_token).await?;
    append(
        &hub,
        [Event::NodeConnected(node), Event::NodeDisconnected(node)],
    )
    .await?;
    hub.write(move |conn| {
        conn.execute(
            "UPDATE nodes SET managed_by_principal_id = ?2 WHERE node_id = ?1",
            params![node.to_string(), new.to_string()],
        )?;
        Ok(())
    })
    .await?;
    append(&hub, [Event::PrincipalRevoked(old)]).await?;

    let (_, old_events) = hub
        .request(Method::GET, "/v1/events", &old_token, None)
        .await?;
    assert_eq!(old_events["items"][0]["aggregate_id"], node.to_string());
    assert_eq!(old_events["items"][0]["payload"], json!({}));
    for kind in ["node.connected", "node.disconnected", "auth.revoked"] {
        let frame = ndjson(&mut live).await?.ok_or("missing manager event")?;
        assert_eq!(frame["event"]["kind"], kind);
    }
    let (_, new_events) = hub
        .request(Method::GET, "/v1/events", &new_token, None)
        .await?;
    assert_eq!(new_events["items"], json!([]));
    assert_eq!(cursor(&new_events["next_cursor"])?.seq, 3);

    let (_, limited_events) = hub
        .request(Method::GET, "/v1/events", limited_token, None)
        .await?;
    assert_eq!(limited_events["items"], json!([old_events["items"][2]]));
    let frame = ndjson(&mut denied).await?.ok_or("missing revocation")?;
    assert_eq!(frame["event"]["kind"], "auth.revoked");
    assert_eq!(cursor(&frame["next_cursor"])?.seq, 3);
    drop(live);
    drop(denied);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn disabling_owner_closes_an_owned_agent_stream() -> TestResult {
    let hub = TestHub::start("event-agent-cascade", Config::default(), 10_000).await?;
    let owner = create_principal(&hub, "owner", json!({"kind": "member"})).await?;
    let agent = create_principal(
        &hub,
        "agent",
        json!({"kind": "agent", "owner_principal_id": owner, "managed_by_principal_id": owner}),
    )
    .await?;
    let (_, agent_token) = mint(&hub, agent, None).await?;
    let mut body = stream(&hub, "/v1/events/stream", &agent_token).await?;
    let (status, result) = hub
        .request_admin(
            Method::POST,
            &format!("/v1/principals/{owner}/disable"),
            None,
        )
        .await?;
    assert_eq!(status, StatusCode::NO_CONTENT, "{result}");
    assert_eq!(ndjson(&mut body).await?, None);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn shutdown_closes_before_buffered_frames_are_sent() -> TestResult {
    let hub = TestHub::start("event-shutdown", Config::default(), 10_000).await?;
    append(&hub, [Event::ProfilePublished(ProfileId::new())]).await?;
    let mut body = stream(&hub, "/v1/events/stream", &hub.admin_token).await?;
    hub.state.stop();
    assert_eq!(ndjson(&mut body).await?, None);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn streams_have_separate_global_and_per_principal_admission() -> TestResult {
    let mut config = Config::default();
    config.max_app_requests = 1;
    config.max_requests_per_principal = 1;
    let hub = TestHub::start("event-principal-limit", config, 10_000).await?;
    let mut streams = Vec::new();
    for _ in 0..8 {
        streams.push(stream(&hub, "/v1/events/stream", &hub.admin_token).await?);
    }
    assert_limited(&hub).await?;
    assert_eq!(
        hub.request_admin(Method::GET, "/v1/events", None).await?.0,
        StatusCode::OK
    );
    drop(streams.pop());
    drop(stream(&hub, "/v1/events/stream", &hub.admin_token).await?);
    drop(streams);
    hub.shutdown().await;

    let mut config = Config::default();
    config.max_event_streams_per_principal = config.max_event_streams + 1;
    let hub = TestHub::start("event-global-limit", config, 10_000).await?;
    let mut streams = Vec::new();
    for _ in 0..256 {
        streams.push(stream(&hub, "/v1/events/stream", &hub.admin_token).await?);
    }
    assert_limited(&hub).await?;
    drop(streams.pop());
    drop(stream(&hub, "/v1/events/stream", &hub.admin_token).await?);
    drop(streams);
    hub.shutdown().await;
    Ok(())
}

async fn assert_limited(hub: &TestHub) -> TestResult {
    let response = open_stream(hub, "/v1/events/stream", &hub.admin_token).await?;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let data = response.into_body().collect().await?.to_bytes();
    let problem: Value = serde_json::from_slice(&data)?;
    assert_eq!(problem["code"], "overloaded");
    assert_eq!(problem["retryable"], true);
    Ok(())
}
