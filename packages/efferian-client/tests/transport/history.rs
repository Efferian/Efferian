use std::{collections::BTreeSet, future::Future};

use efferian_client::{EnrollmentToken, ExecutionQuery, MintEnrollment, PageQuery};
use efferian_protocol::{EnrollmentId, ExchangeEnrollment};
use tokio::time::timeout;

use super::*;

pub(super) async fn setup(pins: Pins) -> TestResult<(TcpListener, HubClient)> {
    setup_with_timeout(pins, Duration::from_secs(5)).await
}

async fn setup_with_timeout(pins: Pins, budget: Duration) -> TestResult<(TcpListener, HubClient)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let client = HubClient::builder(format!("http://{}", listener.local_addr()?))
        .hub_id(pins.hub)
        .history_id(pins.history)
        .json_timeout(budget)
        .build()?
        .with_api_token(ApiToken::new("principal-token")?);
    Ok((listener, client))
}

pub(super) async fn exchange<T>(
    serve: impl Future<Output = TestResult>,
    call: impl Future<Output = Result<T, ClientError>>,
) -> TestResult<Result<T, ClientError>> {
    let (_, result) = timeout(Duration::from_secs(5), async {
        tokio::try_join!(serve, async { Ok(call.await) })
    })
    .await??;
    Ok(result)
}

pub(super) async fn preflight(listener: &TcpListener, info: &Value) -> TestResult {
    let (mut stream, _) = listener.accept().await?;
    answer_info(&mut stream, "", info).await
}

async fn consume(client: &HubClient, token: &EnrollmentToken) -> Result<(), ClientError> {
    client
        .exchange_enrollment(token, &ExchangeEnrollment::New {})
        .await
        .map(drop)
}

#[tokio::test]
async fn each_missing_pin_fails_before_network_io() -> TestResult {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let url = format!("http://{}", listener.local_addr()?);
    let node = NodeToken::new("node-token")?;
    let ticket = EnrollmentToken::new("ticket")?;
    for builder in [
        HubClient::builder(&url),
        HubClient::builder(&url).hub_id(HubId::new()),
        HubClient::builder(&url).history_id(HistoryId::new()),
    ] {
        let client = builder
            .json_timeout(Duration::from_millis(100))
            .build()?
            .with_api_token(ApiToken::new("api-token")?);
        for result in [
            client.verify_identity().await,
            client.delete_node(NodeId::new()).await,
            client.revoke_node(NodeId::new()).await,
            client.get_shared_account("reports").await.map(drop),
            client.get_upstream("reports").await.map(drop),
            client.get_profile("reports", None).await.map(drop),
            client
                .get_execution(ExecutionId::new(), &ExecutionQuery::default())
                .await
                .map(drop),
            consume(&client, &ticket).await,
            client.bridge_connect(&node).await.map(drop),
        ] {
            assert!(matches!(result, Err(ClientError::MissingHistoryPin)));
        }
    }
    assert!(matches!(listener.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
    Ok(())
}

#[tokio::test]
async fn failed_checks_remain_anonymous_and_never_admit_a_write() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let node = NodeToken::new("node-token")?;
    let ticket = EnrollmentToken::new("ticket")?;
    let mut previous = pins.info();
    previous["contract_version"] = json!(1);
    let mut malformed = pins.info();
    malformed["contract_version"] = json!("2");
    let wrong_history = Pins {
        history: HistoryId::new(),
        ..pins
    };
    let wrong_hub = Pins {
        hub: HubId::new(),
        ..pins
    };
    for info in [
        json!({"hub_id":pins.hub,"version":"0.1.0"}),
        previous,
        malformed,
        json!({"hub_id":pins.hub,"contract_version":2,"version":"0.1.0"}),
        json!({"hub_id":pins.hub,"contract_version":2,"history_id":pins.history}),
        json!({"hub_id":pins.hub,"contract_version":2,"history_id":pins.history,"version":""}),
        json!([]),
        wrong_hub.info(),
        wrong_history.info(),
    ] {
        for result in [
            exchange(
                preflight(&listener, &info),
                client.revoke_node(NodeId::new()),
            )
            .await?,
            exchange(preflight(&listener, &info), consume(&client, &ticket)).await?,
            exchange(
                preflight(&listener, &info),
                client.get_shared_account("reports"),
            )
            .await?
            .map(drop),
            exchange(preflight(&listener, &info), client.bridge_connect(&node))
                .await?
                .map(drop),
        ] {
            let error = result.err().ok_or("identity change accepted")?;
            if info.is_object() && info.get("contract_version").is_none() {
                assert!(matches!(
                    error,
                    ClientError::IncompatibleContract {
                        expected: 2,
                        found: None
                    }
                ));
            } else if info["contract_version"] == 1 {
                assert!(matches!(
                    error,
                    ClientError::IncompatibleContract {
                        expected: 2,
                        found: Some(1)
                    }
                ));
            } else if info == wrong_hub.info() {
                assert!(matches!(error, ClientError::HubIdentityMismatch));
            } else if info == wrong_history.info() {
                assert!(matches!(error, ClientError::HistoryChanged));
            } else {
                assert!(matches!(error, ClientError::InvalidJson { .. }));
            }
        }
    }
    let serve = async {
        preflight(&listener, &pins.info()).await?;
        let (mut stream, _) = listener.accept().await?;
        let request = read_request(&mut stream).await?;
        assert!(request.starts_with("POST /v1/nodes/"));
        pins.assert_pinned(&request)?;
        reply(&mut stream, "204 No Content", "", b"").await?;
        Ok(())
    };
    exchange(serve, client.revoke_node(NodeId::new())).await??;
    Ok(())
}

#[tokio::test]
async fn concurrent_writes_share_only_their_own_transport_check() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let second = client.with_api_token(ApiToken::new("another-token")?);
    let serve = async {
        preflight(&listener, &pins.info()).await?;
        let mut tokens = BTreeSet::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().await?;
            let request = read_request(&mut stream).await?;
            assert!(request.starts_with("POST /v1/nodes/"));
            pins.assert_pinned(&request)?;
            tokens.insert(request_header(&request, "Authorization")?.to_owned());
            reply(&mut stream, "204 No Content", "", b"").await?;
        }
        assert_eq!(
            tokens,
            BTreeSet::from([
                "Bearer principal-token".into(),
                "Bearer another-token".into()
            ])
        );
        Ok(())
    };
    exchange(serve, async {
        tokio::try_join!(
            client.revoke_node(NodeId::new()),
            second.revoke_node(NodeId::new()),
        )
    })
    .await??;

    // A different endpoint configured for the same pair must check it independently.
    let (different, other) = setup(pins).await?;
    let stale = Pins {
        history: HistoryId::new(),
        ..pins
    };
    let result = exchange(
        preflight(&different, &stale.info()),
        other.revoke_node(NodeId::new()),
    )
    .await?;
    assert!(matches!(result, Err(ClientError::HistoryChanged)));
    Ok(())
}

#[tokio::test]
async fn json_timeout_includes_waiting_for_a_shared_identity_check() -> TestResult {
    let budget = Duration::from_millis(400);
    let (listener, client) = setup_with_timeout(Pins::new(), budget).await?;
    // Stagger 8 callers across 140ms while the Hub never answers /v1/info.
    // All callers must fail within their own budget (never 8x serial waits),
    // sharing one probe for the initial window and never cascading O(N) probes.
    let (done_tx, mut done_rx) = tokio::sync::oneshot::channel::<()>();
    let accept_task = tokio::spawn(async move {
        let mut sockets = Vec::new();
        let mut first_accepted_at = None;
        let mut count_during_first_window = 0usize;
        loop {
            tokio::select! {
                _ = &mut done_rx => break,
                accepted = listener.accept() => {
                    let (mut socket, _) = accepted?;
                    let request = read_request(&mut socket).await?;
                    assert!(request.starts_with("GET /v1/info "));
                    assert!(request_header(&request, "Authorization").is_err());
                    let now = tokio::time::Instant::now();
                    let first = *first_accepted_at.get_or_insert(now);
                    if now.duration_since(first) < budget.saturating_sub(Duration::from_millis(60)) {
                        count_during_first_window += 1;
                    }
                    sockets.push(socket);
                }
            }
        }
        Ok::<_, Box<dyn Error + Send + Sync>>((sockets, count_during_first_window))
    });
    let started = tokio::time::Instant::now();
    let writes = (0..8).map(|index| {
        let client = client.clone();
        async move {
            if index > 0 {
                tokio::time::sleep(Duration::from_millis(index * 20)).await;
            }
            client.revoke_node(NodeId::new()).await
        }
    });
    let results = timeout(budget * 3, futures_util::future::join_all(writes)).await?;
    let elapsed = started.elapsed();
    let _ = done_tx.send(());
    let (sockets, count_during_first_window) = accept_task.await??;
    let total_probes = sockets.len();
    drop(sockets);
    for result in results {
        assert!(matches!(result, Err(error) if error.is_transport()));
    }
    assert!(
        elapsed < budget * 2,
        "shared identity check should not serialize 8 caller budgets (elapsed {elapsed:?})"
    );
    assert_eq!(
        count_during_first_window, 1,
        "all waiters arriving within the initial probe window must share 1 /v1/info probe"
    );
    assert!(
        total_probes <= 2,
        "staggered waiters must stay O(1) per json_timeout window, saw {total_probes} probes"
    );
    Ok(())
}

#[tokio::test]
async fn dropping_leading_caller_keeps_shared_info_probe_alive() -> TestResult {
    let pins = Pins::new();
    let budget = Duration::from_millis(800);
    let (listener, client) = setup_with_timeout(pins, budget).await?;
    let (info_accepted_tx, info_accepted_rx) = tokio::sync::oneshot::channel();
    let (release_info_tx, release_info_rx) = tokio::sync::oneshot::channel();

    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await?;
        let request = read_request(&mut socket).await?;
        assert!(request.starts_with("GET /v1/info "));
        assert!(request_header(&request, "Authorization").is_err());
        let _ = info_accepted_tx.send(());
        let _ = release_info_rx.await;
        reply(
            &mut socket,
            "200 OK",
            "Content-Type: application/json\r\n",
            pins.info().to_string().as_bytes(),
        )
        .await?;
        drop(socket);

        let (mut socket, _) = listener.accept().await?;
        let request = read_request(&mut socket).await?;
        assert!(
            request.starts_with("POST /v1/nodes/"),
            "expected single /v1/info then mutation, got {request}"
        );
        pins.assert_pinned(&request)?;
        reply(&mut socket, "204 No Content", "", b"").await?;
        Ok::<_, Box<dyn Error + Send + Sync>>(())
    });

    let c1 = client.clone();
    let leader = tokio::spawn(async move { c1.revoke_node(NodeId::new()).await });
    timeout(Duration::from_secs(2), info_accepted_rx).await??;

    // Queue a second caller behind the in-flight probe, then abort the leader.
    let c2 = client.clone();
    let follower = tokio::spawn(async move { c2.revoke_node(NodeId::new()).await });
    tokio::time::sleep(Duration::from_millis(40)).await;
    leader.abort();
    let _ = leader.await;
    let _ = release_info_tx.send(());

    timeout(Duration::from_secs(2), follower).await???;
    timeout(Duration::from_secs(2), server).await???;
    Ok(())
}

#[tokio::test]
async fn bridge_connect_uses_handshake_timeout_instead_of_json_timeout() -> TestResult {
    let pins = Pins::new();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let node = NodeToken::new("node-token")?;

    // 1. Short handshake_timeout bounds a stalled /v1/info even with a long json_timeout.
    let fast_handshake = HubClient::builder(format!("http://{}", listener.local_addr()?))
        .hub_id(pins.hub)
        .history_id(pins.history)
        .json_timeout(Duration::from_secs(10))
        .handshake_timeout(Duration::from_millis(200))
        .build()?;
    let started = tokio::time::Instant::now();
    let stalled = async {
        let (mut socket, _) = listener.accept().await?;
        let req = read_request(&mut socket).await?;
        assert!(req.starts_with("GET /v1/info "));
        Ok::<_, Box<dyn Error + Send + Sync>>(socket)
    };
    let (res, sock) = timeout(Duration::from_secs(2), async {
        tokio::join!(fast_handshake.bridge_connect(&node), stalled)
    })
    .await?;
    drop(sock?);
    assert!(matches!(res, Err(error) if error.is_transport()));
    assert!(started.elapsed() < Duration::from_secs(2));

    // 2. Zero json_timeout does not prevent bridge_connect when handshake_timeout is positive.
    let zero_json = HubClient::builder(format!("http://{}", listener.local_addr()?))
        .hub_id(pins.hub)
        .history_id(pins.history)
        .json_timeout(Duration::ZERO)
        .handshake_timeout(Duration::from_secs(2))
        .build()?;
    let serve = async {
        preflight(&listener, &pins.info()).await?;
        let (mut stream, _) = listener.accept().await?;
        let req = read_request(&mut stream).await?;
        assert!(req.starts_with("GET /v1/bridge/connect "));
        let problem = ProblemDetails::new(503, "admission_closed", "Closed", false, TraceId::new());
        reply(
            &mut stream,
            "503 Service Unavailable",
            "Content-Type: application/problem+json\r\n",
            &serde_json::to_vec(&problem)?,
        )
        .await?;
        Ok(())
    };
    let res = exchange(serve, zero_json.bridge_connect(&node)).await?;
    let err = res.err().ok_or("expected 503 rejection")?;
    assert_eq!(err.status().map(|s| s.as_u16()), Some(503));

    // 3. A stalled problem+json body on a 426 rejection is bounded by handshake_timeout
    // rather than PROBLEM_READ_TIMEOUT (10s), and preserves HTTP status 426.
    let short_handshake = HubClient::builder(format!("http://{}", listener.local_addr()?))
        .hub_id(pins.hub)
        .history_id(pins.history)
        .json_timeout(Duration::from_secs(10))
        .handshake_timeout(Duration::from_millis(250))
        .build()?;
    let started = tokio::time::Instant::now();
    let stalled_problem = async {
        preflight(&listener, &pins.info()).await?;
        let (mut stream, _) = listener.accept().await?;
        let req = read_request(&mut stream).await?;
        assert!(req.starts_with("GET /v1/bridge/connect "));
        use tokio::io::AsyncWriteExt;
        stream
            .write_all(
                b"HTTP/1.1 426 Upgrade Required\r\nContent-Type: application/problem+json\r\nContent-Length: 120\r\nConnection: close\r\n\r\n{\"code\":",
            )
            .await?;
        stream.flush().await?;
        Ok::<_, Box<dyn Error + Send + Sync>>(stream)
    };
    let (res, held_stream) = timeout(Duration::from_secs(2), async {
        tokio::join!(short_handshake.bridge_connect(&node), stalled_problem)
    })
    .await?;
    drop(held_stream?);
    assert!(matches!(
        res,
        Err(ClientError::UnexpectedHttpStatus(status)) if status == reqwest::StatusCode::UPGRADE_REQUIRED
    ));
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "stalled 426 problem body must be bounded by handshake_timeout"
    );
    Ok(())
}

#[tokio::test]
async fn json_timeout_leaves_only_the_remaining_budget_after_info() -> TestResult {
    let pins = Pins::new();
    let budget = Duration::from_millis(900);
    let (listener, client) = setup_with_timeout(pins, budget).await?;
    // Both responses individually fit the budget, but their sum does not.
    let serve = async {
        let (mut socket, _) = listener.accept().await?;
        tokio::time::sleep(budget * 2 / 3).await;
        answer_info(&mut socket, "", &pins.info()).await?;
        let (mut socket, _) = listener.accept().await?;
        let request = read_request(&mut socket).await?;
        assert!(request.starts_with("POST /v1/nodes/"));
        pins.assert_pinned(&request)?;
        tokio::time::sleep(budget * 2 / 3).await;
        // The client may have closed the connection at its deadline.
        let _ = reply(&mut socket, "204 No Content", "", b"").await;
        Ok(())
    };
    let result = exchange(serve, client.revoke_node(NodeId::new())).await?;
    assert!(matches!(result, Err(error) if error.is_transport()));
    Ok(())
}

#[tokio::test]
async fn server_rejections_after_info_keep_the_status_problem_and_pins() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let ticket = EnrollmentToken::new("one-use")?;
    let node = NodeToken::new("node-token")?;
    for (bridge, status, code, extra) in [
        (false, 409, "history_changed", ""),
        (false, 409, "hub_identity_mismatch", ""),
        (false, 409, "enrollment_target_mismatch", ""),
        (
            false,
            426,
            "incompatible_contract",
            "Upgrade: efferian-v2\r\n",
        ),
        (
            true,
            426,
            "invalid_input",
            "Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n",
        ),
        (
            true,
            426,
            "incompatible_contract",
            "Upgrade: efferian-v2\r\n",
        ),
        (true, 503, "admission_closed", ""),
    ] {
        let problem = ProblemDetails::new(status, code, "Rejected", false, TraceId::new())
            .with_extension("expected_contract_version", 2)
            .with_detail("sensitive diagnostic");
        let serve = async {
            preflight(&listener, &pins.info()).await?;
            let (mut stream, _) = listener.accept().await?;
            let request = read_request(&mut stream).await?;
            pins.assert_pinned(&request)?;
            if bridge {
                assert!(request.starts_with("GET /v1/bridge/connect "));
                assert_eq!(
                    request_header(&request, "Authorization")?,
                    "Bearer node-token"
                );
            } else {
                assert!(request.starts_with("POST /v1/enrollment/exchange "));
                assert_eq!(request_header(&request, "Authorization")?, "Bearer one-use");
            }
            reply(
                &mut stream,
                &format!("{status} Rejected"),
                &format!("Content-Type: application/problem+json\r\n{extra}"),
                &serde_json::to_vec(&problem)?,
            )
            .await?;
            Ok(())
        };
        let result = exchange(serve, async {
            if bridge {
                client.bridge_connect(&node).await.map(drop)
            } else {
                consume(&client, &ticket).await
            }
        })
        .await?;
        let error = result.err().ok_or("rejected credential accepted")?;
        assert_eq!(error.status().map(|s| s.as_u16()), Some(status));
        assert_eq!(error.problem(), Some(&problem));
        assert_eq!(
            error.is_incompatible_contract(),
            code == "incompatible_contract"
        );
        assert!(!format!("{error} {error:?}").contains("sensitive diagnostic"));
        assert!(!error.is_transport());
    }
    Ok(())
}

#[tokio::test]
async fn both_feeds_leave_a_stale_history_to_the_cursor_without_preflight() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let cursor = EventCursor {
        hub_id: pins.hub,
        history_id: pins.history,
        subject: PrincipalId::new_user(),
        scope_digest: event_scope_digest(None)?,
        seq: 7,
    }
    .encode()?;
    for stream in [false, true] {
        let problem = ProblemDetails::new(410, "resync_required", "Resync", false, TraceId::new())
            .with_extension("oldest_available_seq", 5)
            .with_extension("latest_seq", 9);
        let serve = async {
            let (mut peer, _) = listener.accept().await?;
            let request = read_request(&mut peer).await?;
            let path = if stream {
                "/v1/events/stream"
            } else {
                "/v1/events"
            };
            assert!(request.starts_with(&format!("GET {path}?after={cursor} HTTP/1.1")));
            assert_eq!(request_header(&request, "X-Efferian-Contract")?, "2");
            assert_eq!(
                request_header(&request, "X-Efferian-Hub")?,
                pins.hub.to_string()
            );
            assert!(request_header(&request, "X-Efferian-History").is_err());
            reply(
                &mut peer,
                "410 Gone",
                "Content-Type: application/problem+json\r\n",
                &serde_json::to_vec(&problem)?,
            )
            .await?;
            Ok(())
        };
        let result = exchange(serve, async {
            if stream {
                client.stream_events(Some(&cursor), &[]).await.map(drop)
            } else {
                client.events(Some(&cursor), None, &[]).await.map(drop)
            }
        })
        .await?;
        let error = result.err().ok_or("stale cursor accepted")?;
        assert_eq!(error.problem(), Some(&problem));
        assert_eq!(error.status().map(|s| s.as_u16()), Some(410));
    }
    Ok(())
}

pub(super) async fn respond(
    listener: &TcpListener,
    status: &str,
    path: &str,
    body: Value,
) -> TestResult {
    let (mut stream, _) = listener.accept().await?;
    let request = read_request(&mut stream).await?;
    assert!(request.starts_with(path));
    reply(
        &mut stream,
        status,
        "Content-Type: application/json\r\n",
        &serde_json::to_vec(&body)?,
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn enrollment_checks_the_returned_pair_and_rotation_target_before_exposing_tokens()
-> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let mint = MintEnrollment {
        target_node_name: "test".into(),
        tags: None,
        ttl_ms: None,
    };
    let serve = async {
        preflight(&listener, &pins.info()).await?;
        respond(&listener, "201 Created", "POST /v1/enrollment/tokens ", json!({
            "enrollment_id": EnrollmentId::new(), "hub_id": HubId::new(), "history_id": pins.history,
            "enrollment_token": "secret", "expires_at_ms": 100
        })).await
    };
    assert!(matches!(
        exchange(serve, client.mint_enrollment(&mint)).await?,
        Err(ClientError::HubIdentityMismatch)
    ));

    let ticket = EnrollmentToken::new("one-use")?;
    let expected_node_id = NodeId::new();
    let intent = ExchangeEnrollment::Rotate { expected_node_id };
    for (node_id, history_id) in [
        (NodeId::new(), pins.history),
        (expected_node_id, HistoryId::new()),
    ] {
        let serve = async {
            preflight(&listener, &pins.info()).await?;
            respond(&listener, "200 OK", "POST /v1/enrollment/exchange ", json!({
                "node_id": node_id, "hub_id": pins.hub, "history_id": history_id, "node_token": "secret"
            })).await
        };
        let result = exchange(serve, client.exchange_enrollment(&ticket, &intent)).await?;
        let error = result.err().ok_or("unexpected credential exposed")?;
        assert!(!format!("{error} {error:?}").contains("secret"));
        if node_id != expected_node_id {
            assert!(matches!(error, ClientError::EnrollmentTargetMismatch));
        } else {
            assert!(matches!(error, ClientError::HistoryChanged));
        }
    }
    let serve = async {
        preflight(&listener, &pins.info()).await?;
        respond(
            &listener,
            "200 OK",
            "POST /v1/enrollment/exchange ",
            json!([pins.hub, pins.history, expected_node_id, "secret"]),
        )
        .await
    };
    assert!(matches!(
        exchange(serve, client.exchange_enrollment(&ticket, &intent)).await?,
        Err(ClientError::InvalidJson { .. })
    ));
    Ok(())
}

#[tokio::test]
async fn uncertain_exchange_outcome_never_replays_a_ticket() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let ticket = EnrollmentToken::new("one-use")?;
    let serve = async {
        preflight(&listener, &pins.info()).await?;
        let (mut stream, _) = listener.accept().await?;
        let request = read_request(&mut stream).await?;
        assert!(request.starts_with("POST /v1/enrollment/exchange "));
        pins.assert_pinned(&request)?;
        Ok(())
    };
    assert!(
        exchange(serve, consume(&client, &ticket))
            .await?
            .is_err_and(|e| e.is_transport())
    );
    assert!(
        matches!(listener.into_std()?.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
    );
    Ok(())
}

#[tokio::test]
async fn successful_pages_never_return_bare_positions() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let cursor = EventCursor {
        hub_id: pins.hub,
        history_id: pins.history,
        subject: PrincipalId::new_user(),
        scope_digest: event_scope_digest(None)?,
        seq: 7,
    }
    .encode()?;
    for (next, head) in [("7", &*cursor), (&*cursor, "7")] {
        let serve = respond(
            &listener,
            "200 OK",
            "GET /v1/events",
            json!({
                "items": [], "has_more": false, "access_revision": 1, "oldest_available_seq": 1,
                "latest_seq": 7, "next_cursor": next, "head_cursor": head,
            }),
        );
        let result = exchange(serve, client.events(None, None, &[])).await?;
        assert!(matches!(result, Err(ClientError::InvalidCursor)));
    }
    let serve = respond(
        &listener,
        "200 OK",
        "GET /v1/nodes",
        json!({
            "items": [], "next_cursor": NodeId::new(),
        }),
    );
    let result = exchange(serve, client.list_nodes(&PageQuery::default())).await?;
    assert!(matches!(result, Err(ClientError::InvalidJson { .. })));
    Ok(())
}

#[tokio::test]
async fn event_cursor_must_describe_the_received_event() -> TestResult {
    let pins = Pins::new();
    let (listener, client) = setup(pins).await?;
    let cursor = EventCursor {
        hub_id: pins.hub,
        history_id: pins.history,
        subject: PrincipalId::new_user(),
        scope_digest: event_scope_digest(None)?,
        seq: 7,
    };
    let event = EventEnvelope {
        seq: 7,
        event_id: EventId::new(),
        source_id: pins.hub,
        history_id: pins.history,
        actor_id: ActorId::Principal(cursor.subject),
        created_at_ms: 100,
        revision: None,
        event: Event::NodeConnected(NodeId::new()),
    };
    for next_cursor in [
        "7".to_owned(),
        EventCursor {
            seq: 8,
            ..cursor.clone()
        }
        .encode()?,
        EventCursor {
            hub_id: HubId::new(),
            ..cursor.clone()
        }
        .encode()?,
        EventCursor {
            history_id: HistoryId::new(),
            ..cursor
        }
        .encode()?,
    ] {
        let serve = async {
            let (mut peer, _) = listener.accept().await?;
            read_request(&mut peer).await?;
            let frame = json!({"type": "event", "event": event, "next_cursor": next_cursor});
            reply(
                &mut peer,
                "200 OK",
                "Content-Type: application/x-ndjson\r\n",
                format!("{frame}\n").as_bytes(),
            )
            .await?;
            Ok(())
        };
        let mut stream = exchange(serve, client.stream_events(None, &[])).await??;
        assert!(matches!(
            stream.next_frame().await,
            Err(ClientError::InvalidCursor)
        ));
        assert_eq!(stream.next_frame().await?, None);
    }
    Ok(())
}
