use std::sync::atomic::{AtomicUsize, Ordering};

use efferian_protocol::{DiscoveredUpstreamTool, MAX_DISCOVERED_BYTES};
use serde_json::json;

use super::*;

const VERSION: &str = "2026-07-28";
const HELLO_RESULT: &str = r#"{"supportedVersions":["2026-07-28"],"resultType":"complete","capabilities":{"tools":{}},"ttlMs":0,"cacheScope":"private"}"#;

fn live_shutdown() -> watch::Receiver<bool> {
    static LIVE: std::sync::LazyLock<watch::Sender<bool>> =
        std::sync::LazyLock::new(|| watch::channel(false).0);
    LIVE.subscribe()
}

fn rpc(id: &Value, result: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{result}}}"#)
}

async fn send(mut socket: tokio::net::TcpStream, media: &str, body: String) -> TestResult {
    let payload = if media == EVENTS {
        format!(
            "data: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}}\n\ndata: {body}\n\n"
        )
    } else {
        body
    };
    let wire = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {media}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    socket.write_all(wire.as_bytes()).await?;
    Ok(())
}

async fn scan(
    media: &str,
    count: usize,
    allowed: usize,
    reply: impl Fn(usize, &Value) -> String,
) -> TestResult<ApiResult<Vec<u8>>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let uri = format!("http://{}/mcp", listener.local_addr()?);
    let attempts = Arc::new(AtomicUsize::new(0));
    let checks = attempts.clone();
    let egress = EgressClient::new(policy()?)?;
    let slots = Arc::new(Semaphore::new(1));
    let permit = Arc::clone(&slots).try_acquire_owned()?;
    let headers = DiscoveryHeaders::build(
        BTreeMap::from([("X-Example".into(), "fixture".into())]),
        Some(("X-Auth".into(), SecretString::new("auth-marker"))),
    )?;
    let held_headers = crate::http::Held::new(headers, permit);
    let task = async {
        let (result, cleanup) = discover(
            egress,
            held_headers,
            Arc::new(Semaphore::new(1)),
            uri,
            live_shutdown(),
            move || {
                let count = checks.fetch_add(1, Ordering::SeqCst);
                async move {
                    if count < allowed {
                        Ok(())
                    } else {
                        Err(ApiError::conflict(code::REVISION_CONFLICT))
                    }
                }
            },
        )
        .await;
        assert!(cleanup.is_some());
        assert_eq!(slots.available_permits(), 0);
        drop(cleanup);
        assert_eq!(slots.available_permits(), 1);
        result.map(|catalog| catalog.json.into_bytes())
    };
    let serve = async {
        for index in 0..count {
            let (socket, headers, request) = read_request(&listener).await?;
            let method = if index == 0 {
                "server/discover"
            } else {
                "tools/list"
            };
            assert_eq!(request["method"], method);
            assert_eq!(
                request["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"],
                VERSION
            );
            assert!(headers.contains(&format!("mcp-method: {method}\r\n")));
            assert!(headers.contains(&format!("mcp-protocol-version: {VERSION}\r\n")));
            assert!(headers.contains("x-example: fixture\r\n"));
            assert_eq!(headers.matches("x-auth: auth-marker\r\n").count(), 1);
            assert!(!headers.contains("authorization:"));
            send(socket, media, reply(index, &request)).await?;
        }
        TestResult::Ok(())
    };
    let (observed, served) =
        tokio::time::timeout(Duration::from_secs(15), async { tokio::join!(task, serve) }).await?;
    served?;
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        count + usize::from(count == allowed)
    );
    assert!(
        matches!(listener.into_std()?.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
    );
    Ok(observed)
}

async fn pages(media: &str, results: &[&str]) -> TestResult<ApiResult<Vec<u8>>> {
    scan(media, results.len() + 1, usize::MAX, |index, request| {
        rpc(
            &request["id"],
            if index == 0 {
                HELLO_RESULT
            } else {
                results[index - 1]
            },
        )
    })
    .await
}

fn assert_failure<T>(result: ApiResult<T>, expected: ApiError) -> TestResult {
    let error = result.err().ok_or("unexpected discovery success")?;
    assert_eq!(error.to_string(), expected.to_string());
    assert!(!format!("{error:?}").contains("marker"));
    Ok(())
}

#[tokio::test]
async fn explicit_lifecycle_never_negotiates_or_replays() -> TestResult {
    for media in [JSON, EVENTS] {
        let rejected = scan(media, 1, usize::MAX, |_, request| {
            json!({"jsonrpc":"2.0","id":request["id"],"error":{
                "code":-32022, "message":"provider-marker", "data":{"supported":[VERSION]}
            }})
            .to_string()
        })
        .await?;
        assert_failure(rejected, invalid())?;
        let incompatible = scan(media, 1, usize::MAX, |_, request| {
            rpc(&request["id"], &HELLO_RESULT.replace(VERSION, "other"))
        })
        .await?;
        assert_failure(incompatible, invalid())?;
    }
    Ok(())
}

#[tokio::test]
async fn exact_contract_survives_sdk_conversion_and_page_metadata_is_discarded() -> TestResult {
    for media in [JSON, EVENTS] {
        let result = scan(media, 4, usize::MAX, |index, request| {
            let body = match index {
                0 => return rpc(&request["id"], HELLO_RESULT),
                1 => {
                    assert!(request["params"].get("cursor").is_none());
                    json!({"resultType":"complete", "tools":[{
                        "name":"lookup", "description":"", "resultType":"method-extension",
                        "annotations":{"readOnlyHint":true,"extension":{"a":1}},
                        "inputSchema":{"type":"object","properties":{"id":{"type":"integer","x-mcp-header":"Id"}}},
                        "outputSchema":{"type":"object"}, "_meta":{"note":"unrelated"}
                    }], "nextCursor":"", "ttlMs":60000, "_meta":{"data":"x".repeat(256 * 1024)}})
                }
                2 => {
                    assert_eq!(request["params"]["cursor"], "");
                    json!({"tools":[], "nextCursor":"final", "ttlMs":60000, "_meta":{"data":"y".repeat(256 * 1024)}})
                }
                _ => {
                    assert_eq!(request["params"]["cursor"], "final");
                    json!({"tools":[{"name":"Lookup", "inputSchema":{}, "outputSchema":{"minProperties":"bad"}}]})
                }
            };
            rpc(&request["id"], &body.to_string())
        }).await??;
        let methods: Vec<DiscoveredUpstreamTool> = serde_json::from_slice(&result)?;
        assert_eq!(methods.len(), 2);
        assert_eq!(methods[0].name, "lookup");
        assert_eq!(methods[0].description.as_deref(), Some(""));
        assert_eq!(
            methods[0].annotations,
            Some(json!({"readOnlyHint":true,"extension":{"a":1}}))
        );
        assert_eq!(
            methods[0].input_schema["properties"]["id"]["x-mcp-header"],
            "Id"
        );
        assert_eq!(methods[0].output_schema, Some(json!({"type":"object"})));
        assert_eq!(
            methods[1].output_schema,
            Some(json!({"minProperties":"bad"}))
        );
        assert!(methods[1].description.is_none());
        assert_eq!(
            result,
            efferian_protocol::canonical_json_bytes(&serde_json::to_value(methods)?)?
        );
    }
    Ok(())
}

#[tokio::test]
async fn raw_pages_reject_duplicates_incomplete_results_and_malformed_schemas() -> TestResult {
    let invalid_header = r#"{"name":"bad","inputSchema":{"properties":{"id":{"type":"array","x-mcp-header":"Id"}}}}"#;
    let valid = r#"{"name":"a","inputSchema":{}}"#;
    for media in [JSON, EVENTS] {
        for result in [
            &format!(r#"{{"tools":[{invalid_header}]}}"#),
            &format!(r#"{{"tools":[{valid},{invalid_header}]}}"#),
            &format!(r#"{{"tools":[{valid},{valid}]}}"#),
            r#"{"tools":[],"resultType":"input_required"}"#,
            r#"{"tools":[],"resultType":"task"}"#,
            r#"{"tools":[],"resultType":null}"#,
            r#"{"tools":[],"tools":[]}"#,
            r#"{"tools":[],"nextCursor":null}"#,
            r#"{"tools":[{"name":"a","name":"b","inputSchema":{}}]}"#,
            r#"{"tools":[{"name":"a","inputSchema":{"minimum":0.1234567890123456789}}]}"#,
            r#"{"tools":[{"name":"a","inputSchema":{"a":1,"a":2}}]}"#,
            r#"{"tools":[{"name":"a","inputSchema":[]}]}"#,
            r#"{"tools":[{"name":"a","inputSchema":{},"annotations":null}]}"#,
            r#"{"tools":[{"name":"a","inputSchema":{},"annotations":{"readOnlyHint":"yes"}}]}"#,
            r#"{"tools":[{"name":"a","inputSchema":{},"outputSchema":null}]}"#,
            r#"{"tools":[{"name":"a","inputSchema":{},"description":null}]}"#,
            r#"{"tools":[{"name":"a b","inputSchema":{}}]}"#,
        ] {
            assert_failure(pages(media, &[result]).await?, invalid())?;
        }
        let first = r#"{"tools":[{"name":"a","inputSchema":{}}],"nextCursor":"next","ttlMs":1000}"#;
        for last in [
            r#"{"tools":[],"nextCursor":"next"}"#,
            r#"{"tools":[{"name":"a","inputSchema":{}}]}"#,
            r#"{"tools":false}"#,
        ] {
            assert_failure(pages(media, &[first, last]).await?, invalid())?;
        }
        assert_eq!(pages(media, &[r#"{"tools":[]}"#]).await??, b"[]");
    }
    Ok(())
}

#[tokio::test]
async fn number_of_pages_and_distinct_tools_are_bounded_independently() -> TestResult {
    for size in [512, 513] {
        let response = scan(JSON, 513, usize::MAX, |index, request| {
            let body = if index == 0 {
                HELLO_RESULT.into()
            } else if index == size {
                r#"{"tools":[]}"#.into()
            } else {
                json!({"tools":[], "nextCursor":index.to_string()}).to_string()
            };
            rpc(&request["id"], &body)
        })
        .await?;
        assert_eq!(response.is_ok(), size == 512);

        let methods: Vec<_> = (0..size)
            .map(|id| json!({"name":id.to_string(),"inputSchema":{}}))
            .collect();
        let response = pages(
            JSON,
            &[
                &json!({"tools":methods[..511],"nextCursor":"more"}).to_string(),
                &json!({"tools":methods[511..]}).to_string(),
            ],
        )
        .await?;
        assert_eq!(response.is_ok(), size == 512);
    }
    Ok(())
}

#[tokio::test]
async fn exact_canonical_cache_budget_includes_cross_page_commas_and_utf8() -> TestResult {
    let second = r#"{"tools":[{"name":"b","inputSchema":{}}]}"#;
    let first = |text: String| {
        json!({
            "tools":[{"name":"a","inputSchema":{},"description":text}],
            "nextCursor":"b"
        })
        .to_string()
    };
    let used = pages(JSON, &[&first("é".into()), second]).await??.len();
    for size in [MAX_DISCOVERED_BYTES, MAX_DISCOVERED_BYTES + 1] {
        let initial = first(format!("é{}", "x".repeat(size - used)));
        let response = pages(JSON, &[&initial, second]).await?;
        if size == MAX_DISCOVERED_BYTES {
            assert_eq!(response?.len(), size);
        } else {
            assert_failure(response, invalid())?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn depth_limit_belongs_to_the_schema_itself() -> TestResult {
    for media in [JSON, EVENTS] {
        for depth in [64, 65] {
            let schema = format!("{}1{}", r#"{"x":"#.repeat(depth), "}".repeat(depth));
            let page = format!(
                r#"{{"tools":[{{"name":"a","inputSchema":{schema},"outputSchema":{schema}}}]}}"#
            );
            let result = pages(media, &[&page]).await?;
            assert_eq!(result.is_ok(), depth == 64);
        }
    }
    Ok(())
}

#[tokio::test]
async fn admission_and_access_are_rechecked_before_every_post() -> TestResult {
    for accepted in [0, 1, 2] {
        let response = scan(JSON, accepted, accepted, |index, request| {
            let page = if index == 0 {
                HELLO_RESULT
            } else {
                r#"{"tools":[],"nextCursor":"second"}"#
            };
            rpc(&request["id"], page)
        })
        .await?;
        assert_failure(response, ApiError::conflict(code::REVISION_CONFLICT))?;
    }
    Ok(())
}

#[tokio::test]
async fn status_errors_are_classified_without_waiting_for_provider_diagnostics() -> TestResult {
    for (status, error) in [
        (
            401,
            ApiError::new(StatusCode::BAD_GATEWAY, code::UPSTREAM_AUTH_FAILED),
        ),
        (
            403,
            ApiError::new(StatusCode::BAD_GATEWAY, code::UPSTREAM_AUTH_FAILED),
        ),
        (429, unavailable()),
        (500, unavailable()),
        (504, timed_out()),
        (400, invalid()),
        (302, invalid()),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/mcp", listener.local_addr()?);
        let slots = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&slots).try_acquire_owned()?;
        let held_headers =
            crate::http::Held::new(DiscoveryHeaders::build(BTreeMap::new(), None)?, permit);
        let mut task = Box::pin(discover(
            EgressClient::new(policy()?)?,
            held_headers,
            Arc::new(Semaphore::new(1)),
            url,
            live_shutdown(),
            || async { Ok(()) },
        ));
        let (mut socket, _, _) = tokio::select! {
            (result, _) = &mut task => return Err(format!("unexpected early result: {result:?}").into()),
            request = read_request(&listener) => request?,
        };
        socket.write_all(format!(
            "HTTP/1.1 {status} Error\r\nContent-Type: application/json\r\nWWW-Authenticate: provider-marker\r\nLocation: /other\r\nContent-Length: 4096\r\n\r\n"
        ).as_bytes()).await?;
        let (result, cleanup) = tokio::time::timeout(DEADLINE, task).await?;
        assert_failure(result, error)?;
        assert!(cleanup.is_some());
        assert_eq!(slots.available_permits(), 0);
        drop(cleanup);
        assert_eq!(slots.available_permits(), 1);
        assert!(
            matches!(listener.into_std()?.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
        );
    }
    let incompatible = scan(JSON, 1, usize::MAX, |_, request| {
        rpc(
            &request["id"],
            r#"{"supportedVersions":["2025-11-25"],"resultType":"complete","capabilities":{"tools":{}},"ttlMs":0,"cacheScope":"private"}"#,
        )
    })
    .await?;
    assert_failure(incompatible, invalid())?;
    Ok(())
}

#[tokio::test]
async fn pages_share_one_deadline_including_the_bootstrap_request() -> TestResult {
    // 1. Timeout during bootstrap (`server/discover`) before `HELLO_RESULT` must
    //    cancel the in-flight POST via `drop(owner)`, avoid deadlocking on
    //    `worker_done.closed()`, and return `cleanup` holding the slot.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/mcp", listener.local_addr()?);
    let slots = Arc::new(Semaphore::new(1));
    let permit = Arc::clone(&slots).try_acquire_owned()?;
    let held_headers =
        crate::http::Held::new(DiscoveryHeaders::build(BTreeMap::new(), None)?, permit);
    let task = tokio::spawn(discover(
        EgressClient::new(policy()?)?,
        held_headers,
        Arc::new(Semaphore::new(1)),
        url,
        live_shutdown(),
        || async { Ok(()) },
    ));
    let (mut stalled_boot, _, _) =
        tokio::time::timeout(DEADLINE, read_request(&listener)).await??;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    tokio::time::resume();
    let (result, cleanup) = tokio::time::timeout(DEADLINE, task).await??;
    assert_failure(result, timed_out())?;
    assert!(cleanup.is_some());
    assert_eq!(slots.available_permits(), 0);
    drop(cleanup);
    assert_eq!(slots.available_permits(), 1);
    let read = tokio::time::timeout(DEADLINE, stalled_boot.read_u8()).await?;
    assert!(matches!(read, Err(e) if e.kind() == io::ErrorKind::UnexpectedEof));

    // 2. Timeout spanning bootstrap + page 2 shares one 30s deadline and retains
    //    accumulated catalog bytes inside `DiscoveryCleanup` for off-Tokio drop.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/mcp", listener.local_addr()?);
    let slots = Arc::new(Semaphore::new(1));
    let permit = Arc::clone(&slots).try_acquire_owned()?;
    let held_headers =
        crate::http::Held::new(DiscoveryHeaders::build(BTreeMap::new(), None)?, permit);
    let task = tokio::spawn(discover(
        EgressClient::new(policy()?)?,
        held_headers,
        Arc::new(Semaphore::new(1)),
        url,
        live_shutdown(),
        || async { Ok(()) },
    ));
    let (socket, _, request) = tokio::time::timeout(DEADLINE, read_request(&listener)).await??;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(20)).await;
    tokio::time::resume();
    send(socket, JSON, rpc(&request["id"], HELLO_RESULT)).await?;
    let (socket, _, page1) = tokio::time::timeout(DEADLINE, read_request(&listener)).await??;
    let big_page = json!({
        "tools": [{
            "name": "jobs",
            "description": "x".repeat(8192),
            "inputSchema": {"type": "object"}
        }],
        "nextCursor": "page-2"
    })
    .to_string();
    send(socket, JSON, rpc(&page1["id"], &big_page)).await?;
    let (mut stalled, _, _) = tokio::time::timeout(DEADLINE, read_request(&listener)).await??;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(11)).await;
    tokio::time::resume();
    let (result, cleanup) = tokio::time::timeout(DEADLINE, task).await??;
    assert_failure(result, timed_out())?;
    let cleanup = cleanup.ok_or("missing cleanup on timeout")?;
    assert!(
        cleanup.bytes() >= 8192,
        "cleanup.bytes() must account for accumulated catalog, got {}",
        cleanup.bytes()
    );
    assert_eq!(slots.available_permits(), 0);
    drop(cleanup);
    assert_eq!(slots.available_permits(), 1);
    let read = tokio::time::timeout(DEADLINE, stalled.read_u8()).await?;
    assert!(matches!(read, Err(e) if e.kind() == io::ErrorKind::UnexpectedEof));

    // 3. Timeout on page 2 while parked on `cpu.acquire_owned().await` must keep
    //    the accumulated `Catalog` inside `DiscoveryCleanup` instead of dropping
    //    it on Tokio.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/mcp", listener.local_addr()?);
    let slots = Arc::new(Semaphore::new(1));
    let cpu = Arc::new(Semaphore::new(1));
    let permit = Arc::clone(&slots).try_acquire_owned()?;
    let held_headers =
        crate::http::Held::new(DiscoveryHeaders::build(BTreeMap::new(), None)?, permit);
    let (client, owner, worker_done) = BoundedHttpClient::new(
        EgressClient::new(policy()?)?,
        held_headers,
        Arc::clone(&cpu),
        url,
        || async { Ok(()) },
    );
    let weak_scan = Arc::downgrade(&client.scan);
    let task = tokio::spawn(discovery::run_discover(
        client,
        owner,
        worker_done,
        live_shutdown(),
    ));
    let (socket, _, request) = tokio::time::timeout(DEADLINE, read_request(&listener)).await??;
    send(socket, JSON, rpc(&request["id"], HELLO_RESULT)).await?;
    let (socket, _, page1) = tokio::time::timeout(DEADLINE, read_request(&listener)).await??;
    send(socket, JSON, rpc(&page1["id"], &big_page)).await?;
    let (socket, _, page2) = tokio::time::timeout(DEADLINE, read_request(&listener)).await??;
    let after_page1_bytes = weak_scan
        .upgrade()
        .ok_or("scan dropped after page 1")?
        .decoded_bytes();
    // Saturate the single `cpu` permit before sending page 2, then wait
    // deterministically until `decode()` parks on `cpu.acquire_owned().await`.
    let cpu_held = Arc::clone(&cpu).acquire_owned().await?;
    send(socket, JSON, rpc(&page2["id"], r#"{"tools":[]}"#)).await?;
    tokio::time::timeout(DEADLINE, async {
        while weak_scan.upgrade().is_some_and(|s| s.cpu_waiters() == 0) {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    {
        let live = weak_scan.upgrade().ok_or("scan dropped before timeout")?;
        assert_eq!(live.cpu_waiters(), 1);
        assert!(
            live.decoded_bytes() > after_page1_bytes,
            "page 2 must have entered decode() before cpu wait"
        );
    }
    drop(weak_scan);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    tokio::time::resume();
    let (result, cleanup) = tokio::time::timeout(DEADLINE, task).await??;
    assert_failure(result, timed_out())?;
    let cleanup = cleanup.ok_or("missing cleanup on cpu-wait timeout")?;
    assert!(
        cleanup.bytes() >= 8192,
        "Catalog must remain inside DiscoveryCleanup when timed out awaiting cpu, got {}",
        cleanup.bytes()
    );
    assert_eq!(slots.available_permits(), 0);
    drop(cleanup);
    drop(cpu_held);
    assert_eq!(slots.available_permits(), 1);

    // 4. Graceful shutdown while parked on `cpu.acquire_owned().await` or
    //    waiting on a stalled network page joins the worker and returns
    //    `DiscoveryCleanup` retaining the accumulated `Catalog`.
    for park_on_cpu in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/mcp", listener.local_addr()?);
        let slots = Arc::new(Semaphore::new(1));
        let cpu = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&slots).try_acquire_owned()?;
        let held_headers =
            crate::http::Held::new(DiscoveryHeaders::build(BTreeMap::new(), None)?, permit);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (client, owner, worker_done) = BoundedHttpClient::new(
            EgressClient::new(policy()?)?,
            held_headers,
            Arc::clone(&cpu),
            url,
            || async { Ok(()) },
        );
        let weak_scan = Arc::downgrade(&client.scan);
        let task = tokio::spawn(discovery::run_discover(
            client,
            owner,
            worker_done,
            shutdown_rx,
        ));
        let (socket, _, request) =
            tokio::time::timeout(DEADLINE, read_request(&listener)).await??;
        send(socket, JSON, rpc(&request["id"], HELLO_RESULT)).await?;
        let (socket, _, page1) = tokio::time::timeout(DEADLINE, read_request(&listener)).await??;
        send(socket, JSON, rpc(&page1["id"], &big_page)).await?;
        let (socket, _, page2) = tokio::time::timeout(DEADLINE, read_request(&listener)).await??;
        let (cpu_held, stalled) = if park_on_cpu {
            let after_page1_bytes = weak_scan
                .upgrade()
                .ok_or("scan dropped after page 1")?
                .decoded_bytes();
            let guard = Arc::clone(&cpu).acquire_owned().await?;
            send(socket, JSON, rpc(&page2["id"], r#"{"tools":[]}"#)).await?;
            tokio::time::timeout(DEADLINE, async {
                while weak_scan.upgrade().is_some_and(|s| s.cpu_waiters() == 0) {
                    tokio::task::yield_now().await;
                }
            })
            .await?;
            let live = weak_scan.upgrade().ok_or("scan dropped before shutdown")?;
            assert_eq!(live.cpu_waiters(), 1);
            assert!(live.decoded_bytes() > after_page1_bytes);
            (Some(guard), None)
        } else {
            (None, Some(socket))
        };
        drop(weak_scan);
        shutdown_tx.send_replace(true);
        let (result, cleanup) = tokio::time::timeout(DEADLINE, task).await??;
        assert_failure(result, ApiError::overloaded())?;
        let cleanup = cleanup.ok_or("missing cleanup on shutdown")?;
        assert!(
            cleanup.bytes() >= 8192,
            "Catalog must remain inside DiscoveryCleanup on shutdown, got {}",
            cleanup.bytes()
        );
        assert_eq!(slots.available_permits(), 0);
        drop(cleanup);
        drop(cpu_held);
        assert_eq!(slots.available_permits(), 1);
        if let Some(mut stalled) = stalled {
            let read = tokio::time::timeout(DEADLINE, stalled.read_u8()).await?;
            assert!(matches!(read, Err(e) if e.kind() == io::ErrorKind::UnexpectedEof));
        }
    }
    Ok(())
}

#[tokio::test]
async fn cancellation_releases_the_connection_and_physical_client_slot() -> TestResult {
    let egress = EgressClient::new(policy()?)?;
    let slots = Arc::new(Semaphore::new(1));
    for (after_hello, stream) in [(false, false), (false, true), (true, false), (true, true)] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/mcp", listener.local_addr()?);
        let configured = || -> TestResult<_> {
            let permit = Arc::clone(&slots)
                .try_acquire_owned()
                .map_err(|_| ApiError::overloaded())?;
            let headers = DiscoveryHeaders::build(BTreeMap::new(), None)?;
            Ok(BoundedHttpClient::new(
                egress.clone(),
                crate::http::Held::new(headers, permit),
                Arc::new(Semaphore::new(1)),
                url.clone(),
                || async { Ok(()) },
            ))
        };
        let (client, owner, _worker_done) = configured()?;
        let task = tokio::spawn(async move {
            let _owner = owner;
            client.run().await
        });
        if after_hello {
            let (socket, _, hello) =
                tokio::time::timeout(DEADLINE, read_request(&listener)).await??;
            send(socket, JSON, rpc(&hello["id"], HELLO_RESULT)).await?;
        }
        let (mut stalled, _, _) = tokio::time::timeout(DEADLINE, read_request(&listener)).await??;
        if stream {
            stalled.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\nid: 1\n\n").await?;
        }
        assert!(configured().is_err());
        task.abort();
        assert!(task.await.is_err());
        let _slot = tokio::time::timeout(DEADLINE, slots.acquire()).await??;
        let read = tokio::time::timeout(DEADLINE, stalled.read_u8()).await?;
        assert!(
            matches!(read, Err(e) if matches!(e.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset))
        );
    }
    Ok(())
}

#[tokio::test]
async fn sse_caps_total_bytes_non_final_frames_cursor_len_malformed_frames_and_maps_timeout_to_504()
-> TestResult {
    async fn sse_read(payload: Vec<u8>) -> TestResult<ApiResult<Reply>> {
        let (client, _owner) = loopback_client()?;
        let response = http::Response::builder()
            .header(CONTENT_TYPE, EVENTS)
            .body(payload)?;
        Ok(client
            .read_post(
                response.into(),
                &RequestId::Number(1),
                Expected::Discover,
                Default::default(),
            )
            .await)
    }

    async fn json_read(payload: Vec<u8>) -> TestResult<ApiResult<Reply>> {
        let (client, _owner) = loopback_client()?;
        let response = http::Response::builder()
            .header(CONTENT_TYPE, JSON)
            .body(payload)?;
        Ok(client
            .read_post(
                response.into(),
                &RequestId::Number(1),
                Expected::Discover,
                Default::default(),
            )
            .await)
    }

    // 1. Exact boundary on non-final SSE notification frames: 64 passes, 65 -> 502.
    let notif = "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n";
    let ok_64 = format!("{}data: {HELLO}\n\n", notif.repeat(64));
    assert!(sse_read(ok_64.into_bytes()).await?.is_ok());
    let fail_65 = format!("{}data: {HELLO}\n\n", notif.repeat(65));
    assert_failure(sse_read(fail_65.into_bytes()).await?, invalid())?;

    // 1b. Comment-only keepalive blocks and blank lines cannot bypass the 64-frame cap.
    let ok_comments = format!("{}data: {HELLO}\n\n", ": keepalive\n\n".repeat(64));
    assert!(sse_read(ok_comments.into_bytes()).await?.is_ok());
    let fail_comments = format!("{}data: {HELLO}\n\n", ": keepalive\n\n".repeat(65));
    assert_failure(sse_read(fail_comments.into_bytes()).await?, invalid())?;
    let ok_blanks = format!("{}data: {HELLO}\n\n", "\n".repeat(64));
    assert!(sse_read(ok_blanks.into_bytes()).await?.is_ok());
    let fail_blanks = format!("{}data: {HELLO}\n\n", "\n".repeat(65));
    assert_failure(sse_read(fail_blanks.into_bytes()).await?, invalid())?;

    // 2. Cumulative SSE response cap (4 MiB across small <2 MiB frames): ~3 MiB passes, ~4.5 MiB -> 502.
    let pad = " ".repeat(1_500_000);
    let big_frame =
        format!("data: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}}{pad}\n\n");
    let ok_total = format!("{big_frame}{big_frame}data: {HELLO}\n\n");
    assert!(sse_read(ok_total.into_bytes()).await?.is_ok());
    let oversized_total = format!("{big_frame}{big_frame}{big_frame}data: {HELLO}\n\n");
    assert_failure(sse_read(oversized_total.into_bytes()).await?, invalid())?;

    // 3. UTF-8 BOM: WHATWG SSE strips a single stream-leading BOM, while BOM inside JSON
    //    (SSE `data:` or `application/json`), server-requests, and invalid UTF-8 all fail 502
    //    even when followed by a valid HELLO reply.
    let mut stream_bom = vec![0xEF, 0xBB, 0xBF];
    stream_bom.extend_from_slice(format!("data: {HELLO}\n\n").as_bytes());
    assert!(sse_read(stream_bom).await?.is_ok());

    let mut data_bom = b"data: ".to_vec();
    data_bom.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    data_bom.extend_from_slice(format!("{HELLO}\n\n").as_bytes());
    let server_request_then_ok = format!(
        "data: {{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"sampling/createMessage\"}}\n\ndata: {HELLO}\n\n"
    )
    .into_bytes();
    let mut bad_utf8_then_ok = b"data: \xff\xfe\n\n".to_vec();
    bad_utf8_then_ok.extend_from_slice(format!("data: {HELLO}\n\n").as_bytes());
    for payload in [data_bom, server_request_then_ok, bad_utf8_then_ok] {
        assert_failure(sse_read(payload).await?, invalid())?;
    }
    let json_bom = format!("\u{FEFF}{HELLO}");
    assert_failure(json_read(json_bom.into_bytes()).await?, invalid())?;

    // Multi-line `data:` splitting JSON across two lines is valid SSE and decodes cleanly.
    let (left, right) = HELLO.split_once(',').ok_or("comma in HELLO")?;
    let multiline = format!("data: {left},\ndata: {right}\n\n");
    assert!(sse_read(multiline.into_bytes()).await?.is_ok());

    // 4. Notification inside application/json POST reply (not a response) -> exact 502 invalid().
    assert_failure(
        json_read(br#"{"jsonrpc":"2.0","method":"notifications/progress"}"#.to_vec()).await?,
        invalid(),
    )?;

    // 5. Oversized `nextCursor` (> 4 KiB) -> 502 upstream_invalid_response.
    let ok_cursor = json!({"tools": [], "nextCursor": "c".repeat(4096)}).to_string();
    let huge_cursor = json!({"tools": [], "nextCursor": "c".repeat(4097)}).to_string();
    assert_eq!(pages(JSON, &[&ok_cursor, r#"{"tools":[]}"#]).await??, b"[]");
    assert_failure(pages(JSON, &[&huge_cursor]).await?, invalid())?;

    // 6. Stalled SSE body read past reqwest REQUEST_TIMEOUT (300s, without 30s discover
    //    wrapper) deterministically enters `read_post` before advancing virtual time,
    //    proving `HubSseByteError::Timeout -> sse::is_timeout -> 504 upstream_timeout`.
    let (client, _owner) = loopback_client()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let uri = format!("http://{}/mcp", listener.local_addr()?);
    let body = serde_json::to_vec(&request())?;
    let headers = {
        let mut h = HeaderMap::new();
        h.insert(CONTENT_TYPE, HeaderValue::from_static(JSON));
        h.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );
        h.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
        h
    };
    let send = client
        .egress
        .send(Method::POST, &uri, headers, Some(body.into()));
    let serve = async {
        let (mut socket, _, _) = read_request(&listener).await?;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n: keepalive\n\n")
            .await?;
        TestResult::Ok(socket)
    };
    let (response, _keep_open) = tokio::time::timeout(DEADLINE, async {
        let (sent, served) = tokio::join!(send, serve);
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>((sent?, served?))
    })
    .await??;
    let mut read = Box::pin(client.read_post(
        response,
        &RequestId::Number(1),
        Expected::Discover,
        Default::default(),
    ));
    // Confirm `read_post` has parked awaiting the stalled SSE body before advancing time.
    assert!(futures_util::poll!(read.as_mut()).is_pending());
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(301)).await;
    tokio::time::resume();
    let result = tokio::time::timeout(DEADLINE, read).await?;
    assert_failure(result, timed_out())?;
    Ok(())
}
