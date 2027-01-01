use std::{future::poll_fn, pin::pin, task::Poll, time::Duration};

use axum::{Json, Router, routing::post};
use efferian_protocol::{
    MAX_API_BODY_BYTES, SharedAccount, UpstreamDetail, UpstreamId, error_codes,
};
use http::{HeaderMap, Method, StatusCode};
use serde_json::{Value, json};
use tokio::{
    net::TcpListener,
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::timeout,
};

use crate::{
    catalog::accounts::{check_account, read_sealed_account},
    config::Config,
    storage::{StorageError, access_revision},
    test_support::{TestHub, TestResult, send_json},
};

const ENDPOINT: &str = "/v1/upstreams/ci";
const DISCOVER: &str = "/v1/upstreams/ci/discover";
const ACCOUNT: &str = "/v1/accounts/reader?visibility=shared";
const DEADLINE: Duration = Duration::from_secs(8);

fn registration(url: &str) -> Value {
    json!({
        "expected":{"kind":"absent"},
        "registration_mode":"streamable_http",
        "url":url,
        "headers":{"X-Tenant":"catalog-marker"},
        "context_approved":false,
    })
}

async fn put(hub: &TestHub, path: &str, body: Value, status: StatusCode) -> TestResult<Value> {
    let (actual, response) = hub.request_admin(Method::PUT, path, Some(body)).await?;
    assert_eq!(actual, status, "{response}");
    if actual == StatusCode::CONFLICT {
        assert_eq!(response["code"], error_codes::REVISION_CONFLICT);
    }
    let raw = response.to_string();
    for marker in ["query-marker", "catalog-marker", "secret-marker"] {
        assert!(!raw.contains(marker));
    }
    Ok(response)
}

async fn cached(hub: &TestHub) -> TestResult<Value> {
    let (status, data) = hub.request_admin(Method::GET, ENDPOINT, None).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!data.to_string().contains("marker"));
    Ok(data)
}

async fn revisions(hub: &TestHub) -> TestResult<(u64, u64)> {
    Ok(hub
        .state
        .storage
        .read_snapshot(|conn| {
            let discovery = conn.query_row(
                "SELECT discovery_revision FROM upstreams WHERE slug = 'ci'",
                [],
                |row| row.get(0),
            )?;
            Ok::<_, StorageError>((access_revision(conn)?, discovery))
        })
        .await?)
}

#[tokio::test]
async fn registration_requires_a_fixed_destination_and_an_explicit_approval_cas() -> TestResult {
    let hub = TestHub::start("upstreams", Config::default(), 1000).await?;
    let request = registration("https://ci.example/mcp?team=query-marker");
    assert_eq!(
        hub.request_admin(Method::GET, ENDPOINT, None).await?.0,
        StatusCode::NOT_FOUND
    );
    for url in [
        "http://127.0.0.1/mcp",
        "https://127.0.0.1/mcp",
        "http://ci.example/mcp",
        "https://a:b@ci.example/mcp",
        "https://ci.example/mcp#fragment",
    ] {
        put(&hub, ENDPOINT, registration(url), StatusCode::BAD_REQUEST).await?;
    }
    for headers in [
        json!({"authorization":"secret-marker"}),
        json!({"x-tenant":"a","X-Tenant":"b"}),
        json!({"mcp-session-id":"default"}),
        json!({"x-client":"bad\r\nvalue"}),
    ] {
        let mut bad = request.clone();
        bad["headers"] = headers;
        put(&hub, ENDPOINT, bad, StatusCode::BAD_REQUEST).await?;
    }
    let first = put(&hub, ENDPOINT, request.clone(), StatusCode::CREATED).await?;
    let upstream = &first["upstream"];
    assert_eq!(upstream["address"], "https://ci.example/mcp");
    let mut same = request.clone();
    same["headers"] = json!({"x-tenant":"catalog-marker"});
    let retry = put(&hub, ENDPOINT, same, StatusCode::OK).await?;
    assert_eq!(retry, json!({"upstream":upstream, "outcome":"unchanged"}));
    assert_eq!(
        cached(&hub).await?,
        json!({"upstream":upstream,"discovered_at_ms":null,"tools":[]})
    );
    let mut change = request.clone();
    change["context_approved"] = json!(true);
    put(&hub, ENDPOINT, change.clone(), StatusCode::CONFLICT).await?;
    change["expected"] =
        json!({"kind":"existing", "upstream_id":upstream["upstream_id"], "config_version":1});
    let mut changed_text = change.clone();
    changed_text["url"] = json!("https://CI.example/mcp?team=query-marker");
    put(&hub, ENDPOINT, changed_text, StatusCode::CONFLICT).await?;
    assert_eq!(revisions(&hub).await?, (1, 0));
    let updated = put(&hub, ENDPOINT, change.clone(), StatusCode::OK).await?;
    assert_eq!(updated["outcome"], "updated");
    let new = &updated["upstream"];
    assert_eq!(new["upstream_id"], upstream["upstream_id"]);
    assert_eq!(new["destination_digest"], upstream["destination_digest"]);
    assert_eq!(new["config_version"], 2);
    put(&hub, ENDPOINT, change.clone(), StatusCode::CONFLICT).await?;
    change["expected"]["config_version"] = json!(2);
    let unchanged = put(&hub, ENDPOINT, change.clone(), StatusCode::OK).await?;
    assert_eq!(unchanged, json!({"upstream":new, "outcome":"unchanged"}));
    change["context_approved"] = json!(false);
    put(&hub, ENDPOINT, change.clone(), StatusCode::OK).await?;
    put(&hub, ENDPOINT, request, StatusCode::CONFLICT).await?;
    assert_eq!(revisions(&hub).await?, (3, 0));

    hub.write(|conn| {
        conn.execute("UPDATE upstreams SET disabled_at_ms = 1", [])?;
        Ok(())
    })
    .await?;
    change["expected"]["config_version"] = json!(3);
    put(&hub, ENDPOINT, change, StatusCode::CONFLICT).await?;
    assert_eq!(cached(&hub).await?["upstream"]["available"], false);
    hub.shutdown().await;
    Ok(())
}

fn credential(upstream: &Value, value: &str, previous: Option<&SharedAccount>) -> Value {
    let expected = match previous {
        Some(a) => {
            json!({"kind":"existing","account_id":a.account_id,"secret_version":a.secret_version})
        }
        None => json!({"kind":"absent"}),
    };
    json!({
        "expected":expected,
        "target":{"kind":"upstream","upstream_id":upstream["upstream_id"]},
        "secret":{"kind":"http_auth","auth":{"kind":"header","name":"X-Account","value":value}},
    })
}

async fn account(
    hub: &TestHub,
    upstream: &Value,
    secret: &str,
    previous: Option<&SharedAccount>,
) -> TestResult<SharedAccount> {
    let status = if previous.is_none() {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    let written = put(hub, ACCOUNT, credential(upstream, secret, previous), status).await?;
    Ok(serde_json::from_value(written["account"].clone())?)
}

#[tokio::test]
async fn shared_credentials_do_not_cross_immutable_targets() -> TestResult {
    let hub = TestHub::start("upstream-account", Config::default(), 1000).await?;
    let upstream = &put(
        &hub,
        ENDPOINT,
        registration("https://ci.example/a"),
        StatusCode::CREATED,
    )
    .await?["upstream"];
    let other = &put(
        &hub,
        "/v1/upstreams/other",
        registration("https://ci.example/b"),
        StatusCode::CREATED,
    )
    .await?["upstream"];
    let mut invalid = credential(upstream, "secret-marker", None);
    invalid["secret"] = json!({"kind":"secret_kv","entries":{"token":"secret-marker"}});
    put(&hub, ACCOUNT, invalid, StatusCode::BAD_REQUEST).await?;
    for name in ["Mcp-Param-Team", "mcp-name", "x-Tenant"] {
        let mut invalid = credential(upstream, "secret-marker", None);
        invalid["secret"]["auth"]["name"] = json!(name);
        put(&hub, ACCOUNT, invalid, StatusCode::BAD_REQUEST).await?;
    }
    let mut missing = credential(upstream, "secret-marker", None);
    missing["target"]["upstream_id"] = json!(UpstreamId::new());
    put(&hub, ACCOUNT, missing, StatusCode::CONFLICT).await?;
    let mut untagged = credential(upstream, "secret-marker", None);
    untagged.as_object_mut().ok_or("object")?.remove("target");
    put(&hub, ACCOUNT, untagged, StatusCode::BAD_REQUEST).await?;

    let first = account(&hub, upstream, "secret-marker", None).await?;
    let pin = first.pin();
    let incompatible = json!({
        "upstream_id":upstream["upstream_id"], "config_version":1,
        "account":{"kind":"ssh_key","account_id":pin.account_id,"secret_version":1},
    });
    let (status, error) = hub
        .request_admin(Method::POST, DISCOVER, Some(incompatible))
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error["extensions"]["path"], "/account");
    hub.state
        .storage
        .read_snapshot(move |conn| {
            assert!(check_account(conn, efferian_protocol::AccountTarget::Managed, &pin).is_err());
            assert!(
                read_sealed_account(conn, efferian_protocol::AccountTarget::Managed, &pin).is_err()
            );
            Ok::<_, StorageError>(())
        })
        .await?;
    let mut managed = credential(upstream, "secret-marker-2", Some(&first));
    managed["target"] = json!({"kind":"managed"});
    put(&hub, ACCOUNT, managed, StatusCode::CONFLICT).await?;
    put(
        &hub,
        ACCOUNT,
        credential(other, "secret-marker-2", Some(&first)),
        StatusCode::CONFLICT,
    )
    .await?;
    assert_eq!(
        account(&hub, upstream, "secret-marker", Some(&first)).await?,
        first
    );
    let second = account(&hub, upstream, "secret-marker-2", Some(&first)).await?;
    assert_eq!(second.account_id, first.account_id);
    assert_eq!(second.target, first.target);
    assert_eq!(second.secret_version.get(), 2);
    assert_eq!(revisions(&hub).await?, (2, 0));
    hub.write(|conn| {
        conn.execute(
            "UPDATE upstreams SET disabled_at_ms = 1 WHERE slug = 'ci'",
            [],
        )?;
        Ok(())
    })
    .await?;
    put(
        &hub,
        ACCOUNT,
        credential(upstream, "secret-marker-3", Some(&second)),
        StatusCode::CONFLICT,
    )
    .await?;
    let (_, info) = hub.request_admin(Method::GET, ACCOUNT, None).await?;
    assert_eq!(info["available"], false);
    hub.shutdown().await;
    Ok(())
}

// The test controls each response independently, so it can mutate real Hub
// state between pages and complete two discoveries in the opposite order.
struct Call {
    method: Value,
    headers: HeaderMap,
    answer: oneshot::Sender<Value>,
}

struct Provider {
    url: String,
    requests: mpsc::Receiver<Call>,
    serving: JoinHandle<std::io::Result<()>>,
}

impl Drop for Provider {
    fn drop(&mut self) {
        self.serving.abort();
    }
}

impl Provider {
    async fn start() -> TestResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/mcp?key=query-marker", listener.local_addr()?);
        let (send, requests) = mpsc::channel(8);
        let routes = Router::new().route(
            "/mcp",
            post(move |headers: HeaderMap, Json(body): Json<Value>| {
                let send = send.clone();
                async move {
                    let (answer, response) = oneshot::channel();
                    let call = Call {
                        headers,
                        method: body["method"].clone(),
                        answer,
                    };
                    send.send(call)
                        .await
                        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                    let result = response
                        .await
                        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                    Ok::<_, StatusCode>(Json(
                        json!({"jsonrpc":"2.0","id":body["id"],"result":result}),
                    ))
                }
            }),
        );
        let serving = tokio::spawn(async move { axum::serve(listener, routes).await });
        Ok(Self {
            url,
            requests,
            serving,
        })
    }

    async fn call(
        &mut self,
        method: &str,
        secret: Option<&str>,
    ) -> TestResult<oneshot::Sender<Value>> {
        let call = timeout(DEADLINE, self.requests.recv())
            .await?
            .ok_or("provider stopped")?;
        assert_eq!(call.method, method);
        assert!(call.headers.get("authorization").is_none());
        assert_eq!(call.headers["x-tenant"], "catalog-marker");
        assert_eq!(
            call.headers
                .get("x-account")
                .map(|v| v.to_str())
                .transpose()?,
            secret
        );
        Ok(call.answer)
    }

    async fn begin(&mut self, secret: Option<&str>) -> TestResult<oneshot::Sender<Value>> {
        self.call("server/discover", secret)
            .await?
            .send(capabilities())
            .map_err(|_| "discovery request cancelled")?;
        self.call("tools/list", secret).await
    }
}

fn capabilities() -> Value {
    json!({
        "resultType":"complete", "supportedVersions":["2026-07-28"],
        "capabilities":{"tools":{}}, "ttlMs":0, "cacheScope":"private",
    })
}

fn discover(
    hub: &TestHub,
    upstream: &Value,
    account: Option<&SharedAccount>,
) -> JoinHandle<TestResult<(StatusCode, Value)>> {
    let mut request = json!({
        "upstream_id":upstream["upstream_id"], "config_version":upstream["config_version"],
    });
    if let Some(account) = account {
        request["account"] = json!(account.pin());
    }
    let state = hub.state.clone();
    let router = hub.router.clone();
    let token = hub.admin_token.clone();
    tokio::spawn(async move {
        send_json(
            &state,
            &router,
            Method::POST,
            DISCOVER,
            &token,
            Some(request),
        )
        .await
    })
}

async fn finish(
    handle: JoinHandle<TestResult<(StatusCode, Value)>>,
    expected: StatusCode,
) -> TestResult<Value> {
    let (status, data) = timeout(DEADLINE, handle).await???;
    assert_eq!(status, expected, "{data}");
    if expected == StatusCode::CONFLICT {
        assert_eq!(data["code"], error_codes::REVISION_CONFLICT);
    }
    Ok(data)
}

fn page(name: &str) -> Value {
    json!({"tools":[{"name":name,"inputSchema":{"type":"object"}}]})
}

fn loopback() -> TestResult<Config> {
    Ok(toml::from_str("allowed_egress_cidrs=['127.0.0.1/32']")?)
}

#[tokio::test]
async fn cached_detail_decodes_and_encodes_in_one_cpu_job() -> TestResult {
    let mut server = Provider::start().await?;
    let hub = TestHub::start("discovery-cpu", loopback()?, 1000).await?;
    let request = registration(&server.url);
    let source = &put(&hub, ENDPOINT, request, StatusCode::CREATED).await?["upstream"];
    let run = discover(&hub, source, None);
    let mut result = page("jobs");
    result["tools"][0]["inputSchema"]["const"] = json!(vec!["x"; 32768]);
    server
        .begin(None)
        .await?
        .send(result)
        .map_err(|_| "request cancelled")?;
    let expected = finish(run, StatusCode::OK).await?;

    let actual = timeout(DEADLINE, async {
        let cpu = &hub.state.cpu_offload;
        cpu.forget_permits(cpu.available_permits());
        let mut read = pin!(cached(&hub));
        // Offer one permit until GET has queued for it, then reserve its
        // return before the blocking job starts. A second job cannot run.
        poll_fn(|cx| {
            assert!(read.as_mut().poll(cx).is_pending());
            cpu.add_permits(1);
            match cpu.forget_permits(1) {
                0 => Poll::Ready(()),
                _ => Poll::Pending,
            }
        })
        .await;
        let mut reclaim = pin!(cpu.acquire());
        assert!(futures_util::poll!(&mut reclaim).is_pending());
        read.await
    })
    .await??;
    assert_eq!(actual, expected);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn basic_auth_can_expand_beyond_the_account_body_limit() -> TestResult {
    let mut server = Provider::start().await?;
    let hub = TestHub::start("discovery-basic", loopback()?, 1000).await?;
    let source = &put(
        &hub,
        ENDPOINT,
        registration(&server.url),
        StatusCode::CREATED,
    )
    .await?["upstream"];
    let mut body = credential(source, "", None);
    body["secret"]["auth"] =
        json!({"kind":"basic","username":"svc","password":"a".repeat(200 * 1024)});
    let created = put(&hub, ACCOUNT, body, StatusCode::CREATED).await?;
    let account = serde_json::from_value(created["account"].clone())?;
    let run = discover(&hub, source, Some(&account));
    for (method, result) in [
        ("server/discover", capabilities()),
        ("tools/list", page("reports")),
    ] {
        let call = timeout(DEADLINE, server.requests.recv())
            .await?
            .ok_or("provider stopped")?;
        assert_eq!(call.method, method);
        let auth = call.headers["authorization"].as_bytes();
        assert!(auth.starts_with(b"Basic c3ZjOm"));
        assert!(auth.len() > MAX_API_BODY_BYTES);
        assert_eq!(call.headers.get_all("authorization").iter().count(), 1);
        call.answer.send(result).map_err(|_| "request cancelled")?;
    }
    finish(run, StatusCode::OK).await?;
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn account_rotation_fences_the_next_page_and_reconfiguration_fences_commit() -> TestResult {
    let mut server = Provider::start().await?;
    let hub = TestHub::start("discovery-fence", loopback()?, 1000).await?;
    let request = registration(&server.url);
    let source = &put(&hub, ENDPOINT, request.clone(), StatusCode::CREATED).await?["upstream"];
    let first = account(&hub, source, "secret-marker-1", None).await?;

    let initial = discover(&hub, source, Some(&first));
    server
        .begin(Some("secret-marker-1"))
        .await?
        .send(page("original"))
        .map_err(|_| "first request cancelled")?;
    let before = finish(initial, StatusCode::OK).await?;
    assert_eq!(before, cached(&hub).await?);
    assert_eq!(revisions(&hub).await?, (1, 1));
    assert_eq!(before["discovered_at_ms"], 1000);

    let in_flight = discover(&hub, source, Some(&first));
    let held = server.begin(Some("secret-marker-1")).await?;
    // The writer must remain available while the provider holds its response.
    let second = timeout(
        DEADLINE,
        account(&hub, source, "secret-marker-2", Some(&first)),
    )
    .await??;
    let mut partial = page("partial");
    partial["nextCursor"] = json!("next");
    held.send(partial)
        .map_err(|_| "interrupted before release")?;
    finish(in_flight, StatusCode::CONFLICT).await?;
    finish(discover(&hub, source, Some(&first)), StatusCode::CONFLICT).await?;
    assert!(server.requests.is_empty());
    assert_eq!(before, cached(&hub).await?);
    assert_eq!(revisions(&hub).await?, (1, 1));

    let late = discover(&hub, source, Some(&second));
    let held = server.begin(Some("secret-marker-2")).await?;
    let mut approval = request;
    approval["expected"] =
        json!({"kind":"existing","upstream_id":source["upstream_id"],"config_version":1});
    approval["context_approved"] = json!(true);
    let approved = put(&hub, ENDPOINT, approval, StatusCode::OK).await?;
    held.send(page("late"))
        .map_err(|_| "interrupted before commit")?;
    finish(late, StatusCode::CONFLICT).await?;
    let after = cached(&hub).await?;
    assert_eq!(after["upstream"], approved["upstream"]);
    assert_eq!(after["tools"], before["tools"]);
    assert_eq!(after["discovered_at_ms"], before["discovered_at_ms"]);
    assert_eq!(revisions(&hub).await?, (2, 1));
    finish(discover(&hub, source, Some(&second)), StatusCode::CONFLICT).await?;

    let revoked = discover(&hub, &approved["upstream"], Some(&second));
    let held = server.begin(Some("secret-marker-2")).await?;
    hub.write(|conn| {
        conn.execute("UPDATE auth_tokens SET revoked_at_ms = 1001", [])?;
        Ok(())
    })
    .await?;
    held.send(page("withdrawn"))
        .map_err(|_| "token cancelled")?;
    finish(revoked, StatusCode::UNAUTHORIZED).await?;
    assert_eq!(revisions(&hub).await?, (2, 1));
    assert!(server.requests.is_empty());
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn stale_discovery_cannot_overwrite_a_newer_observation_even_at_the_same_time() -> TestResult
{
    let mut server = Provider::start().await?;
    let hub = TestHub::start("discovery-order", loopback()?, 1000).await?;
    let source = &put(
        &hub,
        ENDPOINT,
        registration(&server.url),
        StatusCode::CREATED,
    )
    .await?["upstream"];
    let earlier = discover(&hub, source, None);
    let earlier_page = server.begin(None).await?;
    let later = discover(&hub, source, None);
    server
        .begin(None)
        .await?
        .send(page("new"))
        .map_err(|_| "second request cancelled")?;
    let committed = finish(later, StatusCode::OK).await?;
    earlier_page
        .send(page("old"))
        .map_err(|_| "first request cancelled")?;
    finish(earlier, StatusCode::CONFLICT).await?;
    assert_eq!(committed["tools"][0]["tool"]["name"], "new");
    assert_eq!(committed, cached(&hub).await?);
    assert_eq!(revisions(&hub).await?, (1, 1));

    let empty = discover(&hub, source, None);
    server
        .begin(None)
        .await?
        .send(json!({"tools":[]}))
        .map_err(|_| "empty request cancelled")?;
    assert_eq!(finish(empty, StatusCode::OK).await?["tools"], json!([]));
    assert_eq!(revisions(&hub).await?, (1, 2));
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn publication_proof_respects_current_policy_and_selected_contracts() -> TestResult {
    let mut server = Provider::start().await?;
    let hub = TestHub::start("discovery-proof", loopback()?, 1000).await?;
    let mut request = registration(&server.url);
    request["context_approved"] = json!(true);
    let source = &put(&hub, ENDPOINT, request, StatusCode::CREATED).await?["upstream"];
    let mut previous: Option<(super::DiscoveryProof, String)> = None;
    for neighbor in ["users", "groups"] {
        let run = discover(&hub, source, None);
        server
            .begin(None)
            .await?
            .send(json!({"tools":[page("jobs")["tools"][0], page(neighbor)["tools"][0]]}))
            .map_err(|_| "request cancelled")?;
        let current: UpstreamDetail = serde_json::from_value(finish(run, StatusCode::OK).await?)?;
        let policy = hub.state.config.egress_policy();
        let proof = hub
            .state
            .storage
            .read_snapshot(move |conn| {
                let id = current.upstream.upstream_id;
                let jobs = ("jobs", current.tools[0].contract_digest.as_str());
                let other = (
                    current.tools[1].tool.name.as_str(),
                    current.tools[1].contract_digest.as_str(),
                );
                let check = |pairs: &[(&str, &str)], pol: &efferian_protocol::EgressPolicy| {
                    let snap =
                        super::DiscoverySnapshot::read(conn, id)?.ok_or_else(super::conflict)?;
                    snap.decode_verified(pol)?
                        .check_contracts(pairs.iter().copied())?
                        .ok_or_else(super::conflict)
                };
                let proof = check(&[jobs, jobs, other], &policy)?;
                assert!(proof.confirm(conn)?);
                assert!(check(&[jobs], &Config::default().egress_policy()).is_err());
                assert!(check(&[jobs, ("jobs", other.1)], &policy).is_err());
                assert!(check(&[jobs, ("missing", other.1)], &policy).is_err());
                if let Some((old, digest)) = previous {
                    assert!(!old.confirm(conn)?);
                    assert_eq!(digest, jobs.1);
                    assert_eq!(check(&[jobs], &policy)?, proof);
                }
                Ok::<_, crate::http::ApiError>((proof, jobs.1.to_owned()))
            })
            .await?;
        previous = Some(proof);
    }
    assert!(server.requests.is_empty());

    // Lossy JSON numbers persisted in `discovered_tools_json` must fail closed
    // with 500 on both GET /v1/upstreams/{slug} and DiscoverySnapshot::decode_verified.
    let up_id: UpstreamId = serde_json::from_value(source["upstream_id"].clone())?;
    let pol = hub.state.config.egress_policy();
    for lossy in [
        r#"[{"name":"jobs","input_schema":{"type":"object","properties":{"n":{"type":"number","minimum":1.0000000000000001e18}}}}]"#,
        r#"[{"name":"jobs","input_schema":{"type":"object","properties":{"n":{"type":"number","minimum":9007199254740993.0}}}}]"#,
    ] {
        hub.write(move |conn| {
            conn.execute(
                "UPDATE upstreams SET discovered_tools_json = ?1 WHERE upstream_id = ?2",
                rusqlite::params![lossy, up_id.to_string()],
            )?;
            Ok(())
        })
        .await?;
        let (status, err) = hub.request_admin(Method::GET, ENDPOINT, None).await?;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{err}");
        let pol_clone = pol.clone();
        let decode_res = hub
            .state
            .storage
            .read_snapshot(move |conn| {
                let snap = super::DiscoverySnapshot::read(conn, up_id)?
                    .ok_or_else(crate::http::ApiError::internal)?;
                snap.decode_verified(&pol_clone)
            })
            .await;
        assert!(decode_res.is_err());
    }
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn cache_accounting_charges_exact_utf8_bytes_and_rolls_back_excess_growth() -> TestResult {
    let mut server = Provider::start().await?;
    let request = registration(&format!("{}&language=français", server.url));
    let registration_bytes = request["url"].as_str().ok_or("url")?.len()
        + "streamable_http".len()
        + request["headers"].to_string().len();
    let exact = json!([{"name":"jobs", "description":"café", "input_schema":{"type":"object"}}]);
    let mut config = loopback()?;
    config.max_catalog_bytes = (registration_bytes + exact.to_string().len()) as u64;
    let hub = TestHub::start("discovery-quota", config, 1000).await?;
    let source = &put(&hub, ENDPOINT, request.clone(), StatusCode::CREATED).await?["upstream"];
    for (name, status, revision) in [
        ("jobs", StatusCode::OK, 1),
        ("jobs2", StatusCode::SERVICE_UNAVAILABLE, 1),
        ("job", StatusCode::OK, 2),
        ("jobs", StatusCode::OK, 3),
    ] {
        let handle = discover(&hub, source, None);
        let mut result = page(name);
        result["tools"][0]["description"] = json!("café");
        server
            .begin(None)
            .await?
            .send(result)
            .map_err(|_| "request cancelled")?;
        let data = finish(handle, status).await?;
        if status.is_success() {
            assert_eq!(data["tools"][0]["tool"]["name"], name);
        } else {
            assert_eq!(data["code"], error_codes::STORAGE_PRESSURE);
            assert_eq!(cached(&hub).await?["tools"][0]["tool"], exact[0]);
        }
        assert_eq!(revisions(&hub).await?, (1, revision));
    }
    let retry = put(&hub, ENDPOINT, request, StatusCode::OK).await?;
    assert_eq!(retry["outcome"], "unchanged");
    assert_eq!(cached(&hub).await?["tools"][0]["tool"], exact[0]);
    assert_eq!(revisions(&hub).await?, (1, 3));
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn revoking_context_approved_succeeds_under_catalog_pressure_while_granting_fails()
-> TestResult {
    let mut server = Provider::start().await?;
    let mut request = registration(&server.url);
    request["context_approved"] = json!(true);
    // Give the upstream ~100 KiB of headers (~25 overflow pages) PLUS ~100 KiB
    // of cached tools (~25 overflow pages) so the single row spans ~50 overflow
    // pages — larger than the remaining headroom in the DB.
    let mut headers = serde_json::Map::new();
    headers.insert("X-Tenant".into(), json!("catalog-marker"));
    for i in 0..25 {
        headers.insert(format!("X-Pad-{i:02}"), json!("h".repeat(4000)));
    }
    request["headers"] = Value::Object(headers);
    let config: Config =
        toml::from_str("allowed_egress_cidrs=['127.0.0.1/32']\nmax_page_count=300")?;
    let hub = TestHub::start("upstream-revoke-pressure", config, 1000).await?;
    let source = &put(&hub, ENDPOINT, request.clone(), StatusCode::CREATED).await?["upstream"];

    // Populate a multi-page cached catalog (~100 KiB overflow pages) on the upstream.
    let run = discover(&hub, source, None);
    let mut big = page("jobs");
    big["tools"][0]["description"] = json!("x".repeat(100 * 1024));
    server
        .begin(None)
        .await?
        .send(big)
        .map_err(|_| "request cancelled")?;
    let discovered = finish(run, StatusCode::OK).await?;

    // Push DB physical usage past 90% so free headroom (< 20 pages) is strictly
    // smaller than the ~50 overflow pages of the `upstreams` row itself.
    hub.write(|conn| {
        let count: u32 = conn.query_row("PRAGMA page_count", [], |r| r.get(0))?;
        let free: u32 = conn.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
        let used = count - free;
        let fill_pages = 282u32.saturating_sub(used);
        if fill_pages > 0 {
            let admin: String = conn.query_row(
                "SELECT principal_id FROM principals WHERE kind = 'admin' LIMIT 1",
                [],
                |r| r.get(0),
            )?;
            conn.execute(
                "INSERT INTO accounts(account_id, slug, owner_principal_id, visibility, kind,
                                      sealed_secret_blob, created_at_ms, updated_at_ms)
                 VALUES (?1, 'filler', ?2, 'private', 'secret_kv', zeroblob(?3), 0, 0)",
                rusqlite::params![
                    efferian_protocol::AccountId::new().to_string(),
                    admin,
                    fill_pages * 4096
                ],
            )?;
        }
        Ok(())
    })
    .await?;
    let (max_pages, page_count, freelist_count) = hub
        .state
        .storage
        .execute_work(0, |tx| {
            let max_pages: u32 = tx
                .conn()
                .query_row("PRAGMA max_page_count", [], |r| r.get(0))?;
            let page_count: u32 = tx.conn().query_row("PRAGMA page_count", [], |r| r.get(0))?;
            let freelist_count: u32 = tx
                .conn()
                .query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
            Ok::<_, crate::storage::WriteTxError<std::convert::Infallible>>((
                max_pages,
                page_count,
                freelist_count,
            ))
        })
        .await?;
    assert_eq!(max_pages, 300);
    assert!(
        max_pages - page_count + freelist_count < 25,
        "headroom must be smaller than the ~50-page upstream row: max={max_pages}, count={page_count}, free={freelist_count}"
    );

    // Revoking trust (`true -> false`) MUST succeed by reusing all 3 overflow chains
    // (`url`, `headers_template_json`, `discovered_tools_json`) inside the savepoint.
    let mut revoke = request.clone();
    revoke["expected"] = json!({
        "kind": "existing",
        "upstream_id": source["upstream_id"],
        "config_version": 1,
    });
    revoke["context_approved"] = json!(false);
    let revoked = put(&hub, ENDPOINT, revoke, StatusCode::OK).await?;
    assert_eq!(revoked["outcome"], "updated");
    assert_eq!(revoked["upstream"]["context_approved"], false);
    assert_eq!(revoked["upstream"]["config_version"], 2);
    assert_eq!(cached(&hub).await?["tools"], discovered["tools"]);

    // Re-granting trust (`false -> true`) stays gated by catalog growth pressure (503).
    let mut grant_back = request;
    grant_back["expected"] = json!({
        "kind": "existing",
        "upstream_id": source["upstream_id"],
        "config_version": 2,
    });
    grant_back["context_approved"] = json!(true);
    let blocked = put(&hub, ENDPOINT, grant_back, StatusCode::SERVICE_UNAVAILABLE).await?;
    assert_eq!(blocked["code"], error_codes::STORAGE_PRESSURE);
    assert_eq!(cached(&hub).await?["upstream"]["context_approved"], false);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn tightened_egress_policy_blocks_discovery_before_outbound_request() -> TestResult {
    let mut server = Provider::start().await?;
    let hub = TestHub::start("discovery-tight-egress", loopback()?, 1000).await?;
    let source = &put(
        &hub,
        ENDPOINT,
        registration(&server.url),
        StatusCode::CREATED,
    )
    .await?["upstream"];
    // Build a second AppState on the same DB with default egress policy (127.0.0.1/32 disallowed)
    // by inserting the loopback URL into a fresh Hub with default policy.
    let strict = TestHub::start("discovery-strict-egress", Config::default(), 1000).await?;
    let url = server.url.clone();
    let id = UpstreamId::new();
    strict
        .write(move |conn| {
            conn.execute(
                "INSERT INTO upstreams(upstream_id, slug, url, registration_mode, config_version,
                                       context_approved, created_at_ms, updated_at_ms)
                 VALUES (?1, 'ci', ?2, 'streamable_http', 1, 1, 1000, 1000)",
                rusqlite::params![id.to_string(), url],
            )?;
            Ok(())
        })
        .await?;
    let mut req_source = source.clone();
    req_source["upstream_id"] = json!(id);
    req_source["config_version"] = json!(1);
    finish(discover(&strict, &req_source, None), StatusCode::CONFLICT).await?;
    assert!(server.requests.try_recv().is_err());
    strict.shutdown().await;
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn discovery_slots_gate_before_offload_and_hold_through_save() -> TestResult {
    let mut server = Provider::start().await?;
    let hub = TestHub::start("discovery-bulkhead", loopback()?, 1000).await?;
    let source = &put(
        &hub,
        ENDPOINT,
        registration(&server.url),
        StatusCode::CREATED,
    )
    .await?["upstream"];
    let initial_slots = hub.state.discovery_slots.available_permits();
    let cpu_total = hub.state.cpu_offload.available_permits();

    // 1. When all discovery_slots are occupied, bad account kind still fails
    //    fast with 400 invalid_input ahead of 503 overloaded, while a valid
    //    request fails fast with 503 overloaded before touching ReadPool or
    //    cpu_offload (even with zero cpu_offload permits available).
    let slots_held = std::sync::Arc::clone(&hub.state.discovery_slots)
        .acquire_many_owned(initial_slots as u32)
        .await?;
    let cpu_held = std::sync::Arc::clone(&hub.state.cpu_offload)
        .acquire_many_owned(cpu_total as u32)
        .await?;
    let bad_account = json!({
        "account_id": efferian_protocol::AccountId::new(),
        "kind": "secret_kv",
        "secret_version": 1,
    });
    let (bad_status, bad) = timeout(
        Duration::from_secs(3),
        hub.request_admin(
            Method::POST,
            DISCOVER,
            Some(json!({
                "upstream_id": source["upstream_id"],
                "config_version": source["config_version"],
                "account": bad_account,
            })),
        ),
    )
    .await??;
    assert_eq!(bad_status, StatusCode::BAD_REQUEST, "{bad}");
    assert_eq!(bad["code"], error_codes::INVALID_INPUT);
    assert_eq!(bad["extensions"]["path"], "/account");
    let overloaded = timeout(
        Duration::from_secs(3),
        finish(
            discover(&hub, source, None),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    )
    .await??;
    assert_eq!(overloaded["code"], error_codes::OVERLOADED);
    assert!(server.requests.try_recv().is_err());
    drop(cpu_held);
    drop(slots_held);
    assert_eq!(hub.state.discovery_slots.available_permits(), initial_slots);

    // 2. Once admitted, the discovery slot remains held across DB persistence
    //    (`discovery.save`) and response encoding, then releases cleanly.
    let (release, anchor) = crate::test_support::pause_writer(&hub.state.storage).await?;
    let handle = discover(&hub, source, None);
    server
        .begin(None)
        .await?
        .send(page("jobs"))
        .map_err(|_| "request cancelled")?;
    crate::test_support::wait_for_queue(&hub.state.storage, 1).await?;
    assert_eq!(
        hub.state.discovery_slots.available_permits(),
        initial_slots - 1
    );
    release.send(()).map_err(|_| "writer stopped")?;
    anchor.await?;
    let ok = finish(handle, StatusCode::OK).await?;
    assert_eq!(ok["tools"][0]["tool"]["name"], "jobs");
    assert_eq!(hub.state.discovery_slots.available_permits(), initial_slots);

    // 3. Graceful shutdown (`state.stop()`) during a multi-page discovery
    //    aborts inside `egress::discover`, joins the transport worker, and
    //    offloads `DiscoveryCleanup` (`>= 8 KiB`) onto `cpu_offload` before
    //    releasing `discovery_slots` and returning 503 overloaded.
    let handle = discover(&hub, source, None);
    server
        .begin(None)
        .await?
        .send(json!({
            "tools": [{
                "name": "jobs",
                "description": "x".repeat(8192),
                "inputSchema": {"type": "object"}
            }],
            "nextCursor": "page-2"
        }))
        .map_err(|_| "request cancelled")?;
    let _stalled = server.call("tools/list", None).await?;
    assert_eq!(
        hub.state.discovery_slots.available_permits(),
        initial_slots - 1
    );
    let cpu_held = std::sync::Arc::clone(&hub.state.cpu_offload)
        .acquire_many_owned(cpu_total as u32)
        .await?;
    hub.state.stop();
    timeout(Duration::from_secs(3), async {
        while hub.state.cpu_offload_waiters() < 1 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    assert_eq!(
        hub.state.discovery_slots.available_permits(),
        initial_slots - 1
    );
    drop(cpu_held);
    let stopped = timeout(
        Duration::from_secs(3),
        finish(handle, StatusCode::SERVICE_UNAVAILABLE),
    )
    .await??;
    assert_eq!(stopped["code"], error_codes::OVERLOADED);
    assert_eq!(hub.state.discovery_slots.available_permits(), initial_slots);
    hub.shutdown().await;
    Ok(())
}
