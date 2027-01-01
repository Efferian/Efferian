use super::*;

fn secret(value: &str, previous: Option<&Value>) -> Value {
    let expected = match previous {
        Some(account) => json!({
            "kind":"existing",
            "account_id":account["account_id"],
            "secret_version":account["secret_version"],
        }),
        None => json!({"kind":"absent"}),
    };
    json!({
        "expected":expected, "target":{"kind":"managed"},
        "secret":{"kind":"secret_kv","entries":{"token":value}},
    })
}

async fn save(
    hub: &TestHub,
    value: &str,
    previous: Option<&Value>,
) -> TestResult<(StatusCode, Value)> {
    let response = hub
        .request_admin(Method::PUT, ACCOUNT, Some(secret(value, previous)))
        .await?;
    assert!(!response.1.to_string().contains(value));
    Ok(response)
}

fn with_account(account: &Value) -> Value {
    let mut candidate = script("printf '{}'");
    candidate["definition"]["spec"]["account_id"] = account["account_id"].clone();
    candidate["definition"]["spec"]["env"] =
        json!({"REPORT_TOKEN":{"kind":"secret","key":"token"}});
    candidate["account"] = json!({
        "kind":account["kind"],
        "account_id":account["account_id"],
        "secret_version":account["secret_version"],
    });
    candidate
}

async fn blob(hub: &TestHub) -> TestResult<Vec<u8>> {
    Ok(hub
        .state
        .storage
        .read_snapshot(|conn| {
            conn.query_row("SELECT sealed_secret_blob FROM accounts", [], |row| {
                row.get(0)
            })
            .map_err(StorageError::from)
        })
        .await?)
}

#[tokio::test]
async fn shared_secrets_are_conditional_sealed_and_independent_of_revision_identity() -> TestResult
{
    let (hub, _) = fixture(Config::default()).await?;
    let token = "first-material-that-must-stay-sealed";
    let next = "second-material-that-must-stay-sealed";
    let (status, data) = save(&hub, token, None).await?;
    assert_eq!(status, StatusCode::CREATED);
    let account = &data["account"];
    assert_eq!(account["target"], json!({"kind":"managed"}));
    assert_eq!(account["secret_version"], 1);
    assert_eq!(account["kind"], "secret_kv");
    let sealed = blob(&hub).await?;
    assert!(sealed.starts_with(b"EFS1"));
    assert!(
        !sealed
            .windows(token.len())
            .any(|bytes| bytes == token.as_bytes())
    );
    let (status, info) = hub.request_admin(Method::GET, ACCOUNT, None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(info, *account);
    assert_conflict(save(&hub, token, None).await?);
    let (status, equal) = save(&hub, token, Some(account)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(equal["outcome"], "unchanged");
    assert_eq!(blob(&hub).await?, sealed);
    let mut wrong_kind = secret(next, Some(account));
    wrong_kind["secret"] = json!({"kind":"http_auth","auth":{"kind":"bearer","token":next}});
    assert_conflict(
        hub.request_admin(Method::PUT, ACCOUNT, Some(wrong_kind))
            .await?,
    );
    let mut wrong_id = account.clone();
    wrong_id["account_id"] = json!(efferian_protocol::AccountId::new());
    assert_conflict(save(&hub, token, Some(&wrong_id)).await?);

    let candidate = with_account(account);
    let initial = plan(&hub, &candidate).await?;
    assert!(!initial.to_string().contains(token));
    assert_eq!(initial["pins"]["account"]["secret_version"], 1);
    let request = stage_request(&candidate, &initial);
    let (status, result) = put(&hub, &request).await?;
    assert_eq!(status, StatusCode::CREATED);
    assert!(!result.to_string().contains(token));
    assert_eq!(result["tool_version"], 1);
    let before = counts(&hub).await?;

    // The rotation commits ahead of a prepared replay in the same writer batch.
    let mutation = save(&hub, next, Some(account));
    assert_conflict(after_mutation(&hub, put(&hub, &request), mutation).await?);
    assert_ne!(blob(&hub).await?, sealed);
    assert_conflict(save(&hub, next, Some(account)).await?);
    assert_conflict(put(&hub, &request).await?);
    let updated = hub.request_admin(Method::GET, ACCOUNT, None).await?.1;
    assert_eq!(updated["account_id"], account["account_id"]);
    assert_eq!(updated["secret_version"], 2);
    let candidate = with_account(&updated);
    let rotated = plan(&hub, &candidate).await?;
    assert_eq!(rotated["definition_digest"], initial["definition_digest"]);
    assert_eq!(rotated["pins"]["account"]["secret_version"], 2);
    assert_eq!(rotated["change"], "unchanged");
    assert_eq!(
        put(&hub, &stage_request(&candidate, &rotated)).await?.1["tool_version"],
        1
    );
    let mut missing = candidate;
    missing["definition"]["spec"]["env"]["REPORT_TOKEN"]["key"] = json!("missing");
    let (status, error) = hub
        .request_admin(Method::POST, PLAN, Some(json!({"candidate":missing})))
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        error["extensions"]["path"],
        "/candidate/definition/spec/env/REPORT_TOKEN"
    );
    assert!(!error.to_string().contains(next));
    assert_eq!(counts(&hub).await?, before);

    // Replacing an envelope with the previous version must fail the Vault check.
    hub.write(move |conn| {
        conn.execute("UPDATE accounts SET sealed_secret_blob = ?1", [sealed])?;
        Ok(())
    })
    .await?;
    let request = stage_request(&with_account(&updated), &rotated);
    assert_eq!(
        put(&hub, &request).await?.0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        hub.request_admin(Method::GET, ACCOUNT, None).await?.1,
        updated
    );
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn racing_account_writes_require_the_exact_base_even_for_the_same_secret() -> TestResult {
    let (hub, _) = fixture(Config::default()).await?;
    let mut previous = None;
    for (number, value, success) in [
        (1, "initial-material", StatusCode::CREATED),
        (2, "rotated-material", StatusCode::OK),
    ] {
        let save_once = || save(&hub, value, previous.as_ref());
        let (a, b) = tokio::try_join!(save_once(), save_once())?;
        let (winner, loser) = if a.0 == success { (a, b) } else { (b, a) };
        assert_eq!(winner.0, success);
        assert_conflict(loser);
        assert_eq!(winner.1["account"]["secret_version"], number);
        previous = Some(winner.1["account"].clone());
    }
    assert_eq!(counts(&hub).await?[2], 1);
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn account_selection_requires_shared_visibility_and_active_pins() -> TestResult {
    let (hub, _) = fixture(Config::default()).await?;
    let before = counts(&hub).await?;
    let mut invalid = secret("unused", None);
    invalid["secret"]["entries"] = json!({});
    let (status, problem) = hub
        .request_admin(Method::PUT, ACCOUNT, Some(invalid))
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(problem["extensions"]["path"], "/secret");
    assert_eq!(problem["detail"], "invalid secret entries count");

    for (payload, expected_detail, sentinel) in [
        (
            json!({
                "expected": {"kind": "absent"},
                "target": {"kind": "managed"},
                "secret": {"kind": "http_auth", "auth": {"kind": "bearer", "token": "SECRET_BEARER\r\nbad"}}
            }),
            "invalid HTTP header value",
            "SECRET_BEARER",
        ),
        (
            json!({
                "expected": {"kind": "absent"},
                "target": {"kind": "managed"},
                "secret": {"kind": "ssh_key", "private_key_pem": "NOT_A_PEM_SECRET_KEY"}
            }),
            "invalid SSH private key PEM envelope",
            "NOT_A_PEM_SECRET_KEY",
        ),
    ] {
        let (status, problem) = hub
            .request_admin(Method::PUT, ACCOUNT, Some(payload))
            .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
        assert_eq!(problem["extensions"]["path"], "/secret");
        assert_eq!(problem["detail"], expected_detail);
        assert!(!problem.to_string().contains(sentinel), "{problem}");
    }

    let duplicate = br#"{"expected":{"kind":"absent"},"target":{"kind":"managed"},"secret":{"kind":"secret_kv","entries":{"t":"secret-one","t":"secret-two"}}}"#;
    let (status, problem) = hub
        .request_bytes(Method::PUT, ACCOUNT, &hub.admin_token, duplicate.to_vec())
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!problem.to_string().contains("secret-"));
    assert_eq!(counts(&hub).await?, before);

    let (_, data) = save(&hub, "private-sentinel", None).await?;
    let account = &data["account"];
    let candidate = with_account(account);
    let mut unused = candidate.clone();
    unused["definition"]["spec"]["env"] = json!({});
    let (status, error) = hub
        .request_admin(Method::POST, PLAN, Some(json!({"candidate":unused})))
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        error["extensions"]["path"],
        "/candidate/definition/spec/account_id"
    );
    let request = stage_request(&candidate, &plan(&hub, &candidate).await?);
    hub.write(|conn| {
        conn.execute("UPDATE accounts SET disabled_at_ms = 10", [])?;
        Ok(())
    })
    .await?;
    assert_eq!(
        hub.request_admin(Method::GET, ACCOUNT, None).await?.1["available"],
        false
    );
    assert_conflict(save(&hub, "new-material", Some(account)).await?);
    assert_conflict(put(&hub, &request).await?);
    hub.write(|conn| {
        conn.execute(
            "UPDATE accounts SET visibility = 'private', disabled_at_ms = NULL",
            [],
        )?;
        Ok(())
    })
    .await?;
    assert_eq!(
        hub.request_admin(Method::GET, ACCOUNT, None).await?.0,
        StatusCode::NOT_FOUND
    );
    assert_conflict(put(&hub, &request).await?);
    let (status, new) = save(&hub, "new-shared", None).await?;
    assert_eq!(status, StatusCode::CREATED);
    assert_ne!(new["account"]["account_id"], account["account_id"]);
    assert_conflict(put(&hub, &request).await?);
    hub.shutdown().await;
    Ok(())
}

async fn usage(hub: &TestHub) -> TestResult<usize> {
    Ok(hub
        .state
        .storage
        .read_snapshot(|conn| {
            conn.query_row(
                "SELECT (SELECT sum(octet_length(definition_json)) FROM tool_revisions)
                  + (SELECT sum(length(sealed_secret_blob)) FROM accounts)",
                [],
                |row| row.get(0),
            )
            .map_err(StorageError::from)
        })
        .await?)
}

#[tokio::test]
async fn a_full_catalog_rejects_growth_but_preserves_reads_and_exact_retries() -> TestResult {
    let config = toml::from_str("max_catalog_bytes=4096\nmax_catalog_slugs=2")?;
    let (hub, _) = fixture(config).await?;
    let first = "initial-material";
    let (_, data) = save(&hub, first, None).await?;
    let candidate = script("first");
    let request = stage_request(&candidate, &plan(&hub, &candidate).await?);
    assert_eq!(put(&hub, &request).await?.0, StatusCode::CREATED);
    let full = "x".repeat(4096 - usage(&hub).await? + first.len());
    let (status, data) = save(&hub, &full, Some(&data["account"])).await?;
    assert_eq!(status, StatusCode::OK);
    let account = &data["account"];
    assert_eq!(usage(&hub).await?, 4096);
    assert_eq!(
        save(&hub, &full, Some(account)).await?.1["outcome"],
        "unchanged"
    );
    assert_eq!(put(&hub, &request).await?.1["outcome"], "unchanged");
    let next = script("second");
    let planned = plan(&hub, &next).await?;
    assert_eq!(planned["change"], "updated");
    for (status, error) in [
        put(&hub, &stage_request(&next, &planned)).await?,
        save(&hub, &format!("{full}x"), Some(account)).await?,
    ] {
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(error["code"], error_codes::STORAGE_PRESSURE);
        assert_eq!(error["retryable"], true);
    }
    assert_eq!(usage(&hub).await?, 4096);
    assert_eq!(
        hub.request_admin(Method::GET, ACCOUNT, None).await?.1,
        *account
    );
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn rotation_ahead_of_publication_fences_an_equal_retry_but_preserves_the_archive()
-> TestResult {
    use super::publication::{composition, publish, review, staged};

    let (hub, _) = fixture(Config::default()).await?;
    let (_, created) = save(&hub, "first-credential", None).await?;
    let account = &created["account"];
    let tool = staged(&hub, &with_account(account)).await?;
    let mut source = composition(&tool, &["report"]);
    source["dependencies"]["static_accounts"] = json!([{
        "account_id":account["account_id"], "secret_version":1,
    }]);
    let first = review(&hub, &source).await?;
    let (status, active) = publish(&hub, &first).await?;
    assert_eq!(status, StatusCode::CREATED);
    let before = counts(&hub).await?;
    let rotate = save(&hub, "second-credential", Some(account));
    assert_conflict(after_mutation(&hub, publish(&hub, &first), rotate).await?);
    assert_eq!(counts(&hub).await?, before);

    source["dependencies"]["static_accounts"][0]["secret_version"] = json!(2);
    let next = review(&hub, &source).await?;
    let change = &next["diff"]["bindings"][0];
    assert_eq!(change["before"]["account"]["secret_version"], 1);
    assert_eq!(change["after"]["account"]["secret_version"], 2);
    assert_eq!(change["before"]["binding"], change["after"]["binding"]);
    let (status, issued) = publish(&hub, &next).await?;
    assert_eq!(status, StatusCode::CREATED, "{issued}");
    assert_ne!(issued["edition_id"], active["edition_id"]);
    let path = format!(
        "/v1/profiles/reports?edition_id={}",
        active["edition_id"].as_str().ok_or("ID")?
    );
    let (_, old) = hub.request_admin(Method::GET, &path, None).await?;
    assert_eq!(
        old["edition"]["dependencies"]["static_accounts"][0]["secret_version"],
        1
    );
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn tampered_account_target_in_sqlite_fails_vault_open() -> TestResult {
    let (hub, _) = fixture(Config::default()).await?;
    let (status, up) = hub
        .request_admin(
            Method::PUT,
            "/v1/upstreams/ci",
            Some(json!({
                "expected": {"kind": "absent"},
                "registration_mode": "streamable_http",
                "url": "https://ci.example/mcp",
                "context_approved": false,
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{up}");
    let upstream_id = up["upstream"]["upstream_id"]
        .as_str()
        .ok_or("upstream_id")?
        .to_owned();

    // Create a managed http_auth account, then tamper its upstream_id column in SQLite
    // to point at the upstream. Vault AAD binds AccountTarget, so opening it as an
    // upstream account must fail closed with 500 internal_error (never decrypt).
    let (status, created) = hub
        .request_admin(
            Method::PUT,
            ACCOUNT,
            Some(json!({
                "expected": {"kind": "absent"},
                "target": {"kind": "managed"},
                "secret": {"kind": "http_auth", "auth": {"kind": "bearer", "token": "target-bound-secret"}},
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let account_id = created["account"]["account_id"].clone();
    let up_col = upstream_id.clone();
    hub.write(move |conn| {
        conn.execute("UPDATE accounts SET upstream_id = ?1", [up_col])?;
        Ok(())
    })
    .await?;

    let (status, err) = hub
        .request_admin(
            Method::PUT,
            ACCOUNT,
            Some(json!({
                "expected": {"kind": "existing", "account_id": account_id, "secret_version": 1},
                "target": {"kind": "upstream", "upstream_id": upstream_id},
                "secret": {"kind": "http_auth", "auth": {"kind": "bearer", "token": "target-bound-secret"}},
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{err}");
    assert!(!err.to_string().contains("target-bound-secret"));
    hub.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn corrupt_account_references_versions_kinds_and_upstream_headers_fail_closed() -> TestResult
{
    use std::num::NonZeroU64;

    use efferian_protocol::{AccountId, AccountKind, AccountPin, AccountTarget, UpstreamId};

    use crate::{catalog::check_account, storage::WriteTxError};

    let (hub, _) = fixture(Config::default()).await?;
    let (status, up) = hub
        .request_admin(
            Method::PUT,
            "/v1/upstreams/ci",
            Some(json!({
                "expected": {"kind": "absent"},
                "registration_mode": "streamable_http",
                "url": "https://ci.example/mcp",
                "context_approved": false,
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{up}");
    let upstream_id: UpstreamId = serde_json::from_value(up["upstream"]["upstream_id"].clone())?;

    let (status, created) = hub
        .request_admin(
            Method::PUT,
            ACCOUNT,
            Some(json!({
                "expected": {"kind": "absent"},
                "target": {"kind": "upstream", "upstream_id": upstream_id},
                "secret": {"kind": "http_auth", "auth": {"kind": "bearer", "token": "tok-1"}},
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let up_acc_id: AccountId = serde_json::from_value(created["account"]["account_id"].clone())?;
    let up_pin = AccountPin {
        account_id: up_acc_id,
        kind: AccountKind::HttpAuth,
        secret_version: NonZeroU64::MIN,
    };

    // 1. Non-object headers_template_json on disabled upstream -> 500 (not 409).
    hub.write(move |conn| {
        conn.execute(
            "UPDATE upstreams SET disabled_at_ms = 1, headers_template_json = '[]'
             WHERE upstream_id = ?1",
            [upstream_id.to_string()],
        )?;
        Ok(())
    })
    .await?;
    let (status, err) = hub
        .request_admin(
            Method::PUT,
            "/v1/accounts/other-up?visibility=shared",
            Some(json!({
                "expected": {"kind": "absent"},
                "target": {"kind": "upstream", "upstream_id": upstream_id},
                "secret": {"kind": "http_auth", "auth": {"kind": "bearer", "token": "tok-2"}},
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{err}");

    // 2. discover_upstream with !live_ok (disabled upstream) + corrupt sealed_secret_blob -> 500.
    hub.write(move |conn| {
        conn.execute(
            "UPDATE upstreams SET headers_template_json = '{}' WHERE upstream_id = ?1",
            [upstream_id.to_string()],
        )?;
        conn.execute(
            "UPDATE accounts SET sealed_secret_blob = X'0001' WHERE account_id = ?1",
            [up_acc_id.to_string()],
        )?;
        Ok(())
    })
    .await?;
    let (status, err) = hub
        .request_admin(
            Method::POST,
            "/v1/upstreams/ci/discover",
            Some(json!({
                "upstream_id": upstream_id,
                "config_version": 1,
                "account": {
                    "account_id": up_acc_id,
                    "kind": "http_auth",
                    "secret_version": 1,
                },
            })),
        )
        .await?;
    // Upstream is disabled so account check returns 409; re-enabling upstream with stale
    // config_version tests !live_ok + corrupt sealed_secret_blob -> 500.
    assert_eq!(status, StatusCode::CONFLICT, "{err}");
    hub.write(move |conn| {
        conn.execute(
            "UPDATE upstreams SET disabled_at_ms = NULL WHERE upstream_id = ?1",
            [upstream_id.to_string()],
        )?;
        Ok(())
    })
    .await?;
    let (status, err) = hub
        .request_admin(
            Method::POST,
            "/v1/upstreams/ci/discover",
            Some(json!({
                "upstream_id": upstream_id,
                "config_version": 99,
                "account": {
                    "account_id": up_acc_id,
                    "kind": "http_auth",
                    "secret_version": 1,
                },
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{err}");

    // 3. Orphaned accounts.upstream_id (missing upstreams parent) -> 500 InvalidDatabase,
    //    never Ok(()) and never 409.
    let db_path = hub._dir.join("state").join("hub.sqlite3");
    let raw_conn = rusqlite::Connection::open(&db_path)?;
    raw_conn.busy_timeout(std::time::Duration::from_secs(5))?;
    raw_conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
    raw_conn.execute(
        "DELETE FROM upstreams WHERE upstream_id = ?1",
        [upstream_id.to_string()],
    )?;
    drop(raw_conn);
    let check_res = hub
        .state
        .storage
        .read_snapshot(move |conn| {
            Ok::<_, crate::storage::StorageError>(check_account(
                conn,
                AccountTarget::Upstream { upstream_id },
                &up_pin,
            ))
        })
        .await?;
    assert!(
        matches!(check_res, Err(WriteTxError::InvalidDatabase(_))),
        "{check_res:?}"
    );
    // GET and PUT on the orphaned upstream account must also fail closed with 500
    // (never silently misclassifying the row as a managed account or returning 409).
    let (status, err) = hub.request_admin(Method::GET, ACCOUNT, None).await?;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{err}");
    let (status, err) = hub
        .request_admin(
            Method::PUT,
            ACCOUNT,
            Some(secret("should-not-overwrite", None)),
        )
        .await?;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{err}");

    // 3b. Upstream-scoped account corrupted to a non-http_auth kind must also fail
    //     closed with 500 on both GET and PUT.
    let (status, live_up) = hub
        .request_admin(
            Method::PUT,
            "/v1/upstreams/ci-live",
            Some(json!({
                "expected": {"kind": "absent"},
                "registration_mode": "streamable_http",
                "url": "https://ci-live.example/mcp",
                "context_approved": true,
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{live_up}");
    let live_up_id: UpstreamId =
        serde_json::from_value(live_up["upstream"]["upstream_id"].clone())?;
    let (status, bad_kind_acc) = hub
        .request_admin(
            Method::PUT,
            "/v1/accounts/up-corrupt-kind?visibility=shared",
            Some(json!({
                "expected": {"kind": "absent"},
                "target": {"kind": "upstream", "upstream_id": live_up_id},
                "secret": {"kind": "http_auth", "auth": {"kind": "bearer", "token": "tok-live"}},
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{bad_kind_acc}");
    let bad_kind_acc_id: AccountId =
        serde_json::from_value(bad_kind_acc["account"]["account_id"].clone())?;
    let raw_conn = rusqlite::Connection::open(&db_path)?;
    raw_conn.busy_timeout(std::time::Duration::from_secs(5))?;
    raw_conn.execute_batch("PRAGMA ignore_check_constraints = ON;")?;
    raw_conn.execute(
        "UPDATE accounts SET kind = 'secret_kv' WHERE account_id = ?1",
        [bad_kind_acc_id.to_string()],
    )?;
    drop(raw_conn);
    let (status, err) = hub
        .request_admin(
            Method::GET,
            "/v1/accounts/up-corrupt-kind?visibility=shared",
            None,
        )
        .await?;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{err}");
    let (status, err) = hub
        .request_admin(
            Method::PUT,
            "/v1/accounts/up-corrupt-kind?visibility=shared",
            Some(json!({
                "expected": {"kind": "existing", "account_id": bad_kind_acc_id, "secret_version": 1},
                "target": {"kind": "upstream", "upstream_id": live_up_id},
                "secret": {"kind": "http_auth", "auth": {"kind": "bearer", "token": "tok-next"}},
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{err}");

    // 4. Managed account with secret_version = 0 -> 500; disabled managed account
    //    with corrupt kind -> 500 (neither masked as 409).
    let (status, managed) = hub
        .request_admin(
            Method::PUT,
            "/v1/accounts/managed-acct?visibility=shared",
            Some(secret("managed-secret", None)),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{managed}");
    let managed_id: AccountId = serde_json::from_value(managed["account"]["account_id"].clone())?;
    let managed_pin = AccountPin {
        account_id: managed_id,
        kind: AccountKind::SecretKv,
        secret_version: NonZeroU64::MIN,
    };
    let raw_conn = rusqlite::Connection::open(&db_path)?;
    raw_conn.busy_timeout(std::time::Duration::from_secs(5))?;
    raw_conn.execute_batch("PRAGMA ignore_check_constraints = ON;")?;
    raw_conn.execute(
        "UPDATE accounts SET secret_version = 0 WHERE account_id = ?1",
        [managed_id.to_string()],
    )?;
    drop(raw_conn);
    let zero_res = hub
        .state
        .storage
        .read_snapshot(move |conn| {
            Ok::<_, crate::storage::StorageError>(check_account(
                conn,
                AccountTarget::Managed,
                &managed_pin,
            ))
        })
        .await?;
    assert!(
        matches!(zero_res, Err(WriteTxError::Sqlite(_))),
        "{zero_res:?}"
    );

    let raw_conn = rusqlite::Connection::open(&db_path)?;
    raw_conn.busy_timeout(std::time::Duration::from_secs(5))?;
    raw_conn.execute_batch("PRAGMA ignore_check_constraints = ON;")?;
    raw_conn.execute(
        "UPDATE accounts SET secret_version = 1, disabled_at_ms = 1, kind = 'corrupt'
         WHERE account_id = ?1",
        [managed_id.to_string()],
    )?;
    drop(raw_conn);
    let corrupt_kind_res = hub
        .state
        .storage
        .read_snapshot(move |conn| {
            Ok::<_, crate::storage::StorageError>(check_account(
                conn,
                AccountTarget::Managed,
                &managed_pin,
            ))
        })
        .await?;
    assert!(
        matches!(corrupt_kind_res, Err(WriteTxError::Sqlite(_))),
        "{corrupt_kind_res:?}"
    );

    // 5. Persisted upstream header collision during discover_upstream with
    //    !live_ok (stale config_version) -> 500; non-text headers_template_json
    //    in put_account with invalid secret -> 400 ahead of 500; non-canonical
    //    uppercase headers_template_json -> 500.
    let (status, hdr_up) = hub
        .request_admin(
            Method::PUT,
            "/v1/upstreams/hdr-check",
            Some(json!({
                "expected": {"kind": "absent"},
                "registration_mode": "streamable_http",
                "url": "https://hdr-check.example/mcp?tok=secret-query-marker",
                "context_approved": true,
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{hdr_up}");
    let hdr_up_id: UpstreamId = serde_json::from_value(hdr_up["upstream"]["upstream_id"].clone())?;
    let (status, hdr_acc) = hub
        .request_admin(
            Method::PUT,
            "/v1/accounts/hdr-acc?visibility=shared",
            Some(json!({
                "expected": {"kind": "absent"},
                "target": {"kind": "upstream", "upstream_id": hdr_up_id},
                "secret": {
                    "kind": "http_auth",
                    "auth": {"kind": "header", "name": "X-Api-Key", "value": "hdr-secret-marker"},
                },
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{hdr_acc}");
    let hdr_acc_id: AccountId = serde_json::from_value(hdr_acc["account"]["account_id"].clone())?;
    hub.write(move |conn| {
        conn.execute(
            "UPDATE upstreams SET headers_template_json = '{\"x-api-key\":\"x\"}' WHERE upstream_id = ?1",
            [hdr_up_id.to_string()],
        )?;
        Ok(())
    })
    .await?;
    let (status, err) = hub
        .request_admin(
            Method::POST,
            "/v1/upstreams/hdr-check/discover",
            Some(json!({
                "upstream_id": hdr_up_id,
                "config_version": 99,
                "account": {
                    "account_id": hdr_acc_id,
                    "kind": "http_auth",
                    "secret_version": 1,
                },
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{err}");
    assert!(!err.to_string().contains("hdr-secret-marker"));
    assert!(!err.to_string().contains("secret-query-marker"));

    // Non-canonical uppercase headers_template_json fails closed with 500 in put_account.
    hub.write(move |conn| {
        conn.execute(
            "UPDATE upstreams SET headers_template_json = '{\"X-Upper\":\"v\"}' WHERE upstream_id = ?1",
            [hdr_up_id.to_string()],
        )?;
        Ok(())
    })
    .await?;
    let (status, err) = hub
        .request_admin(
            Method::PUT,
            "/v1/accounts/hdr-acc-2?visibility=shared",
            Some(json!({
                "expected": {"kind": "absent"},
                "target": {"kind": "upstream", "upstream_id": hdr_up_id},
                "secret": {"kind": "http_auth", "auth": {"kind": "bearer", "token": "ok-token"}},
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{err}");

    // Non-text (BLOB) headers_template_json must still let 400 secret.validate()
    // precede 500 DB corruption on put_account.
    let raw_conn = rusqlite::Connection::open(&db_path)?;
    raw_conn.busy_timeout(std::time::Duration::from_secs(5))?;
    raw_conn.execute_batch("PRAGMA ignore_check_constraints = ON;")?;
    raw_conn.execute(
        "UPDATE upstreams SET headers_template_json = X'7B7D' WHERE upstream_id = ?1",
        [hdr_up_id.to_string()],
    )?;
    drop(raw_conn);
    let (status, err) = hub
        .request_admin(
            Method::PUT,
            "/v1/accounts/hdr-acc-3?visibility=shared",
            Some(json!({
                "expected": {"kind": "absent"},
                "target": {"kind": "upstream", "upstream_id": hdr_up_id},
                "secret": {"kind": "http_auth", "auth": {"kind": "bearer", "token": ""}},
            })),
        )
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
    hub.shutdown().await;
    Ok(())
}
