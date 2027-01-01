use efferian_protocol::{AccountId, UpstreamId, canonical_json_sha256};

use super::*;

const URL: &str = "https://example.test/gateway?tenant=query-marker";
const ADDRESS: &str = "https://example.test/gateway";

#[test]
fn upstream_add_explains_what_the_operator_must_verify() -> TestResult {
    let hub = Harness::new()?;
    let (output, requests) = hub.run(&["upstream", "add", "--help"], vec![])?;
    require_success(&output)?;
    assert!(requests.is_empty());
    let help = std::str::from_utf8(&output.stdout)?
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(help.contains("context_approved"));
    assert!(help.contains("no hidden shared context between calls"));
    assert!(help.contains("false"));
    Ok(())
}

fn metadata(id: UpstreamId, version: u64) -> TestResult<Value> {
    let identity = json!({
        "registration_mode":"streamable_http", "url": URL,
        "headers":{"x-tenant":"header-marker"},
    });
    Ok(json!({
        "slug":"ci", "upstream_id":id, "config_version":version,
        "registration_mode":"streamable_http", "context_approved":version > 1, "available":true,
        "address":ADDRESS, "destination_digest":canonical_json_sha256(&identity)?,
    }))
}

#[test]
fn registration_binds_the_exact_destination_and_only_updates_by_explicit_id_and_version()
-> TestResult {
    let hub = Harness::new()?;
    let id = UpstreamId::new();
    let path = hub.directory.join("registration.yaml");
    let file = path.to_str().ok_or("invalid path")?;
    let flags = ["upstream", "add", "ci", "-f", file, "-o", "json"];
    let upstream_id = id.to_string();
    for (number, outcome, extra, expected) in [
        (1, "created", vec![], json!({"kind":"absent"})),
        (
            2,
            "updated",
            vec!["--upstream-id", &upstream_id, "--config-version", "1"],
            json!({"kind":"existing","upstream_id":id,"config_version":1}),
        ),
    ] {
        let approved = number > 1;
        fs::write(
            file,
            format!(
                "url: {URL}\nheaders: {{X-Tenant: header-marker}}\nregistration_mode: streamable_http\ncontext_approved: {approved}\n"
            ),
        )?;
        let response = json!({"outcome":outcome,"upstream":metadata(id, number)?});
        let status = if approved { "200 OK" } else { "201 Created" };
        let (output, requests) = hub.run(
            &[flags.as_slice(), &extra].concat(),
            vec![hub.info()?, Reply::json(status, &response)?],
        )?;
        require_success(&output)?;
        assert_eq!(output_json(&output)?, response);
        assert!(!stderr(&output).contains("-marker"));
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[1].method, "PUT");
        assert_eq!(requests[1].url.path(), "/v1/upstreams/ci");
        assert_eq!(
            requests[1].json()?,
            json!({
                "expected":expected,"url":URL,"headers":{"x-tenant":"header-marker"},
                "registration_mode":"streamable_http","context_approved":approved,
            })
        );
    }
    for bad in [
        "headers: {X-Tenant: value, x-tenant: duplicate}",
        "headers: {Authorization: header-marker}",
        "headers: {Mcp-Session-Id: header-marker}",
        "headers: null",
        "expected: {kind: absent}",
        "unexpected: header-marker",
        "context_approved: true",
        "url: https://example.test",
    ] {
        fs::write(
            file,
            format!(
                "url: {URL}\nregistration_mode: streamable_http\ncontext_approved: true\n{bad}\n"
            ),
        )?;
        let (output, requests) = hub.run(&flags, vec![])?;
        assert!(!output.status.success(), "{bad}");
        assert!(requests.is_empty());
        assert!(!stderr(&output).contains("-marker"));
    }
    fs::write(
        file,
        format!("url: {URL}\nregistration_mode: streamable_http\n"),
    )?;
    let (output, requests) = hub.run(&flags, vec![])?;
    assert!(!output.status.success());
    assert!(requests.is_empty());
    Ok(())
}

#[test]
fn discovery_cannot_change_the_selected_registration() -> TestResult {
    let hub = Harness::new()?;
    let upstream = metadata(UpstreamId::new(), 1)?;
    let snapshot = json!({"upstream":upstream, "discovered_at_ms":null, "tools":[]});
    for (field, value) in [
        ("context_approved", json!(true)),
        ("address", json!("https://example.test/unexpected")),
        ("destination_digest", json!("0".repeat(64))),
    ] {
        let mut discovered = json!({"upstream":upstream, "discovered_at_ms":10, "tools":[]});
        discovered["upstream"][field] = value;
        let (output, requests) = hub.run(
            &["upstream", "discover", "ci", "-o", "json"],
            vec![
                hub.info()?,
                Reply::json("200 OK", &snapshot)?,
                Reply::json("200 OK", &discovered)?,
            ],
        )?;
        assert_eq!(requests.len(), 3);
        assert!(!output.status.success(), "accepted a different {field}");
        assert!(output.stdout.is_empty());
        assert!(!stderr(&output).contains("unexpected"));
    }
    Ok(())
}

#[test]
fn discover_never_sends_an_unrelated_credential_or_falls_back_to_anonymous() -> TestResult {
    let hub = Harness::new()?;
    let id = UpstreamId::new();
    let account_id = AccountId::new();
    let upstream = metadata(id, 1)?;
    let snapshot = json!({"upstream":upstream, "discovered_at_ms":null, "tools":[]});
    let tool = json!({
        "name":"summary","description":"visible\u{001b}[2J\u{009b}0m\u{202e}end\nimpact: none",
        "input_schema":{"type":"object"}
    });
    let discovered = json!({
        "upstream":upstream, "discovered_at_ms":10,
        "tools":[{"tool":tool,"contract_digest":canonical_json_sha256(&tool)?}],
    });
    let args = [
        "upstream",
        "discover",
        "ci",
        "--account",
        "reader",
        "-o",
        "json",
    ];
    let account = |target: Value| {
        Reply::json(
            "200 OK",
            &json!({
                "slug":"reader", "account_id":account_id, "target":target,
                "kind":"http_auth", "available":true, "secret_version":3,
            }),
        )
    };
    for target in [
        json!({"kind":"managed"}),
        json!({"kind":"upstream","upstream_id":UpstreamId::new()}),
    ] {
        let (output, requests) = hub.run(
            &args,
            vec![
                hub.info()?,
                Reply::json("200 OK", &snapshot)?,
                account(target)?,
            ],
        )?;
        assert!(!output.status.success());
        assert!(stderr(&output).contains("different target"));
        assert_eq!(requests.len(), 3);
        assert!(requests.iter().all(|r| r.method == "GET"));
    }

    let (output, requests) = hub.run(
        &args,
        vec![
            hub.info()?,
            Reply::json("200 OK", &snapshot)?,
            account(json!({"kind":"upstream","upstream_id":id}))?,
            Reply::json("200 OK", &discovered)?,
        ],
    )?;
    require_success(&output)?;
    assert_eq!(output_json(&output)?, discovered);
    assert_eq!(requests.len(), 4);
    assert_eq!(requests[1].url.path(), "/v1/upstreams/ci");
    assert_eq!(requests[2].url.path(), "/v1/accounts/reader");
    assert_eq!(requests[2].query()["visibility"], "shared");
    assert_eq!(requests[3].url.path(), "/v1/upstreams/ci/discover");
    assert_eq!(requests[3].method, "POST");
    assert_eq!(
        requests[3].json()?,
        json!({
            "upstream_id":id,"config_version":1,
            "account":{"account_id":account_id,"kind":"http_auth","secret_version":3},
        })
    );

    let (read, requests) = hub.run(
        &["upstream", "get", "ci"],
        vec![hub.info()?, Reply::json("200 OK", &discovered)?],
    )?;
    require_success(&read)?;
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1].method, "GET");
    for result in [output, read] {
        let stdout = std::str::from_utf8(&result.stdout)?;
        assert!(stdout.contains("summary"));
        assert!(!stdout.contains(['\u{001b}', '\u{009b}', '\u{202e}']));
        let mut lines = stdout.lines().map(str::trim_start);
        assert!(!lines.any(|line| line.starts_with("impact:")));
    }

    let (output, requests) = hub.run(
        &args[..3],
        vec![
            hub.info()?,
            Reply::json("200 OK", &snapshot)?,
            Reply::json("200 OK", &discovered)?,
        ],
    )?;
    require_success(&output)?;
    assert_eq!(requests.len(), 3);
    assert_eq!(
        requests[2].json()?,
        json!({"upstream_id":id,"config_version":1})
    );
    Ok(())
}

#[test]
fn upstream_account_put_sends_only_http_auth_to_an_explicit_destination() -> TestResult {
    let hub = Harness::new()?;
    let id = UpstreamId::new();
    let target = json!({"kind":"upstream","upstream_id":id});
    let secret = json!({"kind":"http_auth","auth":{"kind":"bearer","token":"account-marker"}});
    let file = hub.directory.join("reader.json");
    let source = format!("file:{}", file.display());
    let upstream_id = id.to_string();
    let args = [
        "account",
        "put",
        "reader",
        "--shared",
        "--upstream-id",
        &upstream_id,
        "--secret-from",
        &source,
        "-o",
        "json",
    ];
    let put = json!({
        "outcome":"created", "account":{
            "slug":"reader","target":target,"account_id":AccountId::new(),"kind":"http_auth",
            "secret_version":1,"available":true,
        },
    });
    fs::write(&file, serde_json::to_vec(&secret)?)?;
    fs::set_permissions(&file, Permissions::from_mode(0o600))?;
    let (output, requests) =
        hub.run(&args, vec![hub.info()?, Reply::json("201 Created", &put)?])?;
    require_success(&output)?;
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[1].json()?,
        json!({
            "expected":{"kind":"absent"},"target":target,"secret":secret,
        })
    );
    assert_eq!(output_json(&output)?, put);
    assert!(!stderr(&output).contains("account-marker"));

    for invalid in [
        json!({"kind":"secret_kv","entries":{"token":"account-marker"}}),
        json!({"kind":"http_auth","auth":{"kind":"header","name":"mcp-session-id","value":"account-marker"}}),
    ] {
        fs::write(&file, serde_json::to_vec(&invalid)?)?;
        let (output, requests) = hub.run(&args, vec![])?;
        assert!(!output.status.success());
        assert!(requests.is_empty());
        assert!(!stderr(&output).contains("account-marker"));
    }
    Ok(())
}
