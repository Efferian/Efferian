#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "report failing runtime fixtures"
)]

mod support;

use std::{fs, path::Path, process::Stdio, time::Duration};

use efferian_protocol::{HubId, NodeId, PrincipalId, RequestId};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    process::Command,
    time::Instant,
};

use support::{Fixture, Hub, Mode, Ssh, TlsProxy};

#[test]
fn record_ssh_e2e_binary_path() {
    let executable = std::env::current_exe().unwrap();
    let debug = executable.parent().unwrap().parent().unwrap();
    let marker = debug.join(".ssh_e2e_bin");
    let temp = marker.with_extension(format!("tmp-{}", std::process::id()));
    fs::write(
        &temp,
        executable
            .strip_prefix(debug)
            .unwrap()
            .as_os_str()
            .as_encoded_bytes(),
    )
    .unwrap();
    fs::rename(temp, marker).unwrap();
}

fn literal(value: &str) -> Value {
    json!({"kind":"literal","value":value})
}

fn shell(work: &Path, text: &str) -> Value {
    json!({"kind":"command","program":"/bin/sh","cwd":work,"env":{},"args":[literal("-c"),literal(text)]})
}

fn invocation(name: &str) -> Value {
    json!({"public_name":name,"request_id":RequestId::new(),"wait_ms":0})
}

async fn start(hub: &Hub, body: Value) -> Value {
    hub.invoke(body, StatusCode::ACCEPTED).await["execution_id"].clone()
}

async fn assert_result(hub: &Hub, name: &str, stdout: &str) -> Value {
    let id = start(hub, invocation(name)).await;
    let result = hub.result(&id).await;
    assert_eq!(result["state"], "succeeded", "{name}: {result}");
    assert_eq!(result["result"]["stdout"], stdout, "{name}: {result}");
    result
}

#[tokio::test]
#[ignore = "requires the offline OpenSSH test container and both production binaries"]
async fn production_bridge_actions_and_recovery() {
    let fixture = Fixture::new();
    let mut hub = Hub::start(&fixture).await;
    let mut proxy = TlsProxy::start(&fixture, hub.address).await;
    let ssh_root = fixture.dir("ssh");
    let ssh = Ssh::start(&ssh_root).await;
    let work = fixture.dir("work");
    let node_state = fixture.path("node");
    let ticket = hub.ticket(None).await;

    let invalid_ca = support::enroll(&node_state, &ticket, &proxy.url, hub.id, None, &[]).await;
    assert!(!invalid_ca.status.success());
    assert!(!node_state.join("node.sqlite3").exists());
    let incorrect_pin = support::enroll(
        &node_state,
        &ticket,
        &proxy.url,
        HubId::new(),
        Some(&proxy.ca),
        &[],
    )
    .await;
    assert!(!incorrect_pin.status.success());
    let empty_ca = fixture.path("empty.pem");
    fs::write(&empty_ca, []).unwrap();
    let invalid_pem = support::enroll(
        &node_state,
        &ticket,
        &proxy.url,
        hub.id,
        Some(&empty_ca),
        &[],
    )
    .await;
    assert!(!invalid_pem.status.success());
    let ca = fs::read_to_string(&proxy.ca).unwrap();
    let ca_bundle = fixture.path("bundle.pem");
    fs::write(
        &ca_bundle,
        format!("{ca}# comment\r-----BEGIN OTHER-----\rYQ==\r-----END OTHER-----\r"),
    )
    .unwrap();
    let mixed = support::enroll(
        &node_state,
        &ticket,
        &proxy.url,
        hub.id,
        Some(&ca_bundle),
        &[],
    )
    .await;
    assert!(!mixed.status.success());
    assert!(String::from_utf8_lossy(&mixed.stderr).contains("non-certificate section"));
    let indented = ca
        .lines()
        .map(|line| format!(" {line}\n"))
        .collect::<String>();
    fs::write(&ca_bundle, format!("{ca}{indented}")).unwrap();
    let partial = support::enroll(
        &node_state,
        &ticket,
        &proxy.url,
        hub.id,
        Some(&ca_bundle),
        &[],
    )
    .await;
    assert!(!partial.status.success());
    assert!(String::from_utf8_lossy(&partial.stderr).contains("CA PEM boundaries"));
    fs::write(&ca_bundle, ca.replace('\n', "\r")).unwrap();
    let node_id = support::enrolled(
        support::enroll(
            &node_state,
            &ticket,
            &proxy.url,
            hub.id,
            Some(&ca_bundle),
            &[],
        )
        .await,
    );
    let mut untrusted = support::start_node(&fixture, &work, &ssh_root, None);
    wait_for_node_log(&fixture, "Node bridge connection: Hub connection failed").await;
    hub.live(node_id, "offline").await;
    assert!(support::stop(&mut untrusted, "TERM").await.success());
    let mut empty = support::start_node(&fixture, &work, &ssh_root, Some(&empty_ca));
    let empty_exit = tokio::time::timeout(Duration::from_secs(3), empty.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(!empty_exit.success());
    wait_for_node_log(&fixture, "empty CA PEM").await;

    proxy.set(Mode::PinMismatch);
    let mut node = support::start_node(&fixture, &work, &ssh_root, Some(&proxy.ca));
    wait_for_node_log(&fixture, "HTTP 409").await;
    hub.live(node_id, "offline").await;
    proxy.set(Mode::Pass);
    hub.live(node_id, "ready").await;

    let account = hub.request(Method::PUT, "accounts/key?visibility=shared", Some(json!({
        "secret":{"kind":"ssh_key","private_key_pem":ssh.key.trim_end().replace('\n', "\r\n")}
    })), StatusCode::CREATED).await;
    let secret_marker = "node-secret-fixture-1998";
    let markers = [
        secret_marker,
        "command-output",
        "command-stderr",
        "receipt-after-link-loss",
        "discarded-crash-marker",
    ];
    let env_account = hub
        .request(
            Method::PUT,
            "accounts/env?visibility=shared",
            Some(json!({
                "secret":{"kind":"secret_kv","entries":{"TOKEN":secret_marker}}
            })),
            StatusCode::CREATED,
        )
        .await;
    let mut command = shell(
        &work,
        "printf x >> command-runs; printf 'command-output'; printf 'command-stderr' >&2; [ \"$FIXTURE_TOKEN\" = 'node-secret-fixture-1998' ]",
    );
    command["account_id"] = env_account["account"]["account_id"].clone();
    command["env"] = json!({"FIXTURE_TOKEN":{"kind":"secret","key":"TOKEN"}});
    let script = json!({
        "kind":"script", "interpreter":"/bin/sh", "cwd":work, "args":[literal("script-output")], "env":{},
        "code":"test \"$(stat -c %a \"$0\")\" = 600 && test \"$PYTHONSAFEPATH\" = 1 && printf '%s' \"$1\""
    });
    let remote = json!({
        "kind":"ssh", "host":"127.0.0.1", "port":ssh.port, "user":"efferian-test",
        "known_hosts_file":ssh.known, "command":"/usr/bin/printf", "args":[literal("%s"),literal("two words and a 'quote'")],
        "account_id":account["account"]["account_id"]
    });
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_url = format!("http://{}/resource", http.local_addr().unwrap());
    let server = tokio::spawn(async move {
        for status in [
            "404 Not Found",
            "200 OK",
            "503 Service Unavailable",
            "302 Found",
        ] {
            let (mut stream, _) = http.accept().await.unwrap();
            let request = support::read_headers(&mut stream).await.unwrap();
            assert!(request.starts_with("GET /resource HTTP/1.1"));
            assert!(request.contains("\u{0085}"));
            stream.write_all(format!(
                "HTTP/1.1 {status}\r\nLocation: http://127.0.0.1:1/redirected\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody"
            ).as_bytes()).await.unwrap();
        }
    });
    let http_spec = |base_url: &str, bytes: u32| {
        json!({
            "kind":"http","method":"GET","base_url":base_url,"headers":{"X-Fixture":literal("\u{0085}")},"path_segments":[],"query":{},"max_output_bytes":bytes
        })
    };

    let other_hosts = ssh_root.join("other-known");
    fs::write(&other_hosts, []).unwrap();
    let mut untrusted_host = remote.clone();
    untrusted_host["known_hosts_file"] = json!(other_hosts);
    let mut forbidden_ssh = remote.clone();
    forbidden_ssh["known_hosts_file"] = json!(ssh_root.join("bad%known"));
    forbidden_ssh["target_selector"] = json!({"kind":"fixed","node_ids":[node_id]});
    forbidden_ssh["runtime_ms"] = json!(5000);
    forbidden_ssh["max_output_bytes"] = json!(1024);
    let forbidden = hub.request(Method::PUT, "tools/forbidden-ssh", Some(json!({
        "description":"Reject unsafe literal path", "input_schema":{"type":"object"}, "spec":forbidden_ssh,
    })), StatusCode::BAD_REQUEST).await;
    assert_eq!(forbidden["code"], "invalid_input");

    let stalled_http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stalled_url = format!("http://{}/resource", stalled_http.local_addr().unwrap());
    let mut slow_http = http_spec(&stalled_url, 4);
    slow_http["runtime_ms"] = json!(400);
    let mut bindings = Vec::new();
    for (name, spec) in [
        ("command", command),
        ("script", script),
        ("ssh", remote),
        ("ssh-untrusted", untrusted_host),
        (
            "detached",
            shell(
                &work,
                "/usr/bin/setsid /bin/sleep 3 & sleep .05; printf 'leader-exited'",
            ),
        ),
        ("http", http_spec(&http_url, 4)),
        ("http-short", http_spec(&http_url, 3)),
        ("http-zero", http_spec(&http_url, 0)),
        ("http-redirect", http_spec(&http_url, 4)),
        ("http-stalled", http_spec(&stalled_url, 4)),
        ("http-timeout", slow_http),
        ("http-connect", http_spec("http://127.0.0.1:1/", 4)),
        ("ssrf", http_spec("http://127.0.0.2:80/", 4)),
        (
            "finish-offline",
            shell(
                &work,
                "touch started; while [ ! -f complete ]; do sleep .02; done; printf 'receipt-after-link-loss'",
            ),
        ),
        (
            "run-long",
            shell(
                &work,
                "printf '%s' \"$$\" > long-pid; touch long-started; exec sleep 30",
            ),
        ),
        (
            "crash",
            shell(
                &work,
                "printf 'discarded-crash-marker'; touch crash-started; sleep 1",
            ),
        ),
    ] {
        bindings.push(hub.tool(name, node_id, spec).await);
    }
    hub.publish(bindings).await;

    // A managed call issued through MCP must replay through REST without
    // dispatching a second command. The two readers project the same receipt.
    let request_id = RequestId::new();
    let mcp = hub
        .mcp_call(
            "efferian_invoke",
            json!({"handle":"command","request_id":request_id,"wait_ms":5000}),
        )
        .await;
    let id = &mcp["structuredContent"]["execution_id"];
    assert_eq!(mcp["structuredContent"]["state"], "succeeded", "{mcp}");
    let replay = hub
        .invoke(
            json!({"public_name":"command","request_id":request_id,"wait_ms":5000}),
            StatusCode::OK,
        )
        .await;
    assert_eq!(&replay["execution_id"], id);
    assert_eq!(fs::read(work.join("command-runs")).unwrap(), b"x");
    let result = hub.result(id).await;
    assert_eq!(result["result"]["stdout"], "command-output");
    assert_eq!(result["result"]["stderr"], "command-stderr");
    let read = hub
        .mcp_call("efferian_execution_get", json!({"execution_id":id}))
        .await;
    let preview = read["content"][0]["text"].as_str().unwrap();
    assert!(
        preview.contains("command-output") && preview.contains("command-stderr"),
        "{read}"
    );
    assert_result(&hub, "script", "script-output").await;
    assert_result(&hub, "ssh", "two words and a 'quote'").await;
    let untrusted = start(&hub, invocation("ssh-untrusted")).await;
    let untrusted = hub.result(&untrusted).await;
    assert_eq!(untrusted["state"], "failed", "{untrusted}");
    assert_eq!(untrusted["summary"]["exit_code"], 255);

    let before = Instant::now();
    let detached = assert_result(&hub, "detached", "leader-exited").await;
    assert!(before.elapsed() < Duration::from_secs(2));
    assert_eq!(detached["result_truncated"], true);

    assert_eq!(
        fs::read_dir(node_state.join("ephemeral/scripts"))
            .unwrap()
            .count(),
        0
    );
    assert_eq!(
        fs::read_dir(node_state.join("ephemeral/ssh"))
            .unwrap()
            .count(),
        0
    );
    for known in [&ssh.known, &other_hosts] {
        let evaluated = Command::new("ssh")
            .args([
                "-G",
                "-F",
                "/dev/null",
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "IdentityAgent=none",
                "-o",
                "IdentityFile=/nonexistent/key",
                "-o",
                &format!("UserKnownHostsFile={}", known.display()),
                "localhost",
            ])
            .stderr(Stdio::null())
            .output()
            .await
            .unwrap();
        assert!(evaluated.status.success());
        let config = String::from_utf8(evaluated.stdout).unwrap();
        assert_eq!(
            config
                .lines()
                .filter(|line| line.starts_with("identityfile "))
                .collect::<Vec<_>>(),
            ["identityfile /nonexistent/key"]
        );
        assert!(
            config
                .lines()
                .any(|line| line == format!("userknownhostsfile {}", known.display()))
        );
    }
    let full = assert_result(&hub, "http", "body").await;
    assert_eq!(full["summary"]["http_status"], 404);
    assert_eq!(full["result_truncated"], false, "{full}");
    let short = assert_result(&hub, "http-short", "bod").await;
    assert_eq!(short["result_truncated"], true, "{short}");
    assert_eq!(short["summary"]["http_status"], 200);
    let zero = start(&hub, invocation("http-zero")).await;
    let zero = hub.result(&zero).await;
    assert_eq!(zero["result"]["stdout"], "");
    assert_eq!(zero["result_truncated"], true, "{zero}");
    assert_eq!(zero["summary"]["http_status"], 503);
    let redirected = assert_result(&hub, "http-redirect", "body").await;
    assert_eq!(redirected["summary"]["http_status"], 302);
    server.await.unwrap();
    let denied = start(&hub, invocation("ssrf")).await;
    let denied = hub.result(&denied).await;
    assert_eq!(
        denied["summary"]["error_code"], "node_egress_denied",
        "{denied}"
    );
    assert_eq!(denied["summary"]["effect_may_have_occurred"], false);

    let refused = start(&hub, invocation("http-connect")).await;
    let refused = hub.result(&refused).await;
    assert_eq!(
        refused["summary"]["error_code"], "node_http_connect_failed",
        "{refused}"
    );
    assert_eq!(refused["summary"]["effect_may_have_occurred"], false);
    let timed = start(&hub, invocation("http-timeout")).await;
    let (mut unfinished, _) = tokio::time::timeout(Duration::from_secs(2), stalled_http.accept())
        .await
        .unwrap()
        .unwrap();
    support::read_headers(&mut unfinished).await.unwrap();
    let timed = hub.result(&timed).await;
    assert_eq!(timed["state"], "timed_out", "{timed}");
    assert_eq!(timed["summary"]["error_code"], "deadline_exceeded");
    assert_eq!(timed["summary"]["effect_may_have_occurred"], true);
    drop(unfinished);

    let body = invocation("finish-offline");
    let running = start(&hub, body.clone()).await;
    support::wait_for(|| work.join("started").is_file()).await;
    proxy.set(Mode::Offline);
    hub.live(node_id, "offline").await;
    let offline = hub
        .invoke(invocation("command"), StatusCode::SERVICE_UNAVAILABLE)
        .await;
    assert_eq!(offline["code"], "node_offline");
    assert_eq!(offline["retryable"], true);
    let replay = hub.invoke(body, StatusCode::ACCEPTED).await;
    assert_eq!(replay["execution_id"], running);
    fs::write(work.join("complete"), []).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        support::check_ack(&node_state, &running),
        Some(("running".into(), false))
    );
    proxy.set(Mode::Pass);
    hub.live(node_id, "ready").await;
    let result = hub.result(&running).await;
    assert_eq!(
        result["result"]["stdout"], "receipt-after-link-loss",
        "{result}"
    );
    support::wait_for(|| {
        support::check_ack(&node_state, &running) == Some(("succeeded".into(), true))
    })
    .await;

    verify_receipt_retries(&hub, &proxy, node_id, &node_state, &work, &fixture).await;

    clear_work_flags(&work);
    let crash_after_commit = start(&hub, invocation("finish-offline")).await;
    support::wait_for(|| work.join("started").is_file()).await;
    proxy.pause_replies(true);
    fs::write(work.join("complete"), []).unwrap();
    let committed = hub.result(&crash_after_commit).await;
    assert_eq!(committed["result"]["stdout"], "receipt-after-link-loss");
    assert_metadata_only(&node_state, &markers, true);
    assert!(!support::stop(&mut node, "KILL").await.success());
    assert_metadata_only(&node_state, &markers, true);
    hub.live(node_id, "offline").await;
    proxy.pause_replies(false);
    node = support::start_node(&fixture, &work, &ssh_root, Some(&proxy.ca));
    hub.live(node_id, "ready").await;
    support::wait_for(|| {
        support::check_ack(&node_state, &crash_after_commit) == Some(("unknown".into(), true))
    })
    .await;
    assert_eq!(hub.result(&crash_after_commit).await, committed);

    fs::remove_file(work.join("started")).unwrap();
    fs::remove_file(work.join("complete")).unwrap();
    let survives_hub_restart = start(&hub, invocation("finish-offline")).await;
    support::wait_for(|| work.join("started").is_file()).await;
    hub.restart(&fixture).await;
    fs::write(work.join("complete"), []).unwrap();
    hub.live(node_id, "ready").await;
    let survived = hub.result(&survives_hub_restart).await;
    assert_eq!(
        survived["result"]["stdout"], "receipt-after-link-loss",
        "{survived}"
    );

    let cancelled = start(&hub, invocation("run-long")).await;
    support::wait_for(|| work.join("long-started").is_file()).await;
    proxy.set(Mode::Offline);
    hub.live(node_id, "offline").await;
    hub.request(
        Method::POST,
        &format!("executions/{}/cancel", cancelled.as_str().unwrap()),
        None,
        StatusCode::ACCEPTED,
    )
    .await;
    proxy.set(Mode::Pass);
    hub.live(node_id, "ready").await;
    let result = hub.result(&cancelled).await;
    assert_eq!(result["state"], "cancelled", "{result}");

    let crash = start(&hub, invocation("crash")).await;
    support::wait_for(|| work.join("crash-started").is_file()).await;
    assert!(!support::stop(&mut node, "KILL").await.success());
    assert_metadata_only(&node_state, &markers, true);
    hub.live(node_id, "offline").await;
    assert_eq!(
        support::check_ack(&node_state, &crash),
        Some(("running".into(), false))
    );
    let old_token = fs::read(node_state.join("node.token")).unwrap();
    let replacement = hub.ticket(Some(node_id)).await;
    assert!(
        !support::enroll(
            &node_state,
            &replacement,
            &format!("{}/new", proxy.url),
            hub.id,
            Some(&proxy.ca),
            &["--replace"]
        )
        .await
        .status
        .success()
    );
    // Change the URL to a second TLS listener for the same Hub.
    let moved_tls = Fixture::new();
    proxy = TlsProxy::start(&moved_tls, hub.address).await;
    let alternate = proxy.url.clone();
    let new = support::enrolled(
        support::enroll(
            &node_state,
            &replacement,
            &alternate,
            hub.id,
            Some(&proxy.ca),
            &["--replace", "--allow-hub-url-change"],
        )
        .await,
    );
    assert_eq!(new, node_id);
    assert_ne!(fs::read(node_state.join("node.token")).unwrap(), old_token);
    assert_eq!(
        support::check_ack(&node_state, &crash),
        Some(("running".into(), false))
    );
    node = support::start_node(&fixture, &work, &ssh_root, Some(&proxy.ca));
    hub.live(node_id, "ready").await;
    let result = hub.result(&crash).await;
    assert_eq!(result["state"], "unknown", "{result}");
    assert_eq!(result["summary"]["error_code"], "node_restarted");
    assert_eq!(result["summary"]["effect_may_have_occurred"], true);
    assert!(result.get("result").is_none());

    proxy.set(Mode::Forbidden);
    hub.live(node_id, "offline").await;
    wait_for_node_log(
        &fixture,
        "Node bridge connection: Hub request failed (HTTP 403)",
    )
    .await;
    assert!(node.try_wait().unwrap().is_none());
    proxy.set(Mode::Pass);
    hub.live(node_id, "ready").await;

    fs::remove_file(work.join("long-started")).unwrap();
    let interrupted = start(&hub, invocation("run-long")).await;
    support::wait_for(|| work.join("long-started").is_file()).await;
    let stop = support::stop(&mut node, "TERM");
    tokio::pin!(stop);
    let result = tokio::select! {
        _ = &mut stop => panic!("Node unlocked before flushing the active receipt"),
        result = tokio::time::timeout(Duration::from_secs(2), hub.result(&interrupted)) => result.unwrap(),
    };
    assert_eq!(result["state"], "unknown", "{result}");
    assert_eq!(result["summary"]["error_code"], "node_shutting_down");
    assert!(efferian_node::storage::LockedState::acquire(&node_state, false).is_err());
    assert!(stop.await.success());
    assert_eq!(
        support::check_ack(&node_state, &interrupted),
        Some(("unknown".into(), true))
    );

    verify_active_revocation(
        &mut hub,
        &fixture,
        &proxy,
        node_id,
        &work,
        &ssh_root,
        stalled_http,
    )
    .await;
    assert_metadata_only(&node_state, &markers, false);
    let logs = fs::read_to_string(fixture.path("node.log")).unwrap();
    assert!(markers.iter().all(|marker| !logs.contains(marker)));
    assert!(logs.contains("revoked or rotated"), "{logs}");
}

fn assert_metadata_only(state: &Path, markers: &[&str], require_sidecars: bool) {
    for file in ["node.sqlite3", "node.sqlite3-wal", "node.sqlite3-shm"] {
        let bytes = match fs::read(state.join(file)) {
            Ok(bytes) => bytes,
            Err(error)
                if !require_sidecars
                    && file != "node.sqlite3"
                    && error.kind() == std::io::ErrorKind::NotFound =>
            {
                continue;
            }
            Err(error) => panic!("{file}: {error}"),
        };
        for marker in markers {
            assert!(
                !bytes
                    .windows(marker.len())
                    .any(|window| window == marker.as_bytes()),
                "{file}: {marker}"
            );
        }
    }
}

#[tokio::test]
#[ignore = "requires both production binaries in the offline test container"]
async fn plaintext_localhost_ignores_proxy_and_replacement_recovers_missing_token() {
    let fixture = Fixture::new();
    let hub = Hub::start(&fixture).await;
    let state = fixture.path("node");
    let url = format!("http://localhost:{}", hub.address.port());
    let direct = format!("http://{}", hub.address);
    let ticket = hub.ticket(None).await;
    let node = support::enrolled(
        support::enroll(&state, &ticket, &direct, hub.id, None, &["--replace"]).await,
    );
    fs::remove_file(state.join("node.token")).unwrap();
    let replacement = hub.ticket(Some(node)).await;
    let restored = support::enrolled(
        support::enroll(
            &state,
            &replacement,
            &url,
            hub.id,
            None,
            &["--replace", "--allow-hub-url-change"],
        )
        .await,
    );
    assert_eq!(restored, node);
    let work = fixture.dir("work");
    let ssh = fixture.dir("ssh");
    let mut child = support::start_node(&fixture, &work, &ssh, None);
    hub.live(node, "ready").await;
    assert!(support::stop(&mut child, "TERM").await.success());
}

async fn wait_for_node_log(fixture: &Fixture, text: &str) {
    support::wait_for(|| {
        fs::read_to_string(fixture.path("node.log")).is_ok_and(|log| log.contains(text))
    })
    .await;
}

fn clear_work_flags(work: &Path) {
    fs::remove_file(work.join("started")).unwrap();
    fs::remove_file(work.join("complete")).unwrap();
}

async fn verify_receipt_retries(
    hub: &Hub,
    proxy: &TlsProxy,
    node: NodeId,
    state: &Path,
    work: &Path,
    fixture: &Fixture,
) {
    clear_work_flags(work);
    let id = start(hub, invocation("finish-offline")).await;
    support::wait_for(|| work.join("started").is_file()).await;
    proxy.pause_replies(true);
    fs::write(work.join("complete"), []).unwrap();
    let committed = hub.result(&id).await;
    assert_eq!(committed["result"]["stdout"], "receipt-after-link-loss");
    assert_eq!(
        support::check_ack(state, &id),
        Some(("running".into(), false))
    );
    proxy.set(Mode::Offline);
    hub.live(node, "offline").await;
    proxy.pause_replies(false);
    proxy.set(Mode::Pass);
    hub.live(node, "ready").await;
    support::wait_for(|| support::check_ack(state, &id) == Some(("succeeded".into(), true))).await;
    assert_eq!(hub.result(&id).await, committed);

    clear_work_flags(work);
    let id = start(hub, invocation("finish-offline")).await;
    support::wait_for(|| work.join("started").is_file()).await;
    let blocker = rusqlite::Connection::open(state.join("node.sqlite3")).unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
    fs::write(work.join("complete"), []).unwrap();
    let committed = hub.result(&id).await;
    assert_eq!(committed["result"]["stdout"], "receipt-after-link-loss");
    wait_for_node_log(
        fixture,
        "Node bridge input could not be applied: database is locked",
    )
    .await;
    proxy.set(Mode::Offline);
    hub.live(node, "offline").await;
    assert_eq!(
        support::check_ack(state, &id),
        Some(("running".into(), false))
    );
    blocker.execute_batch("ROLLBACK").unwrap();
    drop(blocker);
    proxy.set(Mode::Pass);
    hub.live(node, "ready").await;
    support::wait_for(|| support::check_ack(state, &id) == Some(("succeeded".into(), true))).await;
    assert_eq!(hub.result(&id).await, committed);
}

#[derive(Clone, Copy)]
enum RevocationRoute {
    WebSocket,
    HttpUnauthorized,
    HttpManagerDisabled,
}

async fn verify_active_revocation(
    hub: &mut Hub,
    fixture: &Fixture,
    proxy: &TlsProxy,
    node_id: NodeId,
    work: &Path,
    ssh_root: &Path,
    stalled_http: TcpListener,
) {
    let state = fixture.path("node");
    for route in [
        RevocationRoute::WebSocket,
        RevocationRoute::HttpUnauthorized,
        RevocationRoute::HttpManagerDisabled,
    ] {
        let ticket = hub.ticket(Some(node_id)).await;
        assert_eq!(
            support::enrolled(
                support::enroll(
                    &state,
                    &ticket,
                    &proxy.url,
                    hub.id,
                    Some(&proxy.ca),
                    &["--replace"]
                )
                .await
            ),
            node_id
        );
        let mut command = support::node_command(fixture, work, ssh_root, Some(&proxy.ca));
        if matches!(route, RevocationRoute::WebSocket) {
            // Revocation must stop active work even when diagnostics cannot be written.
            command.stderr(
                fs::OpenOptions::new()
                    .write(true)
                    .open("/dev/full")
                    .unwrap(),
            );
        }
        let mut node = command.spawn().unwrap();
        hub.live(node_id, "ready").await;
        fs::remove_file(work.join("long-started")).unwrap();
        let process_execution = start(hub, invocation("run-long")).await;
        support::wait_for(|| work.join("long-started").is_file()).await;
        let pid = fs::read_to_string(work.join("long-pid")).unwrap();
        let http_execution = start(hub, invocation("http-stalled")).await;
        let (mut stalled, _) = tokio::time::timeout(Duration::from_secs(2), stalled_http.accept())
            .await
            .unwrap()
            .unwrap();
        assert!(
            support::read_headers(&mut stalled)
                .await
                .unwrap()
                .starts_with("GET /resource")
        );

        if !matches!(route, RevocationRoute::WebSocket) {
            proxy.set(Mode::Offline);
            hub.live(node_id, "offline").await;
            assert!(node.try_wait().unwrap().is_none());
            assert!(
                Command::new("kill")
                    .args(["-0", &pid])
                    .status()
                    .await
                    .unwrap()
                    .success()
            );
        }
        match route {
            RevocationRoute::HttpManagerDisabled => {
                // This fixture isolates the 403 path with a disabled manager
                // and a Node that has no revocation timestamp.
                hub.restart_with(fixture, |state| {
                    let conn = rusqlite::Connection::open(state.join("hub.sqlite3")).unwrap();
                    let principal = PrincipalId::new_service().to_string();
                    conn.execute(
                        "INSERT INTO principals(principal_id, kind, name, is_orchestrator, disabled_at_ms, created_at_ms, updated_at_ms)
                          VALUES(?1,'service','disabled-manager',1,1,1,1)",
                        [&principal],
                    ).unwrap();
                    conn.execute(
                        "UPDATE nodes SET managed_by_principal_id=?1 WHERE node_id=?2 AND revoked_at_ms IS NULL",
                        [&principal, &node_id.to_string()],
                    ).unwrap();
                }).await;
                let token = fs::read_to_string(state.join("node.token")).unwrap();
                let response = reqwest::Client::builder()
                    .no_proxy()
                    .build()
                    .unwrap()
                    .get(format!("http://{}/v1/bridge/connect", hub.address))
                    .bearer_auth(token)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::FORBIDDEN);
                let problem: Value = response.json().await.unwrap();
                assert_eq!(problem["code"], "managed_by_disabled");
            }
            _ => {
                hub.request(
                    Method::POST,
                    &format!("nodes/{node_id}/revoke"),
                    None,
                    StatusCode::NO_CONTENT,
                )
                .await;
            }
        }
        if !matches!(route, RevocationRoute::WebSocket) {
            proxy.set(Mode::Pass);
        }
        let exit = tokio::time::timeout(Duration::from_secs(4), node.wait())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(exit.code(), Some(1));
        match route {
            RevocationRoute::WebSocket => {}
            RevocationRoute::HttpUnauthorized => {
                wait_for_node_log(fixture, "Node bridge credential rejected (HTTP 401)").await
            }
            RevocationRoute::HttpManagerDisabled => {
                wait_for_node_log(fixture, "Node bridge credential rejected (HTTP 403)").await
            }
        }
        assert!(
            !Command::new("kill")
                .args(["-0", &pid])
                .stderr(Stdio::null())
                .status()
                .await
                .unwrap()
                .success()
        );
        let mut next = [0];
        let read = tokio::time::timeout(Duration::from_secs(2), stalled.read(&mut next))
            .await
            .unwrap();
        assert!(
            matches!(read, Ok(0))
                || read.is_err_and(|error| error.kind() == std::io::ErrorKind::ConnectionReset)
        );
        assert!(efferian_node::storage::LockedState::acquire(&state, false).is_ok());
        if !matches!(route, RevocationRoute::HttpManagerDisabled) {
            for id in [&process_execution, &http_execution] {
                let terminal = hub.result(id).await;
                assert_eq!(terminal["state"], "unknown", "{terminal}");
                assert_eq!(terminal["summary"]["effect_may_have_occurred"], true);
            }
        }
    }
}

#[tokio::test]
#[ignore = "requires both production binaries in the offline test container"]
async fn node_storage_pressure_reports_volatile_failures_without_persisting_receipts() {
    let fixture = Fixture::new();
    let hub = Hub::start(&fixture).await;
    let work = fixture.dir("work");
    let ssh = fixture.dir("ssh");
    let state = fixture.path("node");
    let url = format!("http://{}", hub.address);
    let ticket = hub.ticket(None).await;
    let node = support::enrolled(support::enroll(&state, &ticket, &url, hub.id, None, &[]).await);
    let mut child = support::node_command(&fixture, &work, &ssh, None)
        .env("EFFERIAN_NODE_MAX_PAGE_COUNT", "64")
        .spawn()
        .unwrap();
    hub.live(node, "ready").await;
    hub.publish(vec![
        hub.tool("echo", node, shell(&work, "printf 'after-pressure'"))
            .await,
        hub.tool(
            "script",
            node,
            json!({
                "kind":"script", "interpreter":"/bin/sh", "cwd":work, "args":[], "env":{},
                "code":"printf after-pressure"
            }),
        )
        .await,
    ])
    .await;
    let conn = rusqlite::Connection::open(state.join("node.sqlite3")).unwrap();
    conn.pragma_update(None, "max_page_count", 64).unwrap();
    loop {
        let pages: i64 = conn
            .pragma_query_value(None, "page_count", |row| row.get(0))
            .unwrap();
        let free: i64 = conn
            .pragma_query_value(None, "freelist_count", |row| row.get(0))
            .unwrap();
        if pages - free >= 55 {
            break;
        }
        conn.execute(
            "INSERT INTO execution_receipts(execution_id,state,error_message,started_at_ms,expires_at_ms)
             VALUES (?1,'running',?2,0,86400000)",
            rusqlite::params![format!("fixture-pressure-{}", efferian_protocol::ExecutionId::new()), "x".repeat(512)],
        ).unwrap();
    }
    // A missing scripts directory makes any attempt to stage the script observable.
    let scripts = state.join("ephemeral/scripts");
    let saved = state.join("ephemeral/scripts.saved");
    fs::rename(&scripts, &saved).unwrap();
    for name in ["echo", "script"].into_iter().cycle().take(9) {
        let id = start(&hub, invocation(name)).await;
        let failed = hub.result(&id).await;
        assert_eq!(
            failed["summary"]["error_code"], "node_storage_pressure",
            "{failed}"
        );
        assert_eq!(failed["summary"]["effect_may_have_occurred"], false);
        assert_eq!(support::check_ack(&state, &id), None);
    }
    conn.execute(
        "DELETE FROM execution_receipts WHERE execution_id LIKE 'fixture-pressure-%'",
        [],
    )
    .unwrap();
    drop(conn);
    fs::rename(saved, scripts).unwrap();
    assert_result(&hub, "script", "after-pressure").await;
    assert_result(&hub, "echo", "after-pressure").await;
    assert!(support::stop(&mut child, "TERM").await.success());
}
