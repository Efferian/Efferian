#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "report failing runtime fixtures"
)]

mod support;

use std::{fs, path::Path, process::Stdio, time::Duration};

use efferian_protocol::{HubId, RequestId};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use tokio::{io::AsyncWriteExt, net::TcpListener, process::Command, time::Instant};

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
    let proxy = TlsProxy::start(&fixture, hub.address).await;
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
    let node_id = support::enrolled(
        support::enroll(
            &node_state,
            &ticket,
            &proxy.url,
            hub.id,
            Some(&proxy.ca),
            &[],
        )
        .await,
    );
    let mut node = support::start_node(&fixture, &work, &ssh_root, &proxy.ca);
    hub.live(node_id, "ready").await;

    let account = hub.request(Method::PUT, "accounts/key?visibility=shared", Some(json!({
        "secret":{"kind":"ssh_key","private_key_pem":ssh.key.trim_end().replace('\n', "\r\n")}
    })), StatusCode::CREATED).await;
    let secret_marker = "node-secret-fixture-1998";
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
        "printf 'command-output'; printf 'command-stderr' >&2; [ \"$FIXTURE_TOKEN\" = 'node-secret-fixture-1998' ]",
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
        for _ in 0..3 {
            let (mut stream, _) = http.accept().await.unwrap();
            let request = support::read_headers(&mut stream).await.unwrap();
            assert!(request.starts_with("GET /resource HTTP/1.1"));
            stream
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody",
                )
                .await
                .unwrap();
        }
    });
    let http_spec = |base_url: &str, bytes: u32| {
        json!({
            "kind":"http","method":"GET","base_url":base_url,"headers":{},"path_segments":[],"query":{},"max_output_bytes":bytes
        })
    };

    let mut bindings = Vec::new();
    for (name, spec) in [
        ("command", command),
        ("script", script),
        ("ssh", remote),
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
            shell(&work, "touch long-started; exec sleep 30"),
        ),
        (
            "crash",
            shell(
                &work,
                "touch crash-started; sleep 1; printf 'discarded-crash-marker'",
            ),
        ),
    ] {
        bindings.push(hub.tool(name, node_id, spec).await);
    }
    hub.publish(bindings).await;

    let result = assert_result(&hub, "command", "command-output").await;
    assert_eq!(result["result"]["stderr"], "command-stderr");
    assert_result(&hub, "script", "script-output").await;
    assert_result(&hub, "ssh", "two words and a 'quote'").await;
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
    let full = assert_result(&hub, "http", "body").await;
    assert_eq!(full["summary"]["http_status"], 404);
    assert_eq!(full["result_truncated"], false, "{full}");
    let short = assert_result(&hub, "http-short", "bod").await;
    assert_eq!(short["result_truncated"], true, "{short}");
    let zero = start(&hub, invocation("http-zero")).await;
    let zero = hub.result(&zero).await;
    assert_eq!(zero["result"]["stdout"], "");
    assert_eq!(zero["result_truncated"], true, "{zero}");
    server.await.unwrap();
    let denied = start(&hub, invocation("ssrf")).await;
    let denied = hub.result(&denied).await;
    assert_eq!(
        denied["summary"]["error_code"], "node_egress_denied",
        "{denied}"
    );
    assert_eq!(denied["summary"]["effect_may_have_occurred"], false);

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
    // Change the URL to the same Hub behind the same proxy authority.
    let alternate = proxy.url.replace("/efferian", "");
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
    node = support::start_node(&fixture, &work, &ssh_root, &proxy.ca);
    hub.live(node_id, "ready").await;
    let result = hub.result(&crash).await;
    assert_eq!(result["state"], "unknown", "{result}");
    assert_eq!(result["summary"]["error_code"], "node_restarted");
    assert_eq!(result["summary"]["effect_may_have_occurred"], true);
    assert!(result.get("result").is_none());

    proxy.set(Mode::Forbidden);
    hub.live(node_id, "offline").await;
    tokio::time::sleep(Duration::from_millis(450)).await;
    assert!(node.try_wait().unwrap().is_none());
    proxy.set(Mode::Pass);
    hub.live(node_id, "ready").await;

    fs::remove_file(work.join("long-started")).unwrap();
    let interrupted = start(&hub, invocation("run-long")).await;
    support::wait_for(|| work.join("long-started").is_file()).await;
    let before = Instant::now();
    let (status, result) = tokio::join!(support::stop(&mut node, "TERM"), hub.result(&interrupted));
    assert!(status.success());
    assert!(before.elapsed() < Duration::from_secs(7));
    assert_eq!(result["state"], "unknown", "{result}");
    assert_eq!(result["summary"]["error_code"], "node_shutting_down");
    assert_eq!(
        support::check_ack(&node_state, &interrupted),
        Some(("unknown".into(), true))
    );

    node = support::start_node(&fixture, &work, &ssh_root, &proxy.ca);
    hub.live(node_id, "ready").await;
    hub.request(
        Method::POST,
        &format!("nodes/{node_id}/revoke"),
        None,
        StatusCode::NO_CONTENT,
    )
    .await;
    let status = tokio::time::timeout(Duration::from_secs(5), node.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(!status.success());
    let ticket = hub.ticket(Some(node_id)).await;
    assert_eq!(
        support::enrolled(
            support::enroll(
                &node_state,
                &ticket,
                &alternate,
                hub.id,
                Some(&proxy.ca),
                &["--replace"]
            )
            .await
        ),
        node_id
    );
    node = support::start_node(&fixture, &work, &ssh_root, &proxy.ca);
    hub.live(node_id, "ready").await;
    proxy.set(Mode::Offline);
    hub.live(node_id, "offline").await;
    hub.request(
        Method::POST,
        &format!("nodes/{node_id}/revoke"),
        None,
        StatusCode::NO_CONTENT,
    )
    .await;
    proxy.set(Mode::Pass);
    // With no old socket left, the authenticated pre-upgrade 401 carries
    // the permanent revocation signal through the TLS proxy.
    let exit = tokio::time::timeout(Duration::from_secs(10), node.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(!exit.success());
    for file in ["node.sqlite3", "node.sqlite3-wal", "node.sqlite3-shm"] {
        if let Ok(bytes) = fs::read(node_state.join(file)) {
            for marker in [
                secret_marker,
                "command-output",
                "receipt-after-link-loss",
                "discarded-crash-marker",
            ] {
                assert!(
                    !bytes
                        .windows(marker.len())
                        .any(|window| window == marker.as_bytes()),
                    "{file}: {marker}"
                );
            }
        }
    }
    let logs = fs::read_to_string(fixture.path("node.log")).unwrap();
    assert!(!logs.contains(secret_marker) && !logs.contains("command-output"));
    assert!(logs.contains("revoked or rotated"), "{logs}");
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
}
