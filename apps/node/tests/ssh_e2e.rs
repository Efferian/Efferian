#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "report failing runtime fixtures"
)]

mod support;

#[path = "ssh_e2e/actions.rs"]
mod actions;
#[path = "ssh_e2e/pipes.rs"]
mod pipes;
#[path = "ssh_e2e/portable.rs"]
mod portable;
#[path = "ssh_e2e/pressure.rs"]
mod pressure;
#[path = "ssh_e2e/recovery.rs"]
mod recovery;

use std::{fs, time::Duration};

use efferian_protocol::{HistoryId, HubId};
use reqwest::{Method, StatusCode};
use tokio::time::timeout;

use support::{Fixture, Hub, Mode, Pins, TlsProxy, enroll, enrolled, start_node, stop, wait_for};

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

#[tokio::test]
#[ignore = "requires both production binaries in the offline test container"]
async fn tls_enrollment_and_bridge_check_the_history_before_mutation() {
    let fixture = Fixture::new();
    let mut hub = Hub::start(&fixture).await;
    let proxy = TlsProxy::start(&fixture, hub.address).await;
    let ssh = fixture.dir("ssh");
    let work = fixture.dir("work");
    let state = fixture.path("node");
    let ticket = hub.ticket(None).await;

    let empty_ca = fixture.path("empty.pem");
    fs::write(&empty_ca, []).unwrap();
    let ca = fs::read_to_string(&proxy.ca).unwrap();
    let ca_bundle = fixture.path("bundle.pem");
    for cert in [None, Some(empty_ca.as_path())] {
        let invalid = enroll(&state, &ticket, &proxy.url, hub.pins, cert, &[]).await;
        assert!(!invalid.status.success());
    }
    let indented = ca
        .lines()
        .map(|line| format!(" {line}\n"))
        .collect::<String>();
    for (extra, expected) in [
        (
            "# comment\r-----BEGIN OTHER-----\rYQ==\r-----END OTHER-----\r",
            "non-certificate section",
        ),
        (indented.as_str(), "CA PEM boundaries"),
    ] {
        fs::write(&ca_bundle, format!("{ca}{extra}")).unwrap();
        let invalid = enroll(&state, &ticket, &proxy.url, hub.pins, Some(&ca_bundle), &[]).await;
        assert!(!invalid.status.success());
        assert!(String::from_utf8_lossy(&invalid.stderr).contains(expected));
    }

    assert_eq!(proxy.infos(), 0);
    for pins in [
        Pins {
            hub: HubId::new(),
            ..hub.pins
        },
        Pins {
            history: HistoryId::new(),
            ..hub.pins
        },
    ] {
        let wrong_pin = enroll(&state, &ticket, &proxy.url, pins, Some(&proxy.ca), &[]).await;
        assert!(!wrong_pin.status.success());
        assert!(!state.join("node.sqlite3").exists());
        assert!(!state.join("node.token").exists());
    }
    assert_eq!((proxy.infos(), proxy.exchanges()), (2, 0));
    fs::write(&ca_bundle, ca.replace('\n', "\r")).unwrap();
    let node_id = enrolled(
        enroll(&state, &ticket, &proxy.url, hub.pins, Some(&ca_bundle), &[]).await,
        hub.pins,
    );
    assert_eq!((proxy.infos(), proxy.exchanges()), (3, 1));
    let diagnostics = || fs::read_to_string(fixture.path("node.log")).unwrap();
    let mut untrusted = start_node(&fixture, &work, &ssh, None);
    wait_for(|| diagnostics().contains("Hub connection failed")).await;
    hub.live(node_id, "offline").await;
    assert!(stop(&mut untrusted, "TERM").await.success());
    let mut empty = start_node(&fixture, &work, &ssh, Some(&empty_ca));
    assert!(
        !timeout(Duration::from_secs(3), empty.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    assert!(diagnostics().contains("empty CA PEM"));

    let start = || start_node(&fixture, &work, &ssh, Some(&proxy.ca));
    let mut node = start();
    hub.live(node_id, "ready").await;
    for (mode, status) in [(Mode::HistoryMismatch, 409), (Mode::ContractMismatch, 426)] {
        let infos = proxy.infos();
        let upgrades = proxy.upgrades();
        // Break the ready connection, then alter the Upgrade after a valid GET.
        proxy.set(mode);
        let exit = timeout(Duration::from_secs(3), node.wait())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(exit.code(), Some(1));
        assert_eq!(proxy.infos(), infos + 1);
        assert_eq!(proxy.upgrades(), upgrades + 1);
        assert_eq!(proxy.last_status(), status);
        assert!(diagnostics().contains(&format!("HTTP {status}")));
        hub.live(node_id, "offline").await;
        proxy.set(Mode::Pass);
        node = start();
        hub.live(node_id, "ready").await;
    }

    hub.restart(&fixture).await;
    hub.live(node_id, "ready").await;

    for (mode, status) in [(Mode::Forbidden, 403), (Mode::Offline, 503)] {
        let upgrades = proxy.upgrades();
        proxy.set(mode);
        hub.live(node_id, "offline").await;
        wait_for(|| proxy.upgrades() > upgrades && proxy.last_status() == status).await;
        assert!(node.try_wait().unwrap().is_none());
        proxy.set(Mode::Pass);
        hub.live(node_id, "ready").await;
    }

    let before_revoke = (proxy.infos(), proxy.upgrades());
    hub.request(
        Method::POST,
        &format!("nodes/{node_id}/revoke"),
        None,
        StatusCode::NO_CONTENT,
    )
    .await;
    assert_eq!(
        timeout(Duration::from_secs(3), node.wait())
            .await
            .unwrap()
            .unwrap()
            .code(),
        Some(1)
    );
    assert!(diagnostics().contains("revoked or rotated"));
    assert_eq!((proxy.infos(), proxy.upgrades()), before_revoke);
    let old_token = fs::read_to_string(state.join("node.token")).unwrap();
    assert!(!diagnostics().contains(&ticket));
    assert!(!diagnostics().contains(&old_token));

    // Replacing a revoked credential may move to another TLS front end of
    // this same Hub only when the operator explicitly approves the URL.
    let moved = Fixture::new();
    let alternate = TlsProxy::start(&moved, hub.address).await;
    let replacement = hub.ticket(Some(node_id)).await;
    let denied = enroll(
        &state,
        &replacement,
        &alternate.url,
        hub.pins,
        Some(&alternate.ca),
        &["--replace"],
    )
    .await;
    assert!(!denied.status.success());
    assert_eq!(alternate.infos(), 0);
    let restored = enrolled(
        enroll(
            &state,
            &replacement,
            &alternate.url,
            hub.pins,
            Some(&alternate.ca),
            &["--replace", "--allow-hub-url-change"],
        )
        .await,
        hub.pins,
    );
    assert_eq!(restored, node_id);
    assert!(fs::read_to_string(state.join("node.token")).unwrap() != old_token);
    let mut node = start_node(&fixture, &work, &ssh, Some(&alternate.ca));
    hub.live(node_id, "ready").await;
    assert!(stop(&mut node, "TERM").await.success());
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
    let invalid = enroll(&state, &ticket, &direct, hub.pins, None, &["--replace"]).await;
    assert!(!invalid.status.success());
    let node = enrolled(
        enroll(&state, &ticket, &direct, hub.pins, None, &[]).await,
        hub.pins,
    );
    fs::remove_file(state.join("node.token")).unwrap();
    let replacement = hub.ticket(Some(node)).await;
    let restored = enrolled(
        enroll(
            &state,
            &replacement,
            &url,
            hub.pins,
            None,
            &["--replace", "--allow-hub-url-change"],
        )
        .await,
        hub.pins,
    );
    assert_eq!(restored, node);
    let work = fixture.dir("work");
    let ssh = fixture.dir("ssh");
    let mut child = start_node(&fixture, &work, &ssh, None);
    hub.live(node, "ready").await;
    assert!(stop(&mut child, "TERM").await.success());
}
