use tokio::net::UnixListener;

use super::*;

// Called in the proxy fixture's subprocess, with NO_PROXY explicitly unset.
pub(super) async fn check_proxy_bypass() -> TestResult {
    let path = std::env::temp_dir().join(format!("{}.sock", HubId::new()));
    let unix = UnixListener::bind(&path)?;
    let client = HubClient::builder("http://127.0.0.1:80")
        .unix_socket(&path)
        .json_timeout(Duration::from_secs(2))
        .build()?;
    let serve = async {
        let (mut stream, _) = unix.accept().await?;
        let request = read_request(&mut stream).await?;
        assert_eq!(request_header(&request, "Host")?, "127.0.0.1:80");
        reply(&mut stream, "200 OK", "", br#"{"status":"ok"}"#).await?;
        Ok(())
    };
    assert_eq!(
        history::exchange(serve, client.health()).await??.status,
        "ok"
    );
    std::fs::remove_file(path)?;
    Ok(())
}

#[test]
fn unix_transport_requires_a_literal_loopback_origin() -> TestResult {
    let path = "/run/example/hub.sock";
    for url in [
        "http://localhost:8080",
        "http://127.1:8080",
        "http://2130706433",
        "https://127.0.0.1",
        "http://127.0.0.1/base",
        "http://127.0.0.1/base/..",
        "http://127.0.0.1/%2e",
        "http://192.0.2.1",
        "http://example.test",
    ] {
        assert!(matches!(
            HubClient::builder(url)
                .allow_insecure_http(true)
                .unix_socket(path)
                .build(),
            Err(ClientError::InvalidUnixSocket)
        ));
    }
    for url in ["http://[::1]:8080", "http://127.0.0.1/"] {
        HubClient::builder(url).unix_socket(path).build()?;
        assert!(matches!(
            HubClient::builder(url)
                .unix_socket(path)
                .ca_cert_pem(CA)
                .build(),
            Err(ClientError::InvalidUnixSocket)
        ));
        assert!(matches!(
            HubClient::builder(url).unix_socket("hub.sock").build(),
            Err(ClientError::InvalidUnixSocket)
        ));
    }
    Ok(())
}

#[tokio::test]
async fn unix_pins_upgrade_and_bearer_never_reach_the_tcp_listener() -> TestResult {
    let pins = Pins::new();
    let path = std::env::temp_dir().join(format!("{}.sock", pins.hub));
    let unix = UnixListener::bind(&path)?;
    let unrelated = std::net::TcpListener::bind("127.0.0.1:0")?;
    unrelated.set_nonblocking(true)?;
    let address = unrelated.local_addr()?;
    let client = HubClient::builder(format!("http://{address}"))
        .unix_socket(&path)
        .hub_id(pins.hub)
        .history_id(pins.history)
        .json_timeout(Duration::from_secs(2))
        .build()?
        .with_api_token(ApiToken::new("api-credential")?);
    let info = async |body: Value| {
        let (mut stream, _) = unix.accept().await?;
        answer_info(&mut stream, "", &body).await
    };
    let wrong = Pins {
        history: HistoryId::new(),
        ..pins
    };
    assert!(matches!(
        history::exchange(info(wrong.info()), client.verify_identity()).await?,
        Err(ClientError::HistoryChanged)
    ));
    history::exchange(info(pins.info()), client.verify_identity()).await??;
    let redirect = async {
        let (mut stream, _) = unix.accept().await?;
        let request = read_request(&mut stream).await?;
        assert_eq!(request_header(&request, "Host")?, address.to_string());
        assert_eq!(
            request_header(&request, "Authorization")?,
            "Bearer api-credential"
        );
        pins.assert_pinned(&request)?;
        reply(
            &mut stream,
            "307 Temporary Redirect",
            &format!("Location: http://{address}/\r\n"),
            b"",
        )
        .await?;
        Ok(())
    };
    assert!(matches!(
        history::exchange(redirect, client.me()).await?,
        Err(ClientError::UnexpectedRedirect(_))
    ));
    let upgrade = async {
        info(pins.info()).await?;
        let (mut stream, _) = unix.accept().await?;
        let request = read_request(&mut stream).await?;
        assert!(request.starts_with("GET /v1/bridge/connect HTTP/1.1\r\n"));
        assert_eq!(request_header(&request, "Host")?, address.to_string());
        assert_eq!(
            request_header(&request, "Authorization")?,
            "Bearer node-credential"
        );
        pins.assert_pinned(&request)?;
        let nonce = request_header(&request, "Sec-WebSocket-Key")?;
        let accept = derive_accept_key(nonce.as_bytes());
        stream
            .write_all(websocket_response(&accept, "").as_bytes())
            .await?;
        Ok(())
    };
    let token = NodeToken::new("node-credential")?;
    drop(history::exchange(upgrade, client.bridge_connect(&token)).await??);
    drop(unix);
    std::fs::remove_file(path)?;
    assert!(client.me().await.is_err_and(|e| e.is_transport()));
    assert!(matches!(unrelated.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
    Ok(())
}
