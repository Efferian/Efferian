use std::{error::Error, io, process::Command, sync::Arc, time::Duration};

use efferian_client::{
    ApiToken, ClientError, HubClient, NodeToken, WebSocketMessage,
    protocol::{
        ActorId, Event, EventCursor, EventEnvelope, EventId, EventStreamFrame,
        ExecutionEventPayload, ExecutionId, ExecutionState, HistoryId, HubId, NodeId, PrincipalId,
        ProblemDetails, ToolId, TraceId, event_scope_digest,
    },
};
use futures_util::{SinkExt, StreamExt};
use rustls::{
    ServerConfig,
    crypto::{CryptoProvider, ring},
};
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer, pem::PemObject};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{handshake::derive_accept_key, protocol::Role},
};

#[path = "transport/history.rs"]
mod history;
#[path = "transport/profiles.rs"]
mod profiles;
#[path = "transport/tools.rs"]
mod tools;
#[cfg(unix)]
#[path = "transport/unix.rs"]
mod unix;
#[path = "transport/upstreams.rs"]
mod upstreams;

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;
const CA: &[u8] = include_bytes!("fixtures/sdk-ca.pem");
const CERT: &[u8] = include_bytes!("fixtures/sdk-hub.pem");

fn acceptor() -> TestResult<TlsAcceptor> {
    // Ed25519 PKCS#8 encoding of the fixed test leaf seed.
    let mut key = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    key.extend([0x72; 32]);
    let mut server = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(CERT)?],
            PrivatePkcs8KeyDer::from(key).into(),
        )?;
    server.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(server)))
}

async fn read_request<T: AsyncRead + Unpin>(stream: &mut T) -> TestResult<String> {
    let mut reader = BufReader::new(stream);
    let mut request = String::new();
    while !request.ends_with("\r\n\r\n") {
        if reader.read_line(&mut request).await? == 0 {
            return Err("client closed before sending request headers".into());
        }
    }
    if let Ok(length) = request_header(&request, "Content-Length") {
        let length: usize = length.parse()?;
        assert!(length <= efferian_protocol::MAX_API_BODY_BYTES);
        let mut body = vec![0; length];
        reader.read_exact(&mut body).await?;
        request.push_str(std::str::from_utf8(&body)?);
    }
    Ok(request)
}

async fn reply<T: AsyncWrite + Unpin>(
    stream: &mut T,
    status: &str,
    headers: &str,
    body: &[u8],
) -> io::Result<()> {
    stream
        .write_all(
            format!(
                "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n{headers}\r\n",
                body.len()
            )
            .as_bytes(),
        )
        .await?;
    stream.write_all(body).await
}

fn request_header<'a>(request: &'a str, name: &str) -> TestResult<&'a str> {
    request
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim())
        .ok_or_else(|| format!("request omitted {name}").into())
}

fn websocket_response(accept: &str, extras: &str) -> String {
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nConnection: keep-alive, Upgrade\r\nUpgrade: WebSocket\r\nSec-WebSocket-Accept: {accept}\r\n{extras}\r\n",
    )
}

#[derive(Clone, Copy)]
struct Pins {
    hub: HubId,
    history: HistoryId,
}

impl Pins {
    fn new() -> Self {
        Self {
            hub: HubId::new(),
            history: HistoryId::new(),
        }
    }

    fn info(self) -> Value {
        json!({"hub_id": self.hub, "history_id": self.history, "contract_version": 2, "version": "0.1.0"})
    }

    fn assert_pinned(self, request: &str) -> TestResult {
        assert_eq!(request_header(request, "X-Efferian-Contract")?, "2");
        assert_eq!(
            request_header(request, "X-Efferian-Hub")?,
            self.hub.to_string()
        );
        assert_eq!(
            request_header(request, "X-Efferian-History")?,
            self.history.to_string()
        );
        Ok(())
    }
}

async fn answer_info<T: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut T,
    prefix: &str,
    body: &Value,
) -> TestResult {
    let request = read_request(stream).await?;
    assert!(request.starts_with(&format!("GET {prefix}/v1/info HTTP/1.1\r\n")));
    assert!(request_header(&request, "Authorization").is_err());
    assert!(!request.to_ascii_lowercase().contains("x-efferian-"));
    reply(
        stream,
        "200 OK",
        "Content-Type: application/json\r\n",
        &serde_json::to_vec(body)?,
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn https_and_wss_work_without_a_global_provider() -> TestResult {
    assert!(CryptoProvider::get_default().is_none());
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("https://{}/hub/", listener.local_addr()?);
    let acceptor = acceptor()?;
    let pins = Pins::new();
    let task = tokio::spawn(async move {
        let (plain, _) = listener.accept().await?;
        let mut stream = acceptor.accept(plain).await?;
        let request = read_request(&mut stream).await?;
        assert!(request.starts_with("GET /hub/v1/health HTTP/1.1\r\n"));
        assert!(request_header(&request, "Authorization").is_err());
        assert!(!request.to_ascii_lowercase().contains("x-efferian-"));
        reply(
            &mut stream,
            "200 OK",
            "Content-Type: application/json\r\n",
            br#"{"status":"ok"}"#,
        )
        .await?;
        stream.shutdown().await?;

        let (plain, _) = listener.accept().await?;
        let mut stream = acceptor.accept(plain).await?;
        answer_info(&mut stream, "/hub", &pins.info()).await?;
        stream.shutdown().await?;

        let (plain, _) = listener.accept().await?;
        let mut stream = acceptor.accept(plain).await?;
        let request = read_request(&mut stream).await?;
        assert!(request.starts_with("GET /hub/v1/bridge/connect HTTP/1.1\r\n"));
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
        let mut websocket = WebSocketStream::from_raw_socket(stream, Role::Server, None).await;
        assert_eq!(
            websocket.next().await.transpose()?,
            Some(WebSocketMessage::text("hello"))
        );
        websocket.send(WebSocketMessage::text("ack")).await?;
        Ok::<_, Box<dyn Error + Send + Sync>>(())
    });

    let pem = [CA, b"\n# Trust roots\n", CA].concat();
    let client = HubClient::builder(url)
        .hub_id(pins.hub)
        .history_id(pins.history)
        .ca_cert_pem(pem)
        .build()?;
    let client = client.with_api_token(ApiToken::new("api-credential")?);
    assert_eq!(client.health().await?.status, "ok");
    let mut bridge = client
        .bridge_connect(&NodeToken::new("node-credential")?)
        .await?;
    bridge.send(WebSocketMessage::text("hello")).await?;
    assert_eq!(
        bridge.next().await.transpose()?,
        Some(WebSocketMessage::text("ack"))
    );
    tokio::time::timeout(Duration::from_secs(5), task).await???;
    assert!(CryptoProvider::get_default().is_none());
    Ok(())
}

#[tokio::test]
async fn tls_checks_the_chain_and_the_server_name() -> TestResult {
    for (use_ca, use_dns_name) in [(false, false), (true, true)] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let acceptor = acceptor()?;
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await?;
            assert!(acceptor.accept(stream).await.is_err());
            Ok::<_, io::Error>(())
        });
        let name = if use_dns_name {
            "localhost"
        } else {
            "127.0.0.1"
        };
        let mut builder = HubClient::builder(format!("https://{name}:{port}"))
            .connect_timeout(Duration::from_secs(3));
        if use_ca {
            builder = builder.ca_cert_pem(CA);
        }
        assert!(
            builder
                .build()?
                .health()
                .await
                .is_err_and(|error| error.is_transport())
        );
        tokio::time::timeout(Duration::from_secs(5), server).await???;
    }
    assert!(CryptoProvider::get_default().is_none());
    Ok(())
}

#[test]
fn invalid_urls_credentials_and_pem_are_redacted() -> TestResult {
    for url in [
        "ftp://localhost",
        "https:///pathname",
        "http://127.0.0.1:0",
        "https://name:password@hub.test",
        "https://hub.test/a//",
        "https://hub.test/a//b",
        "https://hub.test/#password",
        "https://hub.test/?q=password",
        "https://hub.test\\@other.test",
        "http://[::1%25lo0]:80",
    ] {
        assert!(
            matches!(
                HubClient::builder(url).build(),
                Err(ClientError::InvalidHubUrl)
            ),
            "{url}"
        );
    }
    for url in ["http://hub.test", "http://localhost.", "http://192.0.2.1"] {
        assert!(matches!(
            HubClient::builder(url).build(),
            Err(ClientError::InsecureHttp)
        ));
        HubClient::builder(url).allow_insecure_http(true).build()?;
    }
    for url in [
        "http://127.1.0.2",
        "http://[::1]:81",
        "http://[::ffff:127.0.0.1]",
    ] {
        HubClient::builder(url).build()?;
    }
    for malformed in ["", "x\ny", "x\ry", " x", "x\t", "é"] {
        assert!(matches!(
            ApiToken::new(malformed),
            Err(ClientError::InvalidCredential)
        ));
    }
    assert!(!format!("{:?}", ApiToken::new("secret-marker")?).contains("secret-marker"));
    let bogus = b"-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n";
    for label in ["PRIVATE KEY", "OPENSSH PRIVATE KEY"] {
        let extra = format!("\r-----BEGIN {label}-----\rAQID\r-----END {label}-----\r");
        let pem = [CA, extra.as_bytes()].concat();
        assert!(matches!(
            HubClient::builder("https://hub.test")
                .ca_cert_pem(pem)
                .build(),
            Err(ClientError::InvalidCaBundle)
        ));
    }
    for pem in [bogus.as_slice(), b"comment", &vec![0; 1024 * 1024 + 1]] {
        assert!(matches!(
            HubClient::builder("https://hub.test")
                .ca_cert_pem(pem)
                .build(),
            Err(ClientError::InvalidCaBundle)
        ));
    }
    Ok(())
}

#[tokio::test]
async fn redirect_and_proxy_errors_remain_distinct_and_do_not_leak_credentials() -> TestResult {
    let destination = std::net::TcpListener::bind("127.0.0.1:0")?;
    destination.set_nonblocking(true)?;
    let target = destination.local_addr()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let request = read_request(&mut stream).await?;
        assert_eq!(
            request_header(&request, "Authorization")?,
            "Bearer secret-marker"
        );
        reply(
            &mut stream,
            "307 Temporary Redirect",
            &format!("Location: http://{target}/\r\n"),
            b"",
        )
        .await?;

        for media_type in ["application/problem+json", "text/html"] {
            let (mut stream, _) = listener.accept().await?;
            read_request(&mut stream).await?;
            reply(
                &mut stream,
                "502 Bad Gateway",
                &format!("Content-Type: {media_type}\r\n"),
                b"proxy diagnostic secret-marker",
            )
            .await?;
        }
        Ok::<_, Box<dyn Error + Send + Sync>>(())
    });
    let client = HubClient::builder(url)
        .build()?
        .with_api_token(ApiToken::new("secret-marker")?);
    assert!(
        matches!(client.me().await, Err(ClientError::UnexpectedRedirect(status)) if status.as_u16() == 307)
    );
    for _ in 0..2 {
        assert!(
            matches!(client.me().await, Err(ClientError::UnexpectedHttpStatus(status)) if status.as_u16() == 502)
        );
    }
    assert!(
        matches!(destination.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
    );
    tokio::time::timeout(Duration::from_secs(5), server).await???;
    Ok(())
}

#[tokio::test]
async fn problem_codes_in_diagnostics_are_bounded_and_single_line() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let codes = [
        "resource_in_use".to_owned(),
        "invalid\n\x1b[31m forged output".to_owned(),
        "invalid code".to_owned(),
        "a".repeat(65),
    ];
    let served_codes = codes.clone();
    let server = tokio::spawn(async move {
        for code in served_codes {
            let (mut stream, _) = listener.accept().await?;
            read_request(&mut stream).await?;
            let problem = ProblemDetails::new(409, code, "Conflict", false, TraceId::new());
            reply(
                &mut stream,
                "409 Conflict",
                "Content-Type: application/problem+json\r\n",
                &serde_json::to_vec(&problem)?,
            )
            .await?;
        }
        Ok::<_, Box<dyn Error + Send + Sync>>(())
    });
    let client = HubClient::builder(url).build()?;
    for (i, code) in codes.into_iter().enumerate() {
        let error = client.health().await.err().ok_or("expected a problem")?;
        assert_eq!(error.problem().ok_or("missing typed problem")?.code, code);
        let diagnostic = format!("{error} {error:?}");
        assert!(!diagnostic.chars().any(char::is_control));
        if i == 0 {
            assert_eq!(error.diagnostic_code(), Some(code.as_str()));
            assert!(diagnostic.contains(&code));
        } else {
            assert_eq!(error.diagnostic_code(), None);
            assert!(diagnostic.contains("unrecognized_problem"));
            assert!(!diagnostic.contains(&code));
        }
    }
    tokio::time::timeout(Duration::from_secs(5), server).await???;
    Ok(())
}

#[tokio::test]
async fn mismatched_problem_status_falls_back_to_unexpected_http_status() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        read_request(&mut stream).await?;
        let problem =
            ProblemDetails::new(400, "invalid_input", "Bad Request", false, TraceId::new())
                .with_detail("spoofed detail");
        reply(
            &mut stream,
            "503 Service Unavailable",
            "Content-Type: application/problem+json\r\n",
            &serde_json::to_vec(&problem)?,
        )
        .await?;
        Ok::<_, Box<dyn Error + Send + Sync>>(())
    });
    let client = HubClient::builder(url).build()?;
    let err = client
        .health()
        .await
        .err()
        .ok_or("expected mismatch error")?;
    assert!(matches!(
        err,
        ClientError::UnexpectedHttpStatus(status) if status.as_u16() == 503
    ));
    assert!(err.problem().is_none());
    tokio::time::timeout(Duration::from_secs(5), server).await???;
    Ok(())
}

#[tokio::test]
async fn non_strict_problem_json_falls_back_to_unexpected_http_status() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let trace_id = TraceId::new();
    let payloads = [
        format!(
            r#"{{"type":"about:blank","title":"Bad Request","status":400,"code":"invalid_input","retryable":false,"trace_id":"{trace_id}","extensions":{{"path":"/first","path":"/second"}}}}"#
        ),
        format!(
            r#"{{"type":"about:blank","title":"Bad Request","status":400,"code":"invalid_input","retryable":false,"trace_id":"{trace_id}","extensions":{{"n":9007199254740993.0}}}}"#
        ),
    ];
    let server_payloads = payloads.clone();
    let server = tokio::spawn(async move {
        for body in server_payloads {
            let (mut stream, _) = listener.accept().await?;
            read_request(&mut stream).await?;
            reply(
                &mut stream,
                "400 Bad Request",
                "Content-Type: application/problem+json\r\n",
                body.as_bytes(),
            )
            .await?;
        }
        Ok::<_, Box<dyn Error + Send + Sync>>(())
    });
    let client = HubClient::builder(url).build()?;
    for _ in 0..payloads.len() {
        let err = client
            .health()
            .await
            .err()
            .ok_or("expected non-strict problem fallback")?;
        assert!(matches!(
            err,
            ClientError::UnexpectedHttpStatus(status) if status.as_u16() == 400
        ));
        assert!(err.problem().is_none());
    }
    tokio::time::timeout(Duration::from_secs(5), server).await???;
    Ok(())
}

#[tokio::test]
async fn oversized_json_is_rejected_before_receiving_the_body() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let client = HubClient::builder(format!("http://{}", listener.local_addr()?)).build()?;
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().await?;
            read_request(&mut stream).await?;
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 9000000\r\n\r\n",
                )
                .await?;
        }
        Ok::<_, Box<dyn Error + Send + Sync>>(())
    });
    assert!(matches!(
        client.health().await,
        Err(ClientError::ResponseTooLarge { limit }) if limit == 8 * 1024 * 1024
    ));
    assert!(matches!(
        client.info().await,
        Err(ClientError::ResponseTooLarge { .. })
    ));
    tokio::time::timeout(Duration::from_secs(5), server).await???;
    Ok(())
}

#[tokio::test]
async fn loopback_bypasses_proxy_environment_in_a_fresh_process() -> TestResult {
    let proxy = std::net::TcpListener::bind("127.0.0.1:0")?;
    proxy.set_nonblocking(true)?;
    let proxy_url = format!("http://{}", proxy.local_addr()?);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().await?;
            read_request(&mut stream).await?;
            reply(
                &mut stream,
                "200 OK",
                "Content-Type: application/json\r\n",
                br#"{"status":"ok"}"#,
            )
            .await?;
        }
        Ok::<_, Box<dyn Error + Send + Sync>>(())
    });
    let child = tokio::task::spawn_blocking(move || -> TestResult<_> {
        let mut command = Command::new(std::env::current_exe()?);
        command
            .args(["--exact", "loopback_proxy_child", "--nocapture"])
            .env("EFFERIAN_TEST_LOOPBACK_PORT", port.to_string());
        for name in ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
            command.env(name, &proxy_url);
        }
        command.env_remove("NO_PROXY").env_remove("no_proxy");
        Ok(command.output()?)
    });
    let result = child.await??;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
    assert!(matches!(proxy.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
    tokio::time::timeout(Duration::from_secs(5), server).await???;
    Ok(())
}

#[tokio::test]
async fn loopback_proxy_child() -> TestResult {
    let Some(port) = std::env::var_os("EFFERIAN_TEST_LOOPBACK_PORT") else {
        return Ok(());
    };
    let port = port.to_str().ok_or("invalid test port")?;
    for (host, opt_in) in [("localhost", false), ("127.0.0.1", true)] {
        let client = HubClient::builder(format!("http://{host}:{port}"))
            .allow_insecure_http(opt_in)
            .json_timeout(Duration::from_secs(3))
            .build()?;
        assert_eq!(client.health().await?.status, "ok");
    }
    #[cfg(unix)]
    unix::check_proxy_bypass().await?;
    Ok(())
}

#[tokio::test]
async fn rejects_malformed_websocket_upgrades() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let pins = Pins::new();
    let server = tokio::spawn(async move {
        let mut previous_nonce = None;
        for case in [
            "accept",
            "duplicate",
            "extension",
            "subprotocol",
            "upgrade",
            "connection",
        ] {
            let (mut stream, _) = listener.accept().await?;
            answer_info(&mut stream, "", &pins.info()).await?;
            let (mut stream, _) = listener.accept().await?;
            let request = read_request(&mut stream).await?;
            let nonce = request_header(&request, "Sec-WebSocket-Key")?;
            assert_ne!(previous_nonce.as_deref(), Some(nonce));
            previous_nonce = Some(nonce.to_owned());
            let accept = derive_accept_key(nonce.as_bytes());
            let response = match case {
                "accept" => websocket_response("wrong-accept", ""),
                "duplicate" => {
                    websocket_response(&accept, &format!("Sec-WebSocket-Accept: {accept}\r\n"))
                }
                "extension" => {
                    websocket_response(&accept, "Sec-WebSocket-Extensions: permessage-deflate\r\n")
                }
                "subprotocol" => {
                    websocket_response(&accept, "Sec-WebSocket-Protocol: something\r\n")
                }
                "upgrade" => websocket_response(&accept, "").replace("Upgrade: WebSocket\r\n", ""),
                "connection" => websocket_response(&accept, "")
                    .replace("Connection: keep-alive, Upgrade\r\n", ""),
                _ => return Err("unknown case".into()),
            };
            stream.write_all(response.as_bytes()).await?;
        }
        Ok::<_, Box<dyn Error + Send + Sync>>(())
    });
    let client = HubClient::builder(url)
        .hub_id(pins.hub)
        .history_id(pins.history)
        .build()?;
    let token = NodeToken::new("node-credential")?;
    for _ in 0..6 {
        assert!(matches!(
            client.bridge_connect(&token).await,
            Err(ClientError::InvalidWebSocketUpgrade)
        ));
    }
    tokio::time::timeout(Duration::from_secs(5), server).await???;
    Ok(())
}

#[tokio::test]
async fn rejects_path_dot_segments_before_opening_a_connection() -> TestResult {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let client = HubClient::builder(format!("http://{}", listener.local_addr()?))
        .build()?
        .with_api_token(ApiToken::new("api-credential")?);

    for name in ["", ".", ".."] {
        assert!(matches!(
            client.get_principal(name).await,
            Err(ClientError::InvalidPathSegment)
        ));
    }
    assert!(matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
    Ok(())
}

#[tokio::test]
async fn event_errors_preserve_rejection_status_and_use_an_idle_timeout() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut rejected, _) = listener.accept().await?;
        read_request(&mut rejected).await?;
        rejected.write_all(b"HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/problem+json\r\nContent-Length: 200\r\n\r\n{").await?;
        drop(rejected);

        let (mut idle, _) = listener.accept().await?;
        read_request(&mut idle).await?;
        idle.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\n\r\n").await?;
        chunk(&mut idle, b"{\"type\":\"ping\"}\n").await?;
        stopped.await?;
        Ok::<_, Box<dyn Error + Send + Sync>>(())
    });

    let client = HubClient::builder(url)
        .json_timeout(Duration::ZERO)
        .event_idle_timeout(Duration::from_millis(300))
        .build()?
        .with_api_token(ApiToken::new("api-credential")?);
    assert!(
        matches!(client.stream_events(None, &[]).await, Err(ClientError::UnexpectedHttpStatus(status)) if status.as_u16() == 429)
    );
    let mut stream = client.stream_events(None, &[]).await?;
    assert_eq!(stream.next_frame().await?, Some(EventStreamFrame::Ping));
    assert!(matches!(
        stream.next_frame().await,
        Err(ClientError::Timeout(_))
    ));
    assert_eq!(stream.next_frame().await?, None);
    stop.send(())
        .map_err(|_| "server dropped its stop channel")?;
    tokio::time::timeout(Duration::from_secs(5), server).await???;
    Ok(())
}

#[tokio::test]
async fn stream_events_bounds_stalled_problem_body_by_handshake_timeout() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let client = HubClient::builder(url)
        .json_timeout(Duration::from_secs(10))
        .handshake_timeout(Duration::from_millis(250))
        .build()?
        .with_api_token(ApiToken::new("api-credential")?);

    let started = tokio::time::Instant::now();
    let stalled_problem = async {
        let (mut stream, _) = listener.accept().await?;
        let req = read_request(&mut stream).await?;
        assert!(req.starts_with("GET /v1/events/stream "));
        stream
            .write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/problem+json\r\nContent-Length: 120\r\nConnection: close\r\n\r\n{\"code\":",
            )
            .await?;
        stream.flush().await?;
        Ok::<_, Box<dyn Error + Send + Sync>>(stream)
    };
    let (res, held_stream) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(client.stream_events(None, &[]), stalled_problem)
    })
    .await?;
    drop(held_stream?);
    assert!(matches!(
        res,
        Err(ClientError::UnexpectedHttpStatus(status)) if status.as_u16() == 503
    ));
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "stalled 503 problem body must be bounded by handshake_timeout"
    );
    Ok(())
}

#[tokio::test]
async fn extreme_timeouts_return_invalid_timeout_without_panicking_or_opening_network() -> TestResult
{
    let pins = Pins::new();
    let stream_client = HubClient::builder("http://127.0.0.1:1")
        .handshake_timeout(Duration::MAX)
        .build()?
        .with_api_token(ApiToken::new("api-credential")?);
    assert!(matches!(
        stream_client.stream_events(None, &[]).await,
        Err(ClientError::InvalidTimeout)
    ));

    let bridge_client = HubClient::builder("http://127.0.0.1:1")
        .hub_id(pins.hub)
        .history_id(pins.history)
        .handshake_timeout(Duration::MAX)
        .build()?;
    let node_token = NodeToken::new("node-credential")?;
    assert!(matches!(
        bridge_client.bridge_connect(&node_token).await,
        Err(ClientError::InvalidTimeout)
    ));

    let json_client = HubClient::builder("http://127.0.0.1:1")
        .hub_id(pins.hub)
        .history_id(pins.history)
        .json_timeout(Duration::MAX)
        .build()?
        .with_api_token(ApiToken::new("api-credential")?);
    assert!(matches!(
        json_client.revoke_node(NodeId::new()).await,
        Err(ClientError::InvalidTimeout)
    ));
    Ok(())
}

async fn chunk(stream: &mut TcpStream, bytes: &[u8]) -> io::Result<()> {
    stream
        .write_all(format!("{:x}\r\n", bytes.len()).as_bytes())
        .await?;
    stream.write_all(bytes).await?;
    stream.write_all(b"\r\n").await
}

#[tokio::test]
async fn ndjson_handles_split_utf8_terminal_frames_and_bounded_lines() -> TestResult {
    let pins = Pins::new();
    let cursor = EventCursor {
        hub_id: pins.hub,
        history_id: pins.history,
        subject: PrincipalId::new_user(),
        scope_digest: event_scope_digest(None)?,
        seq: 5,
    };
    let after = cursor.encode()?;
    let event = EventStreamFrame::Event {
        next_cursor: EventCursor { seq: 7, ..cursor }.encode()?,
        event: EventEnvelope {
            seq: 7,
            event_id: EventId::new(),
            source_id: pins.hub,
            history_id: pins.history,
            revision: Some(2),
            actor_id: ActorId::Principal(PrincipalId::new_user()),
            created_at_ms: 100,
            event: Event::ExecutionStarted(ExecutionEventPayload {
                execution_id: ExecutionId::new(),
                origin_history_id: pins.history,
                edition_id: None,
                upstream_id: None,
                state: ExecutionState::Running,
                profile_id: None,
                tool_id: ToolId::new(),
                public_name: "réponse".to_owned(),
                node_id: Some(NodeId::new()),
                exit_code: None,
                error_code: None,
                duration_ms: None,
            }),
        },
    };
    let request = format!("GET /v1/events/stream?after={after} HTTP/1.1\r\n");
    let wire = serde_json::to_vec(&event)?;
    let split = wire
        .iter()
        .position(|byte| *byte == 0xc3)
        .ok_or("missing UTF-8")?
        + 1;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let server = tokio::spawn(async move {
        let header = b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
        let (mut stream, _) = listener.accept().await?;
        assert!(read_request(&mut stream).await?.starts_with(&request));
        stream.write_all(header).await?;
        let first = [b"{\"type\":\"ping\"}\n".as_slice(), &wire[..split]].concat();
        chunk(&mut stream, &first).await?;
        let rest = [
            &wire[split..],
            b"\n{\"type\":\"resync_required\",\"oldest_available_seq\":21,\"latest_seq\":43}\n{\"type\":\"ping\"}\n",
        ].concat();
        chunk(&mut stream, &rest).await?;
        stream.write_all(b"0\r\n\r\n").await?;

        let (mut stream, _) = listener.accept().await?;
        read_request(&mut stream).await?;
        stream.write_all(header).await?;
        chunk(&mut stream, b"{\"type\":").await?;
        stream.write_all(b"0\r\n\r\n").await?;

        let (mut stream, _) = listener.accept().await?;
        read_request(&mut stream).await?;
        stream.write_all(header).await?;
        chunk(&mut stream, &vec![b' '; 1024 * 1024 + 1]).await?;
        Ok::<_, Box<dyn Error + Send + Sync>>(())
    });
    let client = HubClient::builder(url)
        .build()?
        .with_api_token(ApiToken::new("api-credential")?);
    let mut stream = client.stream_events(Some(&after), &[]).await?;
    assert_eq!(stream.next_frame().await?, Some(EventStreamFrame::Ping));
    assert_eq!(stream.next_frame().await?, Some(event));
    assert_eq!(
        stream.next_frame().await?,
        Some(EventStreamFrame::ResyncRequired {
            oldest_available_seq: 21,
            latest_seq: 43
        })
    );
    assert_eq!(stream.next_frame().await?, None);

    let mut stream = client.stream_events(None, &[]).await?;
    assert!(matches!(
        stream.next_frame().await,
        Err(ClientError::TruncatedEventFrame)
    ));
    let mut stream = client.stream_events(None, &[]).await?;
    assert!(matches!(
        stream.next_frame().await,
        Err(ClientError::ResponseTooLarge { .. })
    ));
    tokio::time::timeout(Duration::from_secs(5), server).await???;
    Ok(())
}

#[tokio::test]
async fn decodes_strict_json_on_info_openapi_and_depth_64_execution_payload() -> TestResult {
    let pins = Pins::new();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let dup_info = format!(
        r#"{{"hub_id":"{}","history_id":"{}","contract_version":2,"version":"0.1.0","extra":1,"extra":2}}"#,
        pins.hub, pins.history
    );
    let deep_info = format!(
        r#"{{"hub_id":"{}","history_id":"{}","contract_version":2,"version":"0.1.0","deep":{}{}}}"#,
        pins.hub,
        pins.history,
        "[".repeat(67),
        "]".repeat(67)
    );
    let dup_openapi = r#"{"openapi":"3.1.0","info":{"title":"a","title":"b"}}"#.to_owned();
    let deep_openapi = format!(
        r#"{{"openapi":"3.1.0","deep":{}{}}}"#,
        "[".repeat(65),
        "]".repeat(65)
    );
    let exec_id = ExecutionId::new();
    let depth_64_value = format!("{}1{}", "[".repeat(64), "]".repeat(64));
    let exec_body = format!(
        r#"{{"hub_id":"{}","history_id":"{}","origin_history_id":"{}","execution_id":"{exec_id}","request_id":"{}","caller_principal_id":"{}","invoke_kind":"tool_test","public_name":"ok","tool_id":"{}","tool_version":1,"definition_digest":"{}","node_id":"{}","runtime_ms":1000,"max_output_bytes":4096,"output_budget":{{"stdout_bytes":3072,"stderr_bytes":1024}},"revision":3,"state":"succeeded","effect_may_have_occurred":true,"summary":{{"exit_code":0,"effect_may_have_occurred":true,"duration_ms":5,"truncated":false,"stdout_truncated":false,"stderr_truncated":false}},"access":"available","preview_truncated":false,"payload":{{"kind":"json_value_and_stderr","value":{depth_64_value},"stderr":""}}}}"#,
        pins.hub,
        pins.history,
        pins.history,
        efferian_client::protocol::RequestId::new(),
        PrincipalId::new_user(),
        ToolId::new(),
        "a".repeat(64),
        NodeId::new(),
    );

    let server = tokio::spawn(async move {
        for body in [
            dup_info.as_bytes().to_vec(),
            deep_info.as_bytes().to_vec(),
            dup_openapi.as_bytes().to_vec(),
            deep_openapi.as_bytes().to_vec(),
            pins.info().to_string().into_bytes(),
            exec_body.as_bytes().to_vec(),
        ] {
            let (mut stream, _) = listener.accept().await?;
            let _ = read_request(&mut stream).await?;
            reply(
                &mut stream,
                "200 OK",
                "Content-Type: application/json\r\n",
                &body,
            )
            .await?;
        }
        Ok::<_, Box<dyn Error + Send + Sync>>(())
    });

    let client = HubClient::builder(url)
        .hub_id(pins.hub)
        .history_id(pins.history)
        .build()?
        .with_api_token(ApiToken::new("api-credential")?);
    assert!(matches!(
        client.info().await,
        Err(ClientError::InvalidJson { .. })
    ));
    assert!(matches!(
        client.info().await,
        Err(ClientError::InvalidJson { .. })
    ));
    assert!(matches!(
        client.openapi(None).await,
        Err(ClientError::InvalidJson { .. })
    ));
    assert!(matches!(
        client.openapi(None).await,
        Err(ClientError::InvalidJson { .. })
    ));
    let detail = client
        .get_execution(
            exec_id,
            &efferian_client::ExecutionQuery {
                wait_ms: 0,
                sensitive: true,
            },
        )
        .await?;
    assert_eq!(detail.execution_id, exec_id);
    tokio::time::timeout(Duration::from_secs(5), server).await???;
    Ok(())
}

#[tokio::test]
async fn event_stream_enforces_strict_json_on_ndjson_frames() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let dup_frame = format!(
        "{{\"type\":\"event\",\"next_cursor\":\"x\",\"event\":{{\"payload\":{{\"a\":1,\"a\":2,\"pad\":\"{}\"}}}}}}\n",
        "x".repeat(200)
    )
    .into_bytes();
    let deep_frame = format!(
        "{{\"type\":\"event\",\"next_cursor\":\"x\",\"event\":{{\"payload\":{}{}}}}}\n",
        "[".repeat(80),
        "]".repeat(80)
    )
    .into_bytes();
    let non_finite_frame =
        b"{\"type\":\"resync_required\",\"oldest_available_seq\":1e309,\"latest_seq\":2}\n"
            .to_vec();
    let lossy_float_frame = b"{\"type\":\"resync_required\",\"oldest_available_seq\":9007199254740993.0,\"latest_seq\":2}\n"
        .to_vec();
    let valid_resync_frame =
        b"{\"type\":\"resync_required\",\"oldest_available_seq\":1,\"latest_seq\":2}\n".to_vec();

    let server = tokio::spawn(async move {
        let header = b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
        for frame in [
            dup_frame,
            deep_frame,
            non_finite_frame,
            lossy_float_frame,
            valid_resync_frame,
        ] {
            let (mut stream, _) = listener.accept().await?;
            let _ = read_request(&mut stream).await?;
            stream.write_all(header).await?;
            chunk(&mut stream, &frame).await?;
            stream.write_all(b"0\r\n\r\n").await?;
        }
        Ok::<_, Box<dyn Error + Send + Sync>>(())
    });

    let client = HubClient::builder(url)
        .build()?
        .with_api_token(ApiToken::new("api-credential")?);
    for (idx, (min_col, max_col)) in [(55, 80), (115, 125), (50, 56), (50, 50)]
        .into_iter()
        .enumerate()
    {
        let mut stream = client.stream_events(None, &[]).await?;
        let err = stream.next_frame().await;
        assert!(
            matches!(err, Err(ClientError::InvalidJson { line: 1, column }) if (min_col..=max_col).contains(&column)),
            "frame {idx} must fail strict JSON validation within columns {min_col}..={max_col}, got: {err:?}"
        );
    }
    let mut control_stream = client.stream_events(None, &[]).await?;
    assert_eq!(
        control_stream.next_frame().await?,
        Some(EventStreamFrame::ResyncRequired {
            oldest_available_seq: 1,
            latest_seq: 2,
        })
    );
    tokio::time::timeout(Duration::from_secs(5), server).await???;
    Ok(())
}
