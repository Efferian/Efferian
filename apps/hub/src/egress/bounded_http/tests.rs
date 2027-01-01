use std::{collections::BTreeMap, io, time::Duration};

use efferian_protocol::{EgressPolicy, SecretString};
use http::Method;
use rmcp::model::{
    ClientRequest, DiscoverRequest, DiscoverRequestParams, ListToolsRequest,
    PaginatedRequestParams, ServerJsonRpcMessage,
};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};

use super::*;
use crate::test_support::TestResult;

mod catalog;

const HELLO: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"supportedVersions":["2026-07-28"],"resultType":"complete","capabilities":{"tools":{}},"ttlMs":0,"cacheScope":"private"}}"#;
const DEADLINE: Duration = Duration::from_secs(5);

fn request() -> ClientJsonRpcMessage {
    ClientJsonRpcMessage::request(
        ClientRequest::DiscoverRequest(DiscoverRequest::new(DiscoverRequestParams {})),
        RequestId::Number(1),
    )
}

fn policy() -> TestResult<EgressPolicy> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    Ok(EgressPolicy::from_cidrs(&["127.0.0.1/32"], false)?)
}

fn loopback_client() -> TestResult<(BoundedHttpClient, watch::Receiver<()>)> {
    loopback_client_for(discovery::SDK_PLACEHOLDER_URI.to_owned())
}

fn loopback_client_for(url: String) -> TestResult<(BoundedHttpClient, watch::Receiver<()>)> {
    let egress = EgressClient::new(policy()?)?;
    let permit = Arc::new(Semaphore::new(32)).try_acquire_owned()?;
    let headers = DiscoveryHeaders::build(BTreeMap::new(), None)?;
    let (client, owner, _worker_done) = BoundedHttpClient::new(
        egress,
        crate::http::Held::new(headers, permit),
        Arc::new(Semaphore::new(1)),
        url,
        || async { Ok(()) },
    );
    Ok((client, owner))
}

async fn read_request(
    listener: &TcpListener,
) -> TestResult<(tokio::net::TcpStream, String, Value)> {
    let (socket, _) = listener.accept().await?;
    let mut reader = BufReader::new(socket);
    let mut request = String::new();
    while !request.ends_with("\r\n\r\n") {
        if reader.read_line(&mut request).await? == 0 {
            return Err(io::Error::other("missing request").into());
        }
    }
    let headers = request.to_ascii_lowercase();
    assert!(request.starts_with("POST /mcp HTTP/1.1\r\n"));
    assert!(headers.contains("accept-encoding: identity\r\n"));
    assert!(headers.contains("accept: application/json, text/event-stream\r\n"));
    let len = headers
        .lines()
        .find_map(|s| s.strip_prefix("content-length: "))
        .ok_or("missing length")?
        .parse::<usize>()?;
    let mut body = vec![0; len];
    reader.read_exact(&mut body).await?;
    Ok((reader.into_inner(), headers, serde_json::from_slice(&body)?))
}

/// A chunked POST reply with no declared length. Split even the final CRLF.
async fn post(
    status: u16,
    media: &str,
    payload: &str,
    limits: StreamableHttpResponseLimits,
) -> TestResult<Result<Post, HttpError>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let (client, _owner) = loopback_client_for(format!("http://{}/mcp", listener.local_addr()?))?;
    let uri = Arc::from(discovery::SDK_PLACEHOLDER_URI);
    let serve = async {
        let (mut socket, _, body) = read_request(&listener).await?;
        assert_eq!(body["method"], "server/discover");
        let mut response = format!(
            "HTTP/1.1 {status} Test\r\nContent-Type: {media}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        );
        let last = payload.len() - 1;
        response.push_str(&format!(
            "{last:x}\r\n{}\r\n1\r\n{}\r\n0\r\n\r\n",
            &payload[..last],
            &payload[last..]
        ));
        socket.write_all(response.as_bytes()).await?;
        TestResult::Ok(())
    };
    let send = client.post_message_with_response_limits(
        uri,
        request(),
        None,
        None,
        Headers::new(),
        limits,
    );
    let (sent, served) =
        tokio::time::timeout(DEADLINE, async { tokio::join!(send, serve) }).await?;
    served?;
    Ok(sent)
}

#[tokio::test]
async fn chunked_json_is_bounded_and_error_bodies_never_reach_the_worker() -> TestResult {
    let mut limits = StreamableHttpResponseLimits::default();
    limits.max_json_response_size = HELLO.len();
    let reply = post(200, JSON, HELLO, limits).await??;
    assert!(
        matches!(reply, Post::Json(ServerJsonRpcMessage::Response(value), None)
        if value.id == RequestId::Number(1))
    );

    let mut limits = StreamableHttpResponseLimits::default();
    limits.max_json_response_size = HELLO.len() - 1;
    assert!(post(200, JSON, HELLO, limits).await?.is_err());
    let error = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32600,"message":"peer diagnostic"}}"#;
    for status in [200, 400, 401, 403, 429, 500] {
        let response = post(status, JSON, error, Default::default()).await?;
        assert!(response.is_err());
        assert!(!format!("{response:?}").contains("peer diagnostic"));
    }
    Ok(())
}

#[tokio::test]
async fn chunked_sse_counts_raw_bytes_per_event_and_stops_at_the_reply() -> TestResult {
    let terminal = format!("data: {HELLO}\r\n\r\n");
    for limit in [terminal.len(), terminal.len() - 1] {
        let mut limits = StreamableHttpResponseLimits::default();
        limits.max_sse_event_size = limit;
        let payload = format!("event: keepalive\ndata: ping\n\n{terminal}data: invalid\n\n");
        let reply = post(200, EVENTS, &payload, limits).await?;
        assert_eq!(
            matches!(reply, Ok(Post::Json(_, None))),
            limit == terminal.len()
        );
    }
    Ok(())
}

#[tokio::test]
async fn reply_requires_identity_encoding_and_matching_rpc_id() -> TestResult {
    let foreign = HELLO.replace("\"id\":1", "\"id\":2");
    for (media, body) in [
        ("application/json\r\nContent-Encoding: gzip", HELLO),
        ("application/json\r\nContent-Type: text/event-stream", HELLO),
        ("application/json\r\nMcp-Session-Id: a", HELLO),
        (
            "application/json\r\nMcp-Session-Id: a\r\nMcp-Session-Id: b",
            HELLO,
        ),
        ("text/plain", HELLO),
        (JSON, foreign.as_str()),
    ] {
        assert!(post(200, media, body, Default::default()).await?.is_err());
    }
    let frames = format!("data: {foreign}\n\ndata: {HELLO}\n\n");
    assert!(
        post(200, EVENTS, &frames, Default::default())
            .await?
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn sdk_cannot_raise_the_two_mib_transport_caps() -> TestResult {
    const CAP: usize = 2 * 1024 * 1024;
    let (client, _owner) = loopback_client()?;
    for media in [JSON, EVENTS] {
        for size in [CAP, CAP + 1] {
            let payload = if media == JSON {
                format!("{HELLO}{}", " ".repeat(size - HELLO.len()))
            } else {
                let padding = size - HELLO.len() - "data: \r\n\r\n".len();
                format!("data: {HELLO}{}\r\n\r\n", " ".repeat(padding))
            };
            assert_eq!(payload.len(), size);
            let response = http::Response::builder()
                .header(CONTENT_TYPE, media)
                .body(payload)?;
            let mut limits = StreamableHttpResponseLimits::default();
            limits.max_json_response_size = usize::MAX;
            limits.max_sse_event_size = usize::MAX;
            let response = client
                .read_post(
                    response.into(),
                    &RequestId::Number(1),
                    Expected::Discover,
                    limits,
                )
                .await;
            assert_eq!(response.is_ok(), size == CAP);
        }
    }
    Ok(())
}

#[tokio::test]
async fn standalone_stream_resume_delete_and_replay_do_not_connect() -> TestResult {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let uri: Arc<str> = Arc::from(format!("http://{}/mcp", listener.local_addr()?));
    let (client, _owner) = loopback_client_for(uri.to_string())?;
    let get = client.get_stream(Arc::clone(&uri), None, None, None, Headers::new());
    let resume = client.get_stream_with_max_sse_event_size(
        uri.clone(),
        Some(Arc::from("session")),
        Some("event".to_owned()),
        None,
        Headers::new(),
        128,
    );
    for response in tokio::time::timeout(DEADLINE, async { [get.await, resume.await] }).await? {
        assert!(matches!(response, Err(HttpError::ServerDoesNotSupportSse)));
    }
    assert!(matches!(
        client
            .delete_session(uri.clone(), Arc::from("session"), None, Headers::new())
            .await,
        Err(HttpError::ServerDoesNotSupportDeleteSession)
    ));
    // A foreign SDK URI that does not match the static placeholder must be
    // rejected before advancing exchange state or opening a socket.
    let (foreign_client, _foreign_owner) = loopback_client_for(uri.to_string())?;
    assert!(
        foreign_client
            .post_message(uri, request(), None, None, Headers::new())
            .await
            .is_err()
    );
    let ClientJsonRpcMessage::Request(probe) = request() else {
        return Err("missing probe".into());
    };
    client.scan.begin(&probe.request)?;
    assert!(
        client
            .post_message(
                Arc::from(discovery::SDK_PLACEHOLDER_URI),
                request(),
                None,
                None,
                Headers::new(),
            )
            .await
            .is_err()
    );
    assert!(matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
    Ok(())
}

#[tokio::test]
async fn credential_header_is_private_and_never_overrides_registered_headers() -> TestResult {
    let egress = EgressClient::new(policy()?)?;
    let slots = Arc::new(Semaphore::new(1));
    let configured =
        |name: &str| -> ApiResult<(BoundedHttpClient, watch::Receiver<()>, watch::Sender<()>)> {
            let permit = Arc::clone(&slots)
                .try_acquire_owned()
                .map_err(|_| ApiError::overloaded())?;
            let headers = DiscoveryHeaders::build(
                BTreeMap::from([("X-User".into(), "configuration".into())]),
                Some((name.into(), SecretString::new("auth-marker"))),
            )?;
            Ok(BoundedHttpClient::new(
                egress.clone(),
                crate::http::Held::new(headers, permit),
                Arc::new(Semaphore::new(1)),
                "http://127.0.0.1/mcp".to_owned(),
                || async { Ok(()) },
            ))
        };
    for name in ["x-user", "host", "Mcp-Param-Id", "mcp-name"] {
        assert!(configured(name).is_err());
    }
    assert!(
        DiscoveryHeaders::build(
            BTreeMap::new(),
            Some(("Authorization".into(), SecretString::new("bad\r\nvalue"))),
        )
        .is_err()
    );
    let many_tiny: BTreeMap<String, String> = (0..256)
        .map(|i| (format!("x{i:03x}"), String::new()))
        .collect();
    let raw_tiny_bytes: usize = many_tiny.iter().map(|(k, v)| k.len() + v.len()).sum();
    assert!(raw_tiny_bytes < crate::http::JSON_OFFLOAD_BYTES);
    let tiny_headers = DiscoveryHeaders::build(many_tiny, None)?;
    assert!(
        tiny_headers.bytes() >= crate::http::JSON_OFFLOAD_BYTES,
        "256 tiny headers (raw {raw_tiny_bytes} B) must exceed offload threshold via ENTRY_OVERHEAD, got {}",
        tiny_headers.bytes()
    );
    let no_auth = DiscoveryHeaders::build(
        BTreeMap::from([("X-User".into(), "configuration".into())]),
        None,
    )?;
    assert!(no_auth.bytes() > "X-User".len() + "configuration".len());
    let with_auth = DiscoveryHeaders::build(
        BTreeMap::from([("X-User".into(), "configuration".into())]),
        Some((
            "Authorization".into(),
            SecretString::new("secret-value-1234"),
        )),
    )?;
    assert!(
        with_auth.bytes() > no_auth.bytes() + "Authorization".len() + "secret-value-1234".len()
    );

    let (client, _owner, _worker_done) = configured("Authorization")?;
    let prepared = client.prepare_post(HeaderMap::new(), request()).await?;
    assert_eq!(prepared.headers()["authorization"], "auth-marker");
    assert_eq!(prepared.headers()["x-user"], "configuration");
    assert!(!format!("{:?}", prepared.headers()).contains("auth-marker"));
    let mut existing = HeaderMap::new();
    existing.insert("authorization", HeaderValue::from_static("other"));
    let err = client
        .prepare_post(existing, request())
        .await
        .err()
        .ok_or("auth header collision must fail")?;
    assert_eq!(err.to_string(), ApiError::internal().to_string());
    let mut colliding_literal = HeaderMap::new();
    colliding_literal.insert("x-user", HeaderValue::from_static("caller"));
    let err = client
        .prepare_post(colliding_literal, request())
        .await
        .err()
        .ok_or("literal header collision must fail")?;
    assert_eq!(err.to_string(), ApiError::internal().to_string());
    Ok(())
}

#[tokio::test]
async fn literal_header_limit_reserves_space_for_request_framing() -> TestResult {
    use efferian_protocol::MAX_UPSTREAM_HEADERS;

    let egress = EgressClient::new(policy()?)?;
    let slots = Arc::new(Semaphore::new(1));
    for count in [MAX_UPSTREAM_HEADERS, MAX_UPSTREAM_HEADERS + 1] {
        let literals = (0..count)
            .map(|index| (format!("x-{index}"), String::new()))
            .collect();
        let headers = DiscoveryHeaders::build(
            literals,
            Some(("Authorization".into(), SecretString::new("auth-marker"))),
        );
        if count == MAX_UPSTREAM_HEADERS {
            let permit = Arc::clone(&slots).try_acquire_owned()?;
            let (client, _owner, _worker_done) = BoundedHttpClient::new(
                egress.clone(),
                crate::http::Held::new(headers?, permit),
                Arc::new(Semaphore::new(1)),
                "http://127.0.0.1/mcp".to_owned(),
                || async { Ok(()) },
            );
            let mut headers = HeaderMap::new();
            headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
            let prepared = client.prepare_post(headers, request()).await?;
            assert_eq!(prepared.headers().len(), count + 2);
        } else {
            assert!(headers.is_err());
        }
    }
    Ok(())
}

#[tokio::test]
async fn prepare_post_offloads_large_urls_and_escaped_cursors_onto_cpu_pool() -> TestResult {
    let egress = EgressClient::new(policy()?)?;
    let slots = Arc::new(Semaphore::new(2));
    let long_url = format!("http://127.0.0.1/mcp?q={}", "a".repeat(8192));
    let escaped_cursor = ClientJsonRpcMessage::request(
        ClientRequest::ListToolsRequest(ListToolsRequest::with_param(
            PaginatedRequestParams::default().with_cursor(Some("\u{0001}".repeat(4096))),
        )),
        RequestId::Number(2),
    );
    for (url, message) in [
        (long_url, request()),
        ("http://127.0.0.1/mcp".to_owned(), escaped_cursor),
    ] {
        let cpu = Arc::new(Semaphore::new(1));
        let cpu_held = Arc::clone(&cpu).acquire_owned().await?;
        let permit = Arc::clone(&slots).try_acquire_owned()?;
        let (client, _owner, _worker_done) = BoundedHttpClient::new(
            egress.clone(),
            crate::http::Held::new(DiscoveryHeaders::build(BTreeMap::new(), None)?, permit),
            Arc::clone(&cpu),
            url,
            || async { Ok(()) },
        );
        let mut fut = Box::pin(client.prepare_post(HeaderMap::new(), message));
        assert!(futures_util::poll!(fut.as_mut()).is_pending());
        assert_eq!(client.scan.cpu_waiters(), 1);
        drop(cpu_held);
        let prepared = tokio::time::timeout(DEADLINE, fut).await??;
        assert_eq!(client.scan.cpu_waiters(), 0);
        assert!(prepared.body().is_some());
    }
    Ok(())
}
