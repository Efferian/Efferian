use std::io;

use rmcp::model::PingRequest;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use super::*;
use crate::test_support::TestResult;

const PONG: &str = r#"{"jsonrpc":"2.0","id":1,"result":{}}"#;

fn ping() -> ClientJsonRpcMessage {
    ClientJsonRpcMessage::request(
        ClientRequest::PingRequest(PingRequest::default()),
        RequestId::Number(1),
    )
}

fn loopback_client() -> TestResult<BoundedHttpClient> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let policy = EgressPolicy::from_cidrs(&["127.0.0.1/32"], false)?;
    Ok(BoundedHttpClient::new(policy)?)
}

#[test]
fn negotiation_preserves_only_correlated_supported_versions() -> TestResult {
    let id = RequestId::Number(1);
    for (response_id, correlated) in [(Some(id.clone()), true), (None, false)] {
        let mut message = ServerJsonRpcMessage::error(
            ErrorData::new(
                ErrorCode::UNSUPPORTED_PROTOCOL_VERSION,
                "peer diagnostic",
                Some(json!({"supported":["2025-11-25","other"],"detail":"peer diagnostic"})),
            ),
            response_id,
        );
        validate_reply(&mut message, &id)?;
        let value = serde_json::to_value(message)?;
        assert_eq!(value["id"], 1);
        assert!(!value.to_string().contains("peer diagnostic"));
        if correlated {
            assert_eq!(value["error"]["data"], json!({"supported":["2025-11-25"]}));
        } else {
            assert_eq!(value["error"]["code"], -32600);
            assert!(value["error"].get("data").is_none());
        }
    }
    Ok(())
}

/// A single, small POST reply with no declared length. Split even the final CRLF.
async fn post(
    status: u16,
    media: &str,
    payload: &str,
    limits: StreamableHttpResponseLimits,
) -> TestResult<Result<Post>> {
    let client = loopback_client()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let uri = Arc::from(format!("http://{}/mcp", listener.local_addr()?));
    let serve = async {
        let (socket, _) = listener.accept().await?;
        let mut reader = BufReader::new(socket);
        let mut request = String::new();
        while !request.ends_with("\r\n\r\n") {
            if reader.read_line(&mut request).await? == 0 {
                return Err(io::Error::other("missing request"));
            }
        }
        let headers = request.to_ascii_lowercase();
        assert!(request.starts_with("POST /mcp HTTP/1.1\r\n"));
        assert!(headers.contains("accept-encoding: identity\r\n"));
        assert!(headers.contains("accept: application/json, text/event-stream\r\n"));
        let mut body = vec![0; serde_json::to_vec(&ping())?.len()];
        reader.read_exact(&mut body).await?;
        assert_eq!(serde_json::from_slice::<Value>(&body)?["method"], "ping");

        let mut response = format!(
            "HTTP/1.1 {status} Test\r\nContent-Type: {media}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        );
        let last = payload.len() - 1;
        response.push_str(&format!(
            "{last:x}\r\n{}\r\n1\r\n{}\r\n0\r\n\r\n",
            &payload[..last],
            &payload[last..]
        ));
        reader.into_inner().write_all(response.as_bytes()).await
    };
    let send =
        client.post_message_with_response_limits(uri, ping(), None, None, Headers::new(), limits);
    let (sent, served) =
        tokio::time::timeout(Duration::from_secs(3), async { tokio::join!(send, serve) }).await?;
    served?;
    Ok(sent)
}

#[tokio::test]
async fn chunked_json_and_http_errors_obey_independent_limits() -> TestResult {
    let mut limits = StreamableHttpResponseLimits::default();
    limits.max_json_response_size = PONG.len();
    let reply = post(200, JSON, PONG, limits).await??;
    assert!(
        matches!(reply, Post::Json(ServerJsonRpcMessage::Response(value), None)
        if value.id == RequestId::Number(1))
    );

    let error = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32600,"message":"peer diagnostic"}}"#;
    for (status, payload) in [(200, PONG), (400, error)] {
        let mut limits = StreamableHttpResponseLimits::default();
        let limit = payload.len() - 1;
        if status == 200 {
            limits.max_json_response_size = limit;
        } else {
            limits.max_error_response_size = limit;
        }
        assert!(matches!(post(status, JSON, payload, limits).await?,
            Err(HttpError::ResponseBodyTooLarge { max_size }) if max_size == limit));
    }
    let Post::Json(reply, None) = post(400, JSON, error, Default::default()).await?? else {
        return Err("missing JSON error".into());
    };
    assert!(matches!(reply, ServerJsonRpcMessage::Error(_)));
    assert!(!serde_json::to_string(&reply)?.contains("peer diagnostic"));
    Ok(())
}

#[tokio::test]
async fn chunked_sse_counts_raw_bytes_per_event_and_stops_at_the_reply() -> TestResult {
    let terminal = format!("data: {PONG}\r\n\r\n");
    for limit in [terminal.len(), terminal.len() - 1] {
        let mut limits = StreamableHttpResponseLimits::default();
        limits.max_sse_event_size = limit;
        let payload = if limit == terminal.len() {
            format!("event: keepalive\ndata: ping\n\n{terminal}data: invalid\n\n")
        } else {
            terminal.clone()
        };
        let Post::Sse(mut events, None) = post(200, EVENTS, &payload, limits).await?? else {
            return Err("expected SSE".into());
        };
        if limit == terminal.len() {
            let frame = events.next().await.ok_or("missing keepalive")??;
            assert!(frame.data.is_none());
            let frame = events.next().await.ok_or("missing response")??;
            assert_eq!(frame.data.as_deref(), Some(PONG));
        } else {
            assert!(matches!(events.next().await, Some(Err(_))));
        }
        assert!(events.next().await.is_none());
    }
    Ok(())
}

#[tokio::test]
async fn reply_requires_identity_encoding_and_matching_rpc_id() -> TestResult {
    let foreign = PONG.replace("\"id\":1", "\"id\":2");
    for (media, body) in [
        ("application/json\r\nContent-Encoding: gzip", PONG),
        ("application/json\r\nContent-Type: text/event-stream", PONG),
        (
            "application/json\r\nMcp-Session-Id: a\r\nMcp-Session-Id: b",
            PONG,
        ),
        ("text/plain", PONG),
        (JSON, foreign.as_str()),
    ] {
        assert!(matches!(
            post(200, media, body, Default::default()).await?,
            Err(HttpError::Client(BoundedHttpError::InvalidResponse))
        ));
    }
    let frames = format!("data: {foreign}\n\ndata: {PONG}\n\n");
    let Post::Sse(mut events, None) = post(200, EVENTS, &frames, Default::default()).await?? else {
        return Err("expected SSE".into());
    };
    assert!(matches!(events.next().await, Some(Err(_))));
    assert!(events.next().await.is_none());
    Ok(())
}

#[tokio::test]
async fn sdk_cannot_raise_the_two_mib_transport_caps() -> TestResult {
    const CAP: usize = 2 * 1024 * 1024;
    for media in [JSON, EVENTS] {
        for size in [CAP, CAP + 1] {
            let payload = if media == JSON {
                format!("{PONG}{}", " ".repeat(size - PONG.len()))
            } else {
                let padding = size - PONG.len() - "data: \r\n\r\n".len();
                format!("data: {PONG}{}\r\n\r\n", " ".repeat(padding))
            };
            assert_eq!(payload.len(), size);
            let response = http::Response::builder()
                .header(CONTENT_TYPE, media)
                .body(payload)?;
            let mut limits = StreamableHttpResponseLimits::default();
            limits.max_json_response_size = usize::MAX;
            limits.max_sse_event_size = usize::MAX;
            let response = read_post(response.into(), false, &ping(), limits).await;
            if media == JSON {
                if size == CAP {
                    assert!(matches!(response, Ok(Post::Json(_, None))));
                } else {
                    assert!(matches!(
                        response,
                        Err(HttpError::ResponseBodyTooLarge { max_size: CAP })
                    ));
                }
            } else {
                let Post::Sse(mut events, None) = response? else {
                    return Err("expected SSE".into());
                };
                assert_eq!(
                    events.next().await.ok_or("missing event")?.is_ok(),
                    size == CAP
                );
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn standalone_and_unowned_resume_get_do_not_connect() -> TestResult {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let uri: Arc<str> = Arc::from(format!("http://{}/mcp", listener.local_addr()?));
    let client = loopback_client()?;
    let get = client.get_stream(Arc::clone(&uri), None, None, None, Headers::new());
    let resume = client.get_stream_with_max_sse_event_size(
        uri,
        Some(Arc::from("session")),
        Some("event".to_owned()),
        None,
        Headers::new(),
        128,
    );
    for response in
        tokio::time::timeout(Duration::from_secs(1), async { [get.await, resume.await] }).await?
    {
        assert!(matches!(response, Err(HttpError::ServerDoesNotSupportSse)));
    }
    assert!(matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
    Ok(())
}

#[tokio::test]
async fn stalled_delete_has_its_own_control_deadline() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let uri = Arc::from(format!("http://{}/mcp", listener.local_addr()?));
    let client = loopback_client()?;
    let delete = client.delete_session(uri, Arc::from("session"), None, Headers::new());
    tokio::pin!(delete);
    let _peer = tokio::select! {
        accepted = listener.accept() => accepted?.0,
        _ = &mut delete => return Err("delete did not connect".into()),
    };
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), delete).await?,
        Err(HttpError::ControlRequestTimeout)
    ));
    Ok(())
}
