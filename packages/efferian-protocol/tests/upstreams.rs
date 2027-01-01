use std::collections::BTreeMap;

use efferian_protocol::{
    MAX_HTTP_URL_BYTES, MAX_UPSTREAM_HEADERS, RegistrationMode, UpstreamDetail,
    UpstreamDiscoverRequest, UpstreamId, UpstreamPutRequest, ValidationError,
    canonical_json_sha256, upstream_destination_digest,
};
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn request() -> Value {
    json!({
        "expected": {"kind":"absent"},
        "registration_mode": "streamable_http",
        "url": "https://Example.org:443/mcp?tenant=private-query",
        "context_approved": false,
        "headers": {"X-Region":"private-literal","X-Q":"one"},
    })
}

#[test]
fn destination_identity_uses_exact_url_mode_and_case_folded_header_names() -> TestResult {
    let mut registration: UpstreamPutRequest = serde_json::from_value(request())?;
    let digest = registration.destination_digest()?;
    assert_eq!(
        digest,
        canonical_json_sha256(&json!({
            "url": request()["url"],
            "registration_mode": "streamable_http",
            "headers": {"x-q":"one", "x-region":"private-literal"},
        }))?
    );
    assert_eq!(registration.address()?, "https://example.org/mcp");
    assert!(!format!("{registration:?}").contains("private-"));
    registration.normalize()?;
    assert!(registration.headers.contains_key("x-region"));
    registration.context_approved = true;
    assert_eq!(registration.destination_digest()?, digest);
    for url in [
        "https://example.org/mcp?tenant=private-query",
        "https://Example.org:443/mcp?tenant=other",
        "https://Example.org:443/path?tenant=private-query",
    ] {
        registration.url = url.into();
        assert_ne!(registration.destination_digest()?, digest);
    }
    let mut input = request();
    input["headers"]["X-Q"] = json!("One");
    let changed: UpstreamPutRequest = serde_json::from_value(input)?;
    assert_ne!(changed.destination_digest()?, digest);

    // Direct `upstream_destination_digest` matches `UpstreamPutRequest::destination_digest`
    // for both lowercase and mixed-case header maps and rejects case collisions.
    let mixed = BTreeMap::from([
        ("X-Region".to_owned(), "private-literal".to_owned()),
        ("X-Q".to_owned(), "one".to_owned()),
    ]);
    let lower = BTreeMap::from([
        ("x-region".to_owned(), "private-literal".to_owned()),
        ("x-q".to_owned(), "one".to_owned()),
    ]);
    let raw_url = request()["url"].as_str().ok_or("url")?.to_owned();
    assert_eq!(
        upstream_destination_digest(RegistrationMode::StreamableHttp, &raw_url, &mixed)?,
        digest
    );
    assert_eq!(
        upstream_destination_digest(RegistrationMode::StreamableHttp, &raw_url, &lower)?,
        digest
    );
    let colliding = BTreeMap::from([
        ("X-Q".to_owned(), "one".to_owned()),
        ("x-q".to_owned(), "two".to_owned()),
    ]);
    assert_eq!(
        upstream_destination_digest(RegistrationMode::StreamableHttp, &raw_url, &colliding),
        Err(ValidationError::HeaderCollision)
    );
    let mut colliding_req: UpstreamPutRequest = serde_json::from_value(request())?;
    colliding_req.headers = colliding.clone();
    assert_eq!(
        colliding_req.normalize(),
        Err(ValidationError::HeaderCollision)
    );
    assert_eq!(colliding_req.headers, colliding);
    Ok(())
}

#[test]
fn url_limit_applies_to_the_encoded_http_uri() -> TestResult {
    let mut registration: UpstreamPutRequest = serde_json::from_value(request())?;
    let mut url = "https://example.org/".to_owned();
    url.push_str(&"a".repeat(MAX_HTTP_URL_BYTES - url.len() - 6));
    url.push('é');
    registration.url = url;
    registration.normalize()?;
    assert_eq!(registration.address()?.len(), MAX_HTTP_URL_BYTES);
    registration.url.push('b');
    assert!(registration.normalize().is_err());

    // Raw URLs exceeding MAX_HTTP_URL_BYTES are also rejected even when
    // stripping a default port or dot-segments would normalize shorter.
    let mut with_default_port = "https://example.org:443/".to_owned();
    with_default_port.push_str(&"a".repeat(MAX_HTTP_URL_BYTES - "https://example.org/".len()));
    assert!(with_default_port.len() > MAX_HTTP_URL_BYTES);
    registration.url = with_default_port;
    assert!(registration.normalize().is_err());

    let mut with_dot_segments = "https://example.org/".to_owned();
    with_dot_segments.push_str(&"../".repeat(MAX_HTTP_URL_BYTES / 3 + 1));
    assert!(with_dot_segments.len() > MAX_HTTP_URL_BYTES);
    registration.url = with_dot_segments;
    assert!(registration.normalize().is_err());
    Ok(())
}

#[test]
fn registration_reserves_room_for_transport_headers() -> TestResult {
    let mut registration: UpstreamPutRequest = serde_json::from_value(request())?;
    registration.headers = (0..MAX_UPSTREAM_HEADERS)
        .map(|index| (format!("x-{index}"), String::new()))
        .collect();
    registration.normalize()?;
    registration.headers.insert("x-extra".into(), String::new());
    assert!(registration.normalize().is_err());
    Ok(())
}

#[test]
fn registration_and_discovery_requests_are_closed_and_never_implicit() -> TestResult {
    for field in ["url", "registration_mode", "context_approved", "expected"] {
        let mut incomplete = request();
        incomplete.as_object_mut().ok_or("object")?.remove(field);
        assert!(serde_json::from_value::<UpstreamPutRequest>(incomplete).is_err());
    }
    let raw =
        serde_json::to_string(&request())?.replace(r#""X-Q":"one""#, r#""X-Q":"one","X-Q":"two""#);
    assert!(serde_json::from_str::<UpstreamPutRequest>(&raw).is_err());
    let id = UpstreamId::new();
    for (field, value) in [
        ("registration_mode", json!("auto")),
        ("registration_mode", json!(0)),
        ("headers", Value::Null),
        ("context_approved", Value::Null),
        ("config_version", json!(1)),
        ("expected", json!({"kind":"absent", "upstream_id":id})),
    ] {
        let mut input = request();
        input[field] = value;
        assert!(serde_json::from_value::<UpstreamPutRequest>(input).is_err());
    }
    for value in [
        json!({"upstream_id":id}),
        json!({"upstream_id":id,"config_version":0}),
        json!({"upstream_id":id,"config_version":1.0}),
        json!({"upstream_id":id,"config_version":u64::MAX}),
        json!({"upstream_id":id,"config_version":1,"account":null}),
        json!({"upstream_id":id,"config_version":1,"url":"https://other.invalid"}),
        json!([id, 1]),
    ] {
        assert!(serde_json::from_value::<UpstreamDiscoverRequest>(value).is_err());
    }
    Ok(())
}

#[test]
fn metadata_distinguishes_an_empty_catalog_from_no_discovery() -> TestResult {
    let mut body = json!({
        "upstream":{
            "slug":"reports","upstream_id":UpstreamId::new(),"config_version":1,
            "registration_mode":"streamable_http","context_approved":true,
            "address":"https://example.org/mcp","destination_digest":"1".repeat(64),
            "available":true,
        },
        "tools":[],
    });
    let validate = |v: &Value| {
        serde_json::from_value::<UpstreamDetail>(v.clone())
            .is_ok_and(|response| response.validate().is_ok())
    };
    assert!(!validate(&body));
    body["discovered_at_ms"] = Value::Null;
    assert!(validate(&body));
    let tool = json!({"name":"jobs","input_schema":{"type":"object"}});
    body["tools"] = json!([{"tool":tool,"contract_digest":canonical_json_sha256(&tool)?}]);
    assert!(!validate(&body));
    body["discovered_at_ms"] = json!(1);
    assert!(validate(&body));
    let mut bad = body.clone();
    bad["tools"] = json!([body["tools"][0], body["tools"][0]]);
    assert!(!validate(&bad));
    let mut bad = body.clone();
    bad["tools"][0]["tool"]["output_schema"] = json!({"type":"object"});
    assert!(!validate(&bad));
    body["upstream"]["address"] = json!("https://example.org/mcp?leaked=yes");
    assert!(!validate(&body));
    Ok(())
}
