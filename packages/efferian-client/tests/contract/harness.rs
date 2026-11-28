use std::{collections::BTreeMap, future::Future, str, time::Duration};

use efferian_client::{ApiToken, ClientError, HubClient};
use efferian_protocol::HubId;
use jsonschema::Draft;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    time::timeout,
};
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use url::form_urlencoded;

use super::{TestResult, fixtures};

const OPENAPI: &str = include_str!("../../../../contracts/openapi-hub.json");
const PREFIX: &str = "/proxy/hub";
const TIMEOUT: Duration = Duration::from_secs(5);

struct Operation<'a> {
    method: &'a str,
    path: &'a str,
    definition: &'a Value,
}

#[derive(Default)]
pub(super) struct Expected<'a> {
    path: Vec<(&'a str, &'a str)>,
    query: &'a [(&'a str, &'a str)],
    header: Option<(&'a str, &'a str)>,
    body: Option<Value>,
}

impl<'a> Expected<'a> {
    pub(super) fn path(mut self, key: &'a str, value: &'a str) -> Self {
        self.path.push((key, value));
        self
    }

    pub(super) fn query(mut self, query: &'a [(&'a str, &'a str)]) -> Self {
        self.query = query;
        self
    }

    pub(super) fn header(mut self, key: &'a str, value: &'a str) -> Self {
        self.header = Some((key, value));
        self
    }

    pub(super) fn body(mut self, body: Value) -> Self {
        self.body = Some(body);
        self
    }
}

pub(super) struct Contract {
    document: Value,
    listener: TcpListener,
    covered: BTreeMap<String, usize>,
}

impl Contract {
    pub(super) async fn start() -> TestResult<(Self, HubClient)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}{PREFIX}/", listener.local_addr()?);
        let client = HubClient::builder(&url)
            .hub_id(HubId::parse(fixtures::HUB)?)
            .build()?
            .with_api_token(ApiToken::new(fixtures::API_TOKEN)?);
        let document = serde_json::from_str(OPENAPI)?;
        Ok((
            Self {
                document,
                listener,
                covered: BTreeMap::new(),
            },
            client,
        ))
    }

    fn operations(&self) -> impl Iterator<Item = (&str, Operation<'_>)> {
        self.document["paths"]
            .as_object()
            .into_iter()
            .flatten()
            .flat_map(|(path, item)| {
                item.as_object()
                    .into_iter()
                    .flatten()
                    .filter_map(|(method, definition)| {
                        let id = definition["operationId"].as_str()?;
                        Some((
                            id,
                            Operation {
                                path,
                                method,
                                definition,
                            },
                        ))
                    })
            })
    }

    pub(super) fn assert_complete(&self) {
        let ids: Vec<_> = self.operations().map(|(id, _)| id).collect();
        assert_eq!(ids.len(), 62, "frozen OpenAPI operation count");
        let expected: BTreeMap<_, _> = ids.into_iter().map(|id| (id.to_owned(), 1)).collect();
        assert_eq!(expected.len(), 62, "OpenAPI operation IDs must be unique");
        assert_eq!(
            self.covered, expected,
            "each documented operation must be called exactly once"
        );
    }

    fn assert_schema(
        &self,
        operation: &str,
        label: &str,
        schema: &Value,
        value: &Value,
    ) -> TestResult<()> {
        // The component container preserves the local JSON Pointers generated in OpenAPI.
        let schema = json!({"components": self.document["components"], "allOf": [schema]});
        let validator = jsonschema::options()
            .with_draft(Draft::Draft202012)
            .offline()
            .build(&schema)
            .map_err(|error| format!("{operation} invalid {label} schema: {error}"))?;
        validator
            .validate(value)
            .map_err(|error| format!("{operation} {label} violates the contract: {error}"))?;
        Ok(())
    }

    pub(super) async fn exchange<R>(
        &mut self,
        id: &str,
        status: u16,
        expected: Expected<'_>,
        call: impl Future<Output = Result<R, ClientError>>,
    ) -> TestResult<Result<R, ClientError>> {
        let operation = self
            .operations()
            .find_map(|(key, op)| (key == id).then_some(op))
            .ok_or_else(|| format!("{id} is absent from the frozen contract"))?;
        let (_, result) = timeout(TIMEOUT, async {
            tokio::try_join!(self.serve(id, operation, status, expected), async {
                Ok(call.await)
            })
        })
        .await
        .map_err(|_| format!("{id} did not complete an HTTP exchange"))??;
        *self.covered.entry(id.to_owned()).or_default() += 1;
        Ok(result)
    }

    async fn serve(
        &self,
        id: &str,
        op: Operation<'_>,
        status: u16,
        expected: Expected<'_>,
    ) -> TestResult<()> {
        let (socket, _) = self.listener.accept().await?;
        let mut socket = BufReader::new(socket);
        let mut request_line = String::new();
        socket.read_line(&mut request_line).await?;
        let request_parts: Vec<_> = request_line.split_ascii_whitespace().collect();
        let [method, target, version] = request_parts.as_slice() else {
            return Err(format!("{id} has an invalid request line").into());
        };
        assert_eq!(*method, op.method.to_ascii_uppercase(), "{id} method");
        assert_eq!(*version, "HTTP/1.1", "{id} version");
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let expected_path = expected
            .path
            .iter()
            .fold(op.path.to_owned(), |path, (key, value)| {
                path.replace(&format!("{{{key}}}"), value)
            });
        assert!(
            !expected_path.contains('{'),
            "{id} is missing a path fixture"
        );
        assert_eq!(path, format!("{PREFIX}{expected_path}"), "{id} path");
        assert_query(id, op.definition, query, expected.query)?;

        let mut headers = BTreeMap::new();
        loop {
            let mut line = String::new();
            if socket.read_line(&mut line).await? == 0 {
                return Err(format!("{id} headers ended before the blank line").into());
            }
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.split_once(':').ok_or("invalid HTTP header")?;
            assert!(
                headers
                    .insert(name.to_ascii_lowercase(), value.trim().to_owned())
                    .is_none(),
                "{id} duplicate header {name}"
            );
        }
        assert_eq!(
            headers.get("x-efferian-hub").map(String::as_str),
            Some(fixtures::HUB),
            "{id} Hub pin"
        );
        let security = op.definition["security"]
            .as_array()
            .ok_or("operation must declare security")?;
        let token = match security.as_slice() {
            [] => None,
            [requirement] if requirement.get("api_bearer").is_some() => Some(fixtures::API_TOKEN),
            [requirement] if requirement.get("enrollment_bearer").is_some() => {
                Some(fixtures::ENROLLMENT_TOKEN)
            }
            [requirement] if requirement.get("node_bearer").is_some() => Some(fixtures::NODE_TOKEN),
            _ => return Err(format!("{id} has an unhandled credential class").into()),
        };
        assert_eq!(
            headers.get("authorization").cloned(),
            token.map(|value| format!("Bearer {value}")),
            "{id} credential"
        );
        if let Some((name, value)) = expected.header {
            assert_eq!(
                headers.get(name).map(String::as_str),
                Some(value),
                "{id} {name}"
            );
        }

        let size: usize = headers
            .get("content-length")
            .map_or(Ok(0), |length| length.parse())?;
        assert!(size <= 16 * 1024, "{id} request exceeds fixture limit");
        assert!(
            !headers.contains_key("transfer-encoding"),
            "{id} unexpected transfer encoding"
        );
        let mut bytes = vec![0; size];
        socket.read_exact(&mut bytes).await?;
        let request_schema = op
            .definition
            .pointer("/requestBody/content/application~1json/schema");
        match (expected.body, request_schema) {
            (Some(body), Some(schema)) => {
                assert_eq!(
                    headers.get("content-type").map(String::as_str),
                    Some("application/json"),
                    "{id} JSON content type"
                );
                let actual = serde_json::from_slice(&bytes)
                    .map_err(|error| format!("{id} request is not JSON: {error}"))?;
                self.assert_schema(id, "request", schema, &actual)?;
                assert_eq!(actual, body, "{id} request body");
            }
            (None, None) => {
                assert!(bytes.is_empty(), "{id} has an unexpected request body");
                assert!(
                    !headers.contains_key("content-type"),
                    "{id} sent Content-Type with an empty request"
                );
            }
            _ => {
                return Err(format!("{id} does not match documented request body presence").into());
            }
        }

        let response = self.response(id, op.definition, status, &headers)?;
        socket.write_all(&response).await?;
        Ok(())
    }

    fn response(
        &self,
        id: &str,
        operation: &Value,
        status: u16,
        request_headers: &BTreeMap<String, String>,
    ) -> TestResult<Vec<u8>> {
        let definition = operation["responses"]
            .get(status.to_string())
            .ok_or_else(|| format!("{id} has no documented {status} response"))?;
        let mut head = format!("HTTP/1.1 {status} Fixture\r\n");
        if status == 101 {
            assert_eq!(
                request_headers.get("upgrade").map(String::as_str),
                Some("websocket")
            );
            let connection = request_headers
                .get("connection")
                .ok_or("missing Connection")?;
            assert!(
                connection
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
            );
            assert_eq!(
                request_headers
                    .get("sec-websocket-version")
                    .map(String::as_str),
                Some("13")
            );
            let nonce = request_headers
                .get("sec-websocket-key")
                .ok_or("missing WebSocket key")?;
            let accept = derive_accept_key(nonce.as_bytes());
            head.push_str(&format!("Connection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"));
            return Ok(head.into_bytes());
        }
        if definition.pointer("/headers/ETag").is_some() {
            head.push_str(&format!("ETag: {}\r\n", fixtures::ETAG));
        }
        head.push_str("Connection: close\r\n");
        let mut bytes = Vec::new();
        if let Some(content) = definition.get("content").and_then(Value::as_object) {
            let mut media = content.iter();
            let (format, body) = media.next().ok_or("response has an empty content map")?;
            assert!(
                media.next().is_none(),
                "{id} has multiple fixture content types"
            );
            if format == "application/x-ndjson" {
                for frame in [
                    json!({"type": "ping"}),
                    json!({"type": "event", "event": fixtures::event()}),
                ] {
                    self.assert_schema(id, "response frame", &body["schema"], &frame)?;
                    bytes.extend(serde_json::to_vec(&frame)?);
                    bytes.push(b'\n');
                }
            } else if let Some(schema) = body["schema"]["$ref"].as_str() {
                let name = schema
                    .rsplit('/')
                    .next()
                    .ok_or("schema reference requires a name")?;
                let value = fixtures::response(name, status)?;
                self.assert_schema(id, "response", &body["schema"], &value)?;
                bytes = serde_json::to_vec(&value)?;
            } else {
                assert_eq!(
                    id, "get_v1_openapi_json",
                    "{id} has no response schema reference"
                );
                bytes = serde_json::to_vec(&self.document)?;
            }
            head.push_str(&format!(
                "Content-Type: {format}\r\nContent-Length: {}\r\n",
                bytes.len()
            ));
        }
        head.push_str("\r\n");
        let mut response = head.into_bytes();
        response.extend(bytes);
        Ok(response)
    }
}

fn assert_query(
    id: &str,
    operation: &Value,
    encoded: &str,
    expected: &[(&str, &str)],
) -> TestResult<()> {
    let mut actual: Vec<_> = form_urlencoded::parse(encoded.as_bytes())
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    let parameters = operation["parameters"].as_array();
    for (key, _) in &actual {
        let present = parameters
            .into_iter()
            .flatten()
            .any(|parameter| parameter["in"] == "query" && parameter["name"] == *key);
        if !present {
            return Err(format!("{id} sent undocumented query parameter {key}").into());
        }
    }
    let mut expected: Vec<_> = expected
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect();
    actual.sort();
    expected.sort();
    assert_eq!(actual, expected, "{id} query parameters");
    Ok(())
}
