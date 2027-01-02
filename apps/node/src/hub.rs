use std::{
    io::{self, Read, Write},
    net::SocketAddr,
    path::Path,
    sync::{Arc, OnceLock},
    time::Duration,
};

use efferian_platform::{PlatformError, PrivateFs};
use efferian_protocol::{
    API_CONTRACT_VERSION, EnrollmentId, ExchangeEnrollment, HEADER_CONTRACT_VERSION,
    HEADER_HISTORY_ID, HEADER_HUB_ID, HistoryId, HubId, MAX_BRIDGE_FRAME_BYTES, NodeId,
    PROBLEM_JSON_MEDIA_TYPE, ProblemDetails, SecretString, ZeroizingBytes, canonicalize_ip,
    deserialize_object, error_codes,
    local::{Control, ControlReply, ControlRequest, Phase, Registration, Service},
    parse_hub_base_url,
};
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::{
    CertificateDer,
    pem::{PemObject, SectionKind},
};
use serde::Deserialize;
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        handshake::{client::generate_key, derive_accept_key},
        protocol::{Role, WebSocketConfig},
    },
};
use url::Url;

use crate::{
    Error,
    config::{Enroll, allow_plaintext},
    local::{CONFLICT, Launch, Owner},
    parse_token_id, read_token,
    storage::{self, DEFAULT_MAX_PAGE_COUNT, Identity, LockedState, MAX_PAGE_COUNT},
};

const RESPONSE_LIMIT: usize = 16 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

pub(crate) use crate::local::ManagedHub;

pub(crate) type Socket = WebSocketStream<reqwest::Upgraded>;

pub(crate) struct Hub {
    client: reqwest::Client,
    identity: Identity,
    bearer: HeaderValue,
    local: Option<Owner>,
}

#[derive(Deserialize)]
struct HubInfo {
    hub_id: HubId,
    history_id: HistoryId,
    contract_version: u32,
    version: String,
}

#[derive(Deserialize)]
struct Exchanged {
    hub_id: HubId,
    history_id: HistoryId,
    node_id: NodeId,
    node_token: SecretString,
}

fn previous_identity(
    state: &LockedState,
    args: &Enroll,
    url: &Url,
) -> Result<Option<Identity>, Error> {
    let has_database = state.has_database()?;
    if !args.replace {
        state.ensure_unpublished()?;
        return Ok(None);
    }
    if !has_database {
        return Err(Error::Invalid(
            "--replace requires an enrolled Node database",
        ));
    }
    let identity = storage::inspect(state, MAX_PAGE_COUNT)?;
    state.verify_existing_token()?;
    if identity.hub_id != args.hub_id {
        return Err(Error::Invalid(
            "replacement Hub ID does not match local state",
        ));
    }
    if identity.history_id != args.history_id {
        return Err(Error::Invalid(
            "replacement history does not match local state",
        ));
    }
    if identity.hub_url != *url {
        if !args.allow_hub_url_change {
            return Err(Error::Invalid(
                "replacement Hub URL differs from local state",
            ));
        }
        PrivateFs::verify_private_file_writable(&state.path().join("node.sqlite3"))?;
    }
    Ok(Some(identity))
}

pub(crate) async fn enroll(args: Enroll, launch: Option<Launch>) -> Result<(), Error> {
    let allow_http = if launch.is_some() {
        false
    } else {
        allow_plaintext(args.allow_insecure_http, None)?
    };
    let url = parse_hub_base_url(&args.hub, allow_http)
        .map_err(|_| Error::Invalid("invalid or insecure Hub URL"))?;
    let (state, local) = if let Some(launch) = launch {
        let (owner, state) = Owner::acquire(launch)?;
        let record = owner.snapshot()?;
        if args.state_dir.as_os_str() != state.path().as_os_str()
            || args.hub != owner.endpoint
            || args.hub_id != owner.pins.hub_id
            || args.history_id != owner.pins.history_id
            || !args.token_stdin
            || args.replace
            || args.allow_insecure_http
            || args.ca_cert.is_some()
            || record.phase != Phase::Open
            || record.node.ok_or(CONFLICT)?.registration != Registration::Enrolling
        {
            return Err(CONFLICT);
        }
        (state, Some(owner))
    } else {
        (LockedState::acquire(&args.state_dir, !args.replace)?, None)
    };
    let previous = if local.is_some() {
        state.ensure_no_staging()?;
        state.ensure_unpublished()?;
        None
    } else {
        previous_identity(&state, &args, &url)?
    };
    let (_, enrollment) = read_token::<EnrollmentId>(args.token_file.as_deref())?;
    let client = client(&url, allow_http, args.ca_cert.as_deref(), local.as_ref())?;
    let intent = match &previous {
        Some(identity) => ExchangeEnrollment::Rotate {
            expected_node_id: identity.node_id,
        },
        None => ExchangeEnrollment::New,
    };
    let (request, managed) = checked_request(
        &client,
        local.as_ref(),
        &url,
        args.hub_id,
        args.history_id,
        Operation::Exchange,
    )
    .await?;
    let request = request
        .header(header::AUTHORIZATION, bearer(&enrollment)?)
        .json(&intent);
    if let Some((owner, hub)) = managed {
        owner.register(
            hub.launch_id,
            Some(hub),
            Registration::Enrolling,
            Registration::Exchanging,
        )?;
    }
    let response = async {
        let response = match request.send().await {
            Ok(response) => response,
            Err(error) => {
                // If establishing the Unix/TCP connection itself failed, no
                // HTTP request bytes were sent so the ticket cannot have been
                // spent; roll back Exchanging -> Enrolling while holding
                // `node.lock` so `state.node == None` never coexists with a
                // live `node.lock` (the coordinator clears Enrolling -> None
                // atomically under `local.lock` + `node.lock`).
                if error.is_connect()
                    && let Some((owner, hub)) = managed
                {
                    owner.register(
                        hub.launch_id,
                        None,
                        Registration::Exchanging,
                        Registration::Enrolling,
                    )?;
                }
                return Err(Error::HubConnection);
            }
        };
        if response.status() != StatusCode::OK {
            let status = response.status();
            if let Some((owner, hub)) = managed
                && let Some(problem) = problem(response).await
                && exchange_refused(&problem)
            {
                owner.register(
                    hub.launch_id,
                    None,
                    Registration::Exchanging,
                    Registration::Enrolling,
                )?;
            }
            return Err(Error::HubStatus(status.as_u16()));
        }
        decode_object::<Exchanged>(&read_response(response).await?)
            .map_err(|_| Error::Invalid("invalid enrollment response"))
    };
    let exchanged = match timed(response).await {
        Ok(exchanged) => exchanged,
        Err(error) => {
            if let Some(previous) = &previous {
                diagnostic!(
                    "Enrollment could not be confirmed for {} on {}",
                    previous.node_id,
                    args.hub_id
                );
            } else {
                diagnostic!(
                    "Enrollment could not be confirmed on {}. Check the target Node name before retrying.",
                    args.hub_id
                );
            }
            return Err(error);
        }
    };
    let publish = || {
        if exchanged.hub_id != args.hub_id
            || exchanged.history_id != args.history_id
            || previous
                .as_ref()
                .is_some_and(|identity| identity.node_id != exchanged.node_id)
        {
            return Err(Error::Invalid(
                "enrollment returned a different Node, Hub or history ID",
            ));
        }
        let token = exchanged.node_token.expose_secret().as_bytes();
        if parse_token_id::<NodeId>(token)? != exchanged.node_id {
            return Err(Error::Invalid(
                "credential does not match the enrolled Node ID",
            ));
        }
        if let Some(previous) = previous {
            if previous.hub_url != url {
                let conn = storage::open_validated_writer(&state, MAX_PAGE_COUNT)?;
                conn.execute("UPDATE node_meta SET hub_url=?1 WHERE id=1", [url.as_str()])?;
                storage::checkpoint(&conn)?;
            }
        } else {
            let identity = Identity {
                node_id: exchanged.node_id,
                hub_id: exchanged.hub_id,
                history_id: exchanged.history_id,
                hub_url: url,
            };
            if let Err(error) = storage::create_staged(&state, &identity, DEFAULT_MAX_PAGE_COUNT) {
                if storage::inspect(&state, DEFAULT_MAX_PAGE_COUNT)
                    .is_ok_and(|visible| visible == identity)
                {
                    diagnostic!("Node database is visible after a publication error");
                }
                return Err(error);
            }
        }
        if let Err(error) = PrivateFs::write_private_file_atomic(state.path(), "node.token", token)
        {
            if let Ok((_, visible)) = read_token::<NodeId>(Some(&state.token()))
                && visible.as_slice() == token
            {
                diagnostic!("Node credential is visible after a publication error");
            }
            return Err(error.into());
        }
        if let Some((owner, hub)) = managed {
            owner.register(
                hub.launch_id,
                None,
                Registration::Exchanging,
                Registration::Enrolled {
                    node_id: exchanged.node_id,
                },
            )?;
        }
        Ok(())
    };
    if let Err(error) = publish() {
        diagnostic!(
            "Could not save enrollment on {}. Check the Hub registration and local database before requesting another ticket.",
            args.hub_id
        );
        return Err(error);
    }
    // Release the exclusive state lock before writing to stdout so a stalled
    // stdout pipe cannot keep `node.lock` held after durable publication.
    drop(state);
    if managed.is_some() {
        return Ok(());
    }
    if let Err(error) = writeln!(
        io::stdout().lock(),
        "node_id={}\nhub_id={}\nhistory_id={}",
        exchanged.node_id,
        exchanged.hub_id,
        exchanged.history_id
    ) {
        diagnostic!(
            "Enrollment saved for {} on {}, but writing the IDs failed",
            exchanged.node_id,
            exchanged.hub_id
        );
        return Err(error.into());
    }
    Ok(())
}

impl Hub {
    pub fn new(
        identity: Identity,
        token: &[u8],
        allow_http: bool,
        ca: Option<&Path>,
        local: Option<Owner>,
    ) -> Result<Self, Error> {
        parse_hub_base_url(identity.hub_url.as_str(), allow_http)
            .map_err(|_| Error::Invalid("stored Hub URL requires TLS or --allow-insecure-http"))?;
        let client = client(&identity.hub_url, allow_http, ca, local.as_ref())?;
        Ok(Self {
            client,
            identity,
            bearer: bearer(token)?,
            local,
        })
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    pub async fn connect(&self) -> Result<(Socket, Option<ManagedHub>), Error> {
        let (request, managed) = checked_request(
            &self.client,
            self.local.as_ref(),
            &self.identity.hub_url,
            self.identity.hub_id,
            self.identity.history_id,
            Operation::Connect(self.identity.node_id),
        )
        .await?;
        let socket = match timed(self.upgrade(request)).await {
            Ok(socket) => socket,
            Err(error @ (Error::HubConnection | Error::HubStatus(_))) => {
                verify_managed_hub(managed, Some(self.identity.node_id)).await?;
                return Err(error);
            }
            Err(error) => return Err(error),
        };
        // ensure_hub writes the new hub_launch_id before starting the replacement
        // Hub, so re-checking launch_id, hub.lock inode, and hub.sock inode after
        // upgrade proves the socket landed on that exact locked Hub instance.
        verify_managed_hub(managed, Some(self.identity.node_id)).await?;
        Ok((socket, managed.map(|(_, hub)| hub)))
    }

    async fn upgrade(&self, request: reqwest::RequestBuilder) -> Result<Socket, Error> {
        let key = generate_key();
        let response = request
            .header(header::AUTHORIZATION, self.bearer.clone())
            .header(header::UPGRADE, "websocket")
            .header(header::CONNECTION, "Upgrade")
            .header(header::SEC_WEBSOCKET_VERSION, "13")
            .header(header::SEC_WEBSOCKET_KEY, &key)
            .send()
            .await
            .map_err(|_| Error::HubConnection)?;
        if response.status() != StatusCode::SWITCHING_PROTOCOLS {
            return Err(rejection(response).await);
        }
        let headers = response.headers();
        if !header_has(headers, header::UPGRADE, "websocket")
            || !header_has(headers, header::CONNECTION, "upgrade")
            || headers.get_all(header::SEC_WEBSOCKET_ACCEPT).iter().count() != 1
            || headers
                .get(header::SEC_WEBSOCKET_ACCEPT)
                .and_then(|value| value.to_str().ok())
                != Some(derive_accept_key(key.as_bytes()).as_str())
            || headers.contains_key(header::SEC_WEBSOCKET_EXTENSIONS)
            || headers.contains_key(header::SEC_WEBSOCKET_PROTOCOL)
        {
            return Err(Error::Fatal("invalid WebSocket upgrade response"));
        }
        let transport = response.upgrade().await.map_err(|_| Error::HubConnection)?;
        let config = WebSocketConfig::default()
            .max_message_size(Some(MAX_BRIDGE_FRAME_BYTES))
            .max_frame_size(Some(MAX_BRIDGE_FRAME_BYTES));
        Ok(WebSocketStream::from_raw_socket(transport, Role::Client, Some(config)).await)
    }
}

enum Operation {
    Exchange,
    Connect(NodeId),
}

async fn check_hub(
    owner: &Owner,
    node: Option<NodeId>,
    expected: Option<ManagedHub>,
) -> Result<(efferian_protocol::local::Installation, ManagedHub), Error> {
    let owner = owner.clone();
    tokio::task::spawn_blocking(move || owner.check_hub(node, expected))
        .await
        .map_err(|_| CONFLICT)?
}

async fn verify_managed_hub(
    managed: Option<(&Owner, ManagedHub)>,
    node: Option<NodeId>,
) -> Result<(), Error> {
    if let Some((owner, hub)) = managed {
        let (_, post_hub) = check_hub(owner, node, Some(hub)).await?;
        if post_hub != hub {
            return Err(CONFLICT);
        }
    }
    Ok(())
}

enum InspectOutcome {
    Ok(ControlReply),
    Conflict,
    Retry,
}

// Verify the local installation, then inspect the Hub over its private socket
// and pin its contract and launch identity on the authenticated request.
async fn checked_request<'a>(
    client: &reqwest::Client,
    local: Option<&'a Owner>,
    base: &Url,
    hub_id: HubId,
    history_id: HistoryId,
    operation: Operation,
) -> Result<(reqwest::RequestBuilder, Option<(&'a Owner, ManagedHub)>), Error> {
    let (method, path, node) = match operation {
        Operation::Exchange => (Method::POST, "enrollment/exchange", None),
        Operation::Connect(id) => (Method::GET, "bridge/connect", Some(id)),
    };
    let managed = if let Some(owner) = local {
        let (state, managed_hub) = check_hub(owner, node, None).await?;
        let identity = state.identity(Service::Hub).map_err(|_| CONFLICT)?;
        let inspect = ControlRequest {
            identity,
            command: Control::Inspect,
        };
        let inspect_path = Control::Inspect.path().ok_or(CONFLICT)?;
        let inspected = tokio::time::timeout(Duration::from_secs(2), async {
            let response = client
                .post(format!("{}{}", owner.endpoint, inspect_path))
                .json(&inspect)
                .send()
                .await
                .map_err(|_| Error::HubConnection)?;
            match response.status() {
                StatusCode::OK => ControlReply::decode(&read_response(response).await?)
                    .map(InspectOutcome::Ok)
                    .map_err(|_| CONFLICT),
                StatusCode::CONFLICT => Ok(InspectOutcome::Conflict),
                _ => Ok(InspectOutcome::Retry),
            }
        })
        .await
        .map_err(|_| Error::HubConnection);
        let response = match inspected {
            Ok(Ok(InspectOutcome::Ok(reply))) => reply,
            Ok(Ok(InspectOutcome::Conflict)) => {
                // Re-verify the pinned Hub lock/launch first: a benign Hub
                // restart (hub_launch_id rotation) or clean exit returns
                // HubConnection, whereas a persistent 409 from the same live
                // Hub identity (e.g. occupied .h.sock or tampered hub.sock) is
                // a terminal CONFLICT.
                let (after, _) = check_hub(owner, node, Some(managed_hub)).await?;
                if after.identity(Service::Hub).ok() == Some(identity) {
                    return Err(CONFLICT);
                }
                return Err(Error::HubConnection);
            }
            Ok(Ok(InspectOutcome::Retry))
            | Ok(Err(Error::HubConnection))
            | Err(Error::HubConnection) => {
                check_hub(owner, node, Some(managed_hub)).await?;
                return Err(Error::HubConnection);
            }
            Ok(Err(error)) | Err(error) => return Err(error),
        };
        if response.identity != identity || response.endpoint != owner.endpoint {
            return Err(CONFLICT);
        }
        // During a benign Hub restart, the replacement Hub acquires hub.lock
        // under the new hub_launch_id before bind_socket() atomically replaces
        // the prior stale hub.sock. Once POST /_local/inspect succeeds for this
        // launch_id, bind_socket() is complete and hub.sock must keep one inode
        // for the rest of the launch; if only socket_inode rotated across that
        // pre-inspect window, retry via HubConnection instead of revoking Node.
        let (_, post_inspect_hub) = check_hub(owner, node, Some(managed_hub)).await?;
        if post_inspect_hub != managed_hub {
            return Err(Error::HubConnection);
        }
        owner.confirm_hub_socket(post_inspect_hub)?;
        // Never start an exchange on an unready Hub. A reconnect still
        // needs the bridge's permanent refusal in recovery mode.
        if response.error.is_some() || (!response.ready && node.is_none()) {
            return Err(Error::HubConnection);
        }
        Some((owner, post_inspect_hub))
    } else {
        None
    };
    let info = match timed(async {
        let response = client
            .get(endpoint(base, "info")?)
            .send()
            .await
            .map_err(|_| Error::HubConnection)?;
        if response.status() != StatusCode::OK {
            return Err(rejection(response).await);
        }
        decode_object::<HubInfo>(&read_response(response).await?)
            .map_err(|_| Error::Fatal("invalid Hub information"))
    })
    .await
    {
        Ok(info) => info,
        Err(error @ (Error::HubConnection | Error::HubStatus(_))) => {
            verify_managed_hub(managed, node).await?;
            return Err(error);
        }
        Err(error) => return Err(error),
    };
    if info.contract_version != API_CONTRACT_VERSION || info.version.is_empty() {
        return Err(Error::Fatal("incompatible Hub contract"));
    }
    if info.hub_id != hub_id {
        return Err(Error::Fatal(
            "Hub ID does not match the expected installation",
        ));
    }
    if info.history_id != history_id {
        return Err(Error::Fatal("Hub history has changed"));
    }
    verify_managed_hub(managed, node).await?;
    let request = client
        .request(method, endpoint(base, path)?)
        .header(HEADER_CONTRACT_VERSION, API_CONTRACT_VERSION)
        .header(HEADER_HUB_ID, hub_id.to_string())
        .header(HEADER_HISTORY_ID, history_id.to_string());
    Ok((request, managed))
}

fn decode_object<'de, T: Deserialize<'de>>(bytes: &'de [u8]) -> serde_json::Result<T> {
    efferian_protocol::validate_strict_json(bytes)
        .map_err(|_| serde::de::Error::custom("invalid strict JSON"))?;
    let mut json = serde_json::Deserializer::from_slice(bytes);
    let dto = deserialize_object(&mut json)?;
    json.end()?;
    Ok(dto)
}

async fn rejection(response: reqwest::Response) -> Error {
    let status = response.status();
    let transient = Error::HubStatus(status.as_u16());
    // A definitive status wins even when the response body stalls or is cut off.
    match status {
        StatusCode::UNAUTHORIZED => return Error::Revoked,
        StatusCode::CONFLICT => return Error::Fatal("Hub identity or history changed (HTTP 409)"),
        StatusCode::UPGRADE_REQUIRED => {
            return Error::Fatal("incompatible Hub contract (HTTP 426)");
        }
        StatusCode::TOO_MANY_REQUESTS => return transient,
        _ if status.is_success() || status.is_informational() => {
            return Error::Fatal("unexpected Hub response status");
        }
        _ if !status.is_client_error() && status != StatusCode::SERVICE_UNAVAILABLE => {
            return transient;
        }
        _ => {}
    }
    if let Some(problem) = problem(response).await {
        if status == StatusCode::FORBIDDEN && problem.code == error_codes::MANAGED_BY_DISABLED {
            return Error::Revoked;
        }
        if !problem.retryable {
            if status.is_client_error() {
                return Error::Fatal("Hub permanently rejected the Node request");
            }
            if problem.code == error_codes::ADMISSION_CLOSED {
                return Error::Fatal("Hub admission is closed");
            }
        }
    }
    transient
}

async fn problem(response: reqwest::Response) -> Option<ProblemDetails> {
    let status = response.status();
    let problem_json = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case(PROBLEM_JSON_MEDIA_TYPE));
    if problem_json
        && let Ok(body) = read_response(response).await
        && efferian_protocol::validate_strict_json(&body).is_ok()
        && let Ok(problem) = serde_json::from_slice::<ProblemDetails>(&body)
        && problem.status == status.as_u16()
        && problem.problem_type.strip_prefix("urn:efferian:problem:") == Some(problem.code.as_str())
    {
        return Some(problem);
    }
    None
}

// An overloaded writer may also have exited after committing. Only a
// definitive rejection can abandon the intent and permit a new exchange.
fn exchange_refused(problem: &ProblemDetails) -> bool {
    use error_codes as code;
    matches!(
        (problem.status, problem.code.as_str()),
        (400, code::INVALID_INPUT)
            | (401, code::UNAUTHENTICATED)
            | (403, code::FORBIDDEN | code::MANAGED_BY_DISABLED)
            | (
                409,
                code::ENROLLMENT_TARGET_MISMATCH | code::NODE_NAME_IN_USE | code::QUOTA_EXCEEDED
            )
            | (503, code::STORAGE_PRESSURE | code::ADMISSION_CLOSED)
    )
}

fn header_has(headers: &HeaderMap, name: header::HeaderName, expected: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case(expected))
}

async fn timed<T>(future: impl Future<Output = Result<T, Error>>) -> Result<T, Error> {
    tokio::time::timeout(REQUEST_TIMEOUT, future)
        .await
        .map_err(|_| Error::HubConnection)?
}

fn endpoint(base: &Url, suffix: &str) -> Result<Url, Error> {
    let mut url = base.clone();
    url.path_segments_mut()
        .map_err(|_| Error::Invalid("invalid Hub base URL"))?
        .pop_if_empty()
        .push("v1")
        .extend(suffix.split('/'));
    Ok(url)
}

async fn read_response(mut response: reqwest::Response) -> Result<ZeroizingBytes, Error> {
    let declared = response.content_length();
    if declared.is_some_and(|size| size > RESPONSE_LIMIT as u64) {
        return Err(Error::Fatal("Hub response exceeds the byte limit"));
    }
    let cap_ceiling = declared.map_or(RESPONSE_LIMIT, |size| (size as usize).min(RESPONSE_LIMIT));
    let mut body = ZeroizingBytes::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| Error::HubConnection)? {
        if !body.append_capped(&chunk, cap_ceiling, RESPONSE_LIMIT) {
            return Err(Error::Fatal("Hub response exceeds the byte limit"));
        }
    }
    Ok(body)
}

fn bearer(token: &[u8]) -> Result<HeaderValue, Error> {
    let mut buffer = ZeroizingBytes::with_capacity(7 + token.len());
    buffer.extend_from_slice(b"Bearer ");
    buffer.extend_from_slice(token);
    let mut value =
        HeaderValue::from_bytes(&buffer).map_err(|_| Error::Invalid("invalid bearer token"))?;
    value.set_sensitive(true);
    Ok(value)
}

fn client(
    url: &Url,
    allow_http: bool,
    ca: Option<&Path>,
    local: Option<&Owner>,
) -> Result<reqwest::Client, Error> {
    let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = ca {
        const LIMIT: u64 = 1024 * 1024;
        let file = PrivateFs::open_regular_file_nonblocking(path).map_err(|error| match error {
            PlatformError::UnexpectedFileType { .. } => {
                Error::Invalid("CA certificate path must be a regular file")
            }
            other => Error::from(other),
        })?;
        let mut bytes = Vec::new();
        file.take(LIMIT + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > LIMIT {
            return Err(Error::Invalid("CA certificate file exceeds the byte limit"));
        }
        let boundaries = efferian_protocol::ca_certificate_count(&bytes)
            .map_err(|_| Error::Invalid("invalid or non-certificate section in CA PEM"))?;
        let mut count = 0;
        for section in <(SectionKind, Vec<u8>)>::pem_slice_iter(&bytes) {
            let (kind, der) = section.map_err(|_| Error::Invalid("invalid CA PEM"))?;
            if kind != SectionKind::Certificate {
                return Err(Error::Invalid("CA PEM contains a non-certificate section"));
            }
            roots
                .add(CertificateDer::from(der))
                .map_err(|_| Error::Invalid("invalid CA certificate"))?;
            count += 1;
        }
        if count != boundaries {
            return Err(Error::Invalid("invalid CA PEM boundaries"));
        }
        if count == 0 {
            return Err(Error::Invalid("empty CA PEM"));
        }
    }
    let mut tls =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|_| Error::Invalid("invalid TLS configuration"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let loopback_only =
        !allow_http && url.scheme() == "http" && url.host_str() == Some("localhost");
    let mut builder = reqwest::Client::builder()
        .http1_only()
        .use_preconfigured_tls(tls)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(Duration::from_secs(10));
    if let Some(owner) = local {
        let host = owner.endpoint.strip_prefix("http://").ok_or(CONFLICT)?;
        let mut headers = HeaderMap::new();
        headers.insert(
            header::HOST,
            HeaderValue::from_str(host).map_err(|_| CONFLICT)?,
        );
        builder = builder
            .unix_socket(owner.dir.root().join("hub.sock"))
            // Disable HTTP/1.1 keep-alive pooling on the managed Unix socket so
            // every Inspect, /v1/info, enrollment exchange, and bridge upgrade
            // dials the current hub.sock inode directly (never reusing an old FD
            // across retries or masking a closed listener during enroll drain).
            .pool_max_idle_per_host(0)
            .default_headers(headers);
    } else {
        builder = builder.dns_resolver(Arc::new(HubDns {
            loopback_only,
            slots: Arc::clone(hub_dns_lookup_slots()),
        }));
    }
    builder
        .build()
        .map_err(|_| Error::Invalid("could not configure the Hub connection"))
}

const MAX_CONCURRENT_HUB_DNS_LOOKUPS: usize = 8;

fn hub_dns_lookup_slots() -> &'static Arc<tokio::sync::Semaphore> {
    static SLOTS: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
    SLOTS.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_HUB_DNS_LOOKUPS)))
}

struct HubDns {
    loopback_only: bool,
    slots: Arc<tokio::sync::Semaphore>,
}

impl Resolve for HubDns {
    fn resolve(&self, name: Name) -> Resolving {
        let loopback_only = self.loopback_only;
        let slots = Arc::clone(&self.slots);
        Box::pin(async move {
            let permit = slots.try_acquire_owned().map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "DNS lookup concurrency limit reached",
                )
            })?;
            let host = name.as_str().to_owned();
            let (tx, rx) = tokio::sync::oneshot::channel();
            std::thread::Builder::new()
                .name("eff-dns".into())
                .spawn(move || {
                    let _permit = permit;
                    let result = std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), 0))
                        .map(|addrs| addrs.collect::<Vec<SocketAddr>>());
                    let _ = tx.send(result);
                })?;
            let addresses: Vec<SocketAddr> = rx
                .await
                .map_err(|_| std::io::Error::other("DNS resolution worker stopped"))??;
            if loopback_only
                && (addresses.is_empty()
                    || addresses
                        .iter()
                        .any(|address| !canonicalize_ip(address.ip()).is_loopback()))
            {
                return Err(std::io::Error::other(
                    "localhost did not resolve exclusively to loopback",
                )
                .into());
            }
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hub_dns_rejects_immediately_when_concurrency_slots_are_exhausted()
    -> Result<(), Box<dyn std::error::Error>> {
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let resolver = HubDns {
            loopback_only: true,
            slots: Arc::clone(&slots),
        };
        let held = slots.acquire_owned().await?;
        let name: Name = "localhost".parse()?;
        let err = resolver
            .resolve(name)
            .await
            .err()
            .ok_or("saturated Hub DNS slots must fail fast")?;
        let io_err = err
            .downcast_ref::<io::Error>()
            .ok_or("expected io::Error on Hub DNS saturation")?;
        assert_eq!(io_err.kind(), io::ErrorKind::WouldBlock);
        drop(held);
        let name: Name = "localhost".parse()?;
        assert!(resolver.resolve(name).await.is_ok());
        Ok(())
    }
}
