use std::{path::PathBuf, time::Duration};

use efferian_protocol::local::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    time::{sleep, timeout},
};

use super::{Instance, Result};

const IO: Duration = Duration::from_secs(2);
pub(super) const CONTROL: Duration = Duration::from_secs(14);
pub(super) const INSPECT_RETRY_ATTEMPTS: usize = 5;
pub(super) const INSPECT_RETRY_DELAY: Duration = Duration::from_millis(15);

impl Instance {
    pub(super) async fn inspect_once(
        &self,
        state: &Installation,
        service: Service,
    ) -> Result<ControlReply> {
        let reply = self.control(state, service, Control::Inspect).await?;
        if reply.phase != state.phase {
            return Err(Reason::Interrupted);
        }
        Ok(reply)
    }

    pub(super) async fn inspect(
        &self,
        state: &Installation,
        service: Service,
    ) -> Result<ControlReply> {
        let unavailable = unavailable_reason(service);
        if self.pin_live_lock(service)?.is_none() {
            return Err(unavailable);
        }
        for attempt in 0..INSPECT_RETRY_ATTEMPTS {
            match self.inspect_once(state, service).await {
                Ok(reply) => {
                    if self.sidecar_free(service)? {
                        return Err(unavailable);
                    }
                    return Ok(reply);
                }
                Err(reason) if reason == unavailable => {
                    if self.sidecar_free(service)? {
                        return Err(unavailable);
                    }
                    if attempt + 1 < INSPECT_RETRY_ATTEMPTS {
                        sleep(INSPECT_RETRY_DELAY).await;
                    }
                }
                Err(reason) => {
                    if reason != Reason::IdentityConflict {
                        self.recheck_lock_conflict(service)?;
                    }
                    return Err(reason);
                }
            }
        }
        Err(unavailable)
    }

    pub(super) async fn control_raw(
        &self,
        state: &Installation,
        service: Service,
        command: Control,
    ) -> Result<ControlReply> {
        let limit = if command == Control::Inspect {
            IO
        } else {
            CONTROL
        };
        self.control_raw_within(state, service, command, limit)
            .await
    }

    pub(super) async fn control_raw_within(
        &self,
        state: &Installation,
        service: Service,
        command: Control,
        limit: Duration,
    ) -> Result<ControlReply> {
        let identity = state
            .identity(service)
            .map_err(|_| Reason::IdentityConflict)?;
        let request = ControlRequest { identity, command };
        let path = self.verify_socket(service)?;
        let send = async {
            match service {
                Service::Hub => hub_request(path, &state.endpoint, request).await,
                Service::Node => node_request(path, request).await,
            }
        };
        let body = timeout(limit, send).await.map_err(|_| Reason::Timeout)??;
        let reply = ControlReply::decode(&body).map_err(|_| Reason::VerificationFailed)?;
        if reply.identity != identity || reply.endpoint != state.endpoint {
            return Err(Reason::IdentityConflict);
        }
        Ok(reply)
    }

    async fn control(
        &self,
        state: &Installation,
        service: Service,
        command: Control,
    ) -> Result<ControlReply> {
        let reply = self.control_raw(state, service, command).await?;
        if let Some(reason) = reply.error {
            return Err(reason);
        }
        Ok(reply)
    }
}

fn unavailable_reason(service: Service) -> Reason {
    match service {
        Service::Hub => Reason::Unavailable,
        Service::Node => Reason::NodeUnavailable,
    }
}

async fn hub_request(socket: PathBuf, endpoint: &str, request: ControlRequest) -> Result<Vec<u8>> {
    // No implicit credentials, proxy, fallback, connection reuse or retries.
    let client = reqwest::Client::builder()
        .unix_socket(socket)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(IO)
        .http1_only()
        .build()
        .map_err(|_| Reason::Unavailable)?;
    let address = endpoint
        .strip_prefix("http://")
        .ok_or(Reason::IdentityConflict)?;
    let path = request.command.path().ok_or(Reason::IdentityConflict)?;
    let mut response = client
        .post(format!("{endpoint}{path}"))
        .header(reqwest::header::HOST, address)
        .json(&request)
        .send()
        .await
        .map_err(|_| Reason::Unavailable)?;
    match response.status().as_u16() {
        200 => {}
        408 | 504 => return Err(Reason::Timeout),
        409 => return Err(Reason::IdentityConflict),
        503 => return Err(Reason::Unavailable),
        _ => return Err(Reason::VerificationFailed),
    }
    if response
        .content_length()
        .is_some_and(|n| n > CONTROL_LIMIT as u64)
    {
        return Err(Reason::VerificationFailed);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| Reason::VerificationFailed)?
    {
        if chunk.len() > CONTROL_LIMIT - bytes.len() {
            return Err(Reason::VerificationFailed);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

async fn node_request(socket: PathBuf, request: ControlRequest) -> Result<Vec<u8>> {
    let mut request = serde_json::to_vec(&request).map_err(|_| Reason::VerificationFailed)?;
    request.push(b'\n');
    let stream = timeout(IO, async {
        let mut stream = UnixStream::connect(socket).await?;
        stream.write_all(&request).await?;
        stream.shutdown().await?;
        Ok::<_, std::io::Error>(stream)
    })
    .await
    .map_err(|_| Reason::Timeout)?
    .map_err(|_| Reason::NodeUnavailable)?;
    let mut bytes = Vec::new();
    stream
        .take(CONTROL_LIMIT as u64 + 2)
        .read_to_end(&mut bytes)
        .await
        .map_err(|_| Reason::NodeUnavailable)?;
    if bytes.is_empty() {
        return Err(Reason::NodeUnavailable);
    }
    if bytes.len() > CONTROL_LIMIT + 1 || bytes.pop() != Some(b'\n') || bytes.contains(&b'\n') {
        return Err(Reason::VerificationFailed);
    }
    Ok(bytes)
}
