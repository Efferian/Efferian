mod http;
mod process;

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use efferian_platform::{FileLock, MonotonicClock, PrivateFs};
use efferian_protocol::{
    BridgeCodecError, ExecuteReqPayload, ExecuteResPayload, ExecutionId, OutputBudget,
    OutputLossReason, RequestKey, ResolvedAction, TerminalExecutionState, ValidationError,
    ZeroizingBytes, encode_execute_res_frame, error_codes,
};
use tokio::sync::{oneshot, watch};

use crate::{Error, config::Settings, now_ms};

pub(crate) struct Executor {
    settings: Settings,
    client: reqwest::Client,
    scripts: PathBuf,
    ssh: PathBuf,
    _ephemeral_lock: FileLock,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stop {
    Running,
    Cancel,
    Shutdown,
    Revoked,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExecutionIdentity {
    pub id: ExecutionId,
    pub key: RequestKey,
}

impl From<&ExecuteReqPayload> for ExecutionIdentity {
    fn from(request: &ExecuteReqPayload) -> Self {
        Self {
            id: request.execution_id,
            key: request.request_key,
        }
    }
}

pub(crate) struct Prepared {
    execution: ExecutionIdentity,
    operation: Operation,
    runtime: Duration,
    budget: OutputBudget,
}

enum Operation {
    Process(Box<process::PreparedProcess>),
    Http(reqwest::Client, Box<reqwest::Request>),
}

pub(crate) struct Completed {
    pub metadata: ExecuteResPayload,
    stdout: Option<ZeroizingBytes>,
    stderr: Option<ZeroizingBytes>,
}

impl Executor {
    pub fn new(mut settings: Settings, state_dir: &Path) -> Result<Self, Error> {
        let ephemeral = PrivateFs::ensure_private_dir(&settings.ephemeral_dir)?;
        if state_dir.starts_with(&ephemeral) {
            return Err(Error::Invalid(
                "Node ephemeral directory must not contain the state directory",
            ));
        }
        let ephemeral_lock = FileLock::acquire_exclusive(&ephemeral.join("node.lock"))?;
        let scripts = PrivateFs::ensure_private_dir(&ephemeral.join("scripts"))?;
        let ssh = PrivateFs::ensure_private_dir(&ephemeral.join("ssh"))?;
        settings
            .forbidden_roots
            .extend([state_dir.to_path_buf(), ephemeral]);
        // Validate both directories before touching the contents of either.
        PrivateFs::wipe_private_dir_contents(&scripts)?;
        PrivateFs::wipe_private_dir_contents(&ssh)?;
        let client = http::client(settings.egress.clone())?;
        Ok(Self {
            settings,
            client,
            scripts,
            ssh,
            _ephemeral_lock: ephemeral_lock,
        })
    }

    pub fn prepare(&self, request: ExecuteReqPayload) -> Result<Prepared, &'static str> {
        let execution = ExecutionIdentity::from(&request);
        let runtime = Duration::from_millis(request.runtime_ms);
        let budget = request.action.output_budget(request.max_output_bytes);
        let operation = match request.action {
            ResolvedAction::Http { .. } => Operation::Http(
                self.client.clone(),
                Box::new(http::request(&self.client, request)?),
            ),
            _ => Operation::Process(Box::new(process::prepare(self, request)?)),
        };
        Ok(Prepared {
            execution,
            operation,
            runtime,
            budget,
        })
    }

    pub fn validate(&self, request: &ExecuteReqPayload) -> Result<(), &'static str> {
        request
            .validate_resolved(self.settings.max_runtime_ms, &self.settings.egress)
            .map_err(|error| match error {
                ValidationError::Egress(_) => error_codes::NODE_EGRESS_DENIED,
                _ => error_codes::NODE_INVALID_REQUEST,
            })
    }

    pub fn roster(&self) -> &efferian_protocol::RosterSyncPayload {
        &self.settings.roster
    }
}

pub(super) struct RunContext {
    pub execution: ExecutionIdentity,
    pub runtime: Duration,
    pub budget: OutputBudget,
    pub stop: watch::Receiver<Stop>,
    pub control: watch::Receiver<Stop>,
    pub started: oneshot::Sender<()>,
}

impl Prepared {
    pub async fn run(
        self,
        stop: watch::Receiver<Stop>,
        control: watch::Receiver<Stop>,
        started: oneshot::Sender<()>,
    ) -> Completed {
        let ctx = RunContext {
            execution: self.execution,
            runtime: self.runtime,
            budget: self.budget,
            stop,
            control,
            started,
        };
        match self.operation {
            Operation::Process(process) => process::run(*process, ctx).await,
            Operation::Http(client, request) => http::run(client, *request, ctx).await,
        }
    }
}

impl Completed {
    pub fn new(
        execution: ExecutionIdentity,
        state: TerminalExecutionState,
        effect: bool,
        code: Option<&str>,
    ) -> Self {
        Self::from_metadata(ExecuteResPayload {
            execution_id: execution.id,
            request_key: execution.key,
            state,
            effect_may_have_occurred: effect,
            exit_code: None,
            http_status: None,
            error_code: code.map(str::to_owned),
            error_message: None,
            stdout_b64: None,
            stderr_b64: None,
            stdout_truncated: false,
            stderr_truncated: false,
            body_truncation_reason: None,
            truncated: false,
            loss_reason: None,
            finished_at_ms: now_ms(),
        })
    }

    pub fn from_metadata(metadata: ExecuteResPayload) -> Self {
        Self {
            metadata,
            stdout: None,
            stderr: None,
        }
    }

    pub fn failure(execution: ExecutionIdentity, code: &str, effect: bool) -> Self {
        Self::new(
            execution,
            TerminalExecutionState::Failed,
            effect,
            Some(code),
        )
    }

    fn stopped(execution: ExecutionIdentity, stop: Stop) -> Self {
        if stop == Stop::Cancel {
            Self::new(execution, TerminalExecutionState::Cancelled, true, None)
        } else {
            Self::new(
                execution,
                TerminalExecutionState::Unknown,
                true,
                Some(error_codes::NODE_SHUTTING_DOWN),
            )
        }
    }

    fn stopped_before_start(execution: ExecutionIdentity, stop: Stop) -> Self {
        if stop == Stop::Cancel {
            Self::new(execution, TerminalExecutionState::Cancelled, true, None)
        } else {
            Self::failure(execution, error_codes::NODE_SHUTTING_DOWN, false)
        }
    }

    fn timed_out(execution: ExecutionIdentity) -> Self {
        Self::new(
            execution,
            TerminalExecutionState::TimedOut,
            true,
            Some(error_codes::DEADLINE_EXCEEDED),
        )
    }

    pub fn output_size(&self) -> usize {
        self.stdout.as_ref().map_or(0, |b| b.len()) + self.stderr.as_ref().map_or(0, |b| b.len())
    }

    pub fn discard_output(&mut self) {
        self.stdout = None;
        self.stderr = None;
        self.metadata.truncated = true;
        self.metadata.loss_reason = Some(OutputLossReason::RamCap);
    }

    pub fn encode_frame(&self, epoch: u64) -> Result<ZeroizingBytes, BridgeCodecError> {
        encode_execute_res_frame(
            epoch,
            &self.metadata,
            self.stdout.as_ref().map(|bytes| bytes.as_ref()),
            self.stderr.as_ref().map(|bytes| bytes.as_ref()),
        )
    }

    fn capture(&mut self, stdout: Capture, stderr: Option<Capture>) {
        self.metadata.stdout_truncated = stdout.truncated();
        self.metadata.stderr_truncated = stderr.as_ref().is_some_and(Capture::truncated);
        self.metadata.truncated = self.metadata.stdout_truncated || self.metadata.stderr_truncated;
        self.stdout = compact(stdout.bytes);
        self.stderr = stderr.and_then(|stream| compact(stream.bytes));
    }
}

fn compact(bytes: ZeroizingBytes) -> Option<ZeroizingBytes> {
    if bytes.is_empty() {
        return None;
    }
    if bytes.capacity() == bytes.len() {
        return Some(bytes);
    }
    let mut exact = ZeroizingBytes::with_capacity(bytes.len());
    exact.extend_from_slice(&bytes);
    Some(exact)
}

struct Capture {
    bytes: ZeroizingBytes,
    limit: usize,
    overflow: bool,
    eof: bool,
}

impl Capture {
    fn new(limit: u32) -> Self {
        Self {
            bytes: ZeroizingBytes::new(),
            limit: limit as usize,
            overflow: false,
            eof: false,
        }
    }

    fn append(&mut self, bytes: &[u8]) {
        let read = (self.limit - self.bytes.len()).min(bytes.len());
        let _ = self
            .bytes
            .append_capped(&bytes[..read], self.limit, self.limit);
        self.overflow |= read < bytes.len();
    }

    fn truncated(&self) -> bool {
        self.overflow || !self.eof
    }
}

async fn stopped(stop: &mut watch::Receiver<Stop>, control: &mut watch::Receiver<Stop>) -> Stop {
    tokio::select! {
        biased;
        state = stop_reason(control) => state,
        state = stop_reason(stop) => state,
    }
}

async fn stop_reason(stop: &mut watch::Receiver<Stop>) -> Stop {
    stop.wait_for(|signal| *signal != Stop::Running)
        .await
        .map_or(Stop::Shutdown, |signal| *signal)
}

pub(crate) async fn deadline(start: efferian_platform::MonoInstant, runtime: Duration) {
    loop {
        let remaining = start
            .elapsed()
            .map_or(Duration::ZERO, |elapsed| runtime.saturating_sub(elapsed));
        if remaining.is_zero() {
            return;
        }
        tokio::time::sleep(remaining.min(Duration::from_millis(100))).await;
    }
}

#[cfg(test)]
impl Completed {
    pub(crate) fn with_fixture_stdout(id: ExecutionId, key: RequestKey, len: usize) -> Self {
        let mut result = Self::timed_out(ExecutionIdentity { id, key });
        result.metadata.exit_code = Some(42);
        if len > 0 {
            result.stdout = Some(ZeroizingBytes::from(vec![b'x'; len]));
        }
        result
    }
}

#[cfg(test)]
pub(crate) fn fixture_key(history_id: efferian_protocol::HistoryId) -> RequestKey {
    RequestKey {
        origin_history_id: history_id,
        caller_principal_id: efferian_protocol::PrincipalId::new_user(),
        request_id: efferian_protocol::RequestId::new(),
    }
}
