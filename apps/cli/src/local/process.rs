//! Launch only a sibling binary and observe it through the service protocol.
//! A stored launch intent fences late children. A PID is never an identity.
use std::{
    io::Write,
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

use efferian_client::MintEnrollment;
use efferian_platform::{PrivateFs, prepare_service_child, safe_path};
use efferian_protocol::local::*;
use tokio::time::{Instant, sleep, timeout_at};

use super::{
    Instance, Output, Result, WAIT, check_address, map_client_error, same_enrollment, same_hub,
};

pub(super) struct Deadline {
    end: Instant,
    delay: Duration,
}

impl Deadline {
    pub fn new() -> Self {
        Self {
            end: Instant::now() + WAIT,
            delay: Duration::from_millis(10),
        }
    }
    #[cfg(test)]
    pub fn with_timeout(limit: Duration) -> Self {
        Self {
            end: Instant::now() + limit,
            delay: Duration::from_millis(10),
        }
    }
    pub fn remaining(&self) -> Option<Duration> {
        self.end
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
    }
    pub async fn run<T>(&self, work: impl std::future::Future<Output = T>) -> Result<T> {
        if self.remaining().is_none() {
            return Err(Reason::Timeout);
        }
        timeout_at(self.end, work)
            .await
            .map_err(|_| Reason::Timeout)
    }
    pub async fn pause(&mut self) -> Result<()> {
        timeout_at(self.end, sleep(self.delay))
            .await
            .map_err(|_| Reason::Timeout)?;
        self.delay = (self.delay * 2).min(Duration::from_millis(250));
        Ok(())
    }
}

fn verify_binary_at(path: &Path) -> Result<PathBuf> {
    if !PrivateFs::is_executable_file(path) {
        return Err(Reason::Unavailable);
    }
    Ok(path.to_path_buf())
}

pub(super) fn verify_binary(service: Service) -> Result<PathBuf> {
    let binary = match service {
        Service::Hub => "efferian-hub",
        Service::Node => "efferian-node",
    };
    let exe = std::env::current_exe()
        .and_then(|path| path.canonicalize())
        .map_err(|_| Reason::Unavailable)?;
    verify_binary_at(&exe.with_file_name(binary))
}

fn command(state: &Installation, service: Service, verb: &str) -> Result<Command> {
    let (dir, launch) = match service {
        Service::Hub => ("hub", state.hub_launch_id),
        Service::Node => (
            "node",
            state
                .node
                .as_ref()
                .ok_or(Reason::NodeUnavailable)?
                .launch_id,
        ),
    };
    let path = verify_binary(service)?;
    let mut command = Command::new(path);
    command
        .arg(verb)
        .arg("--state-dir")
        .arg(state.root.join(dir))
        .arg("--local-root")
        .arg(&state.root)
        .arg("--launch-id")
        .arg(launch.to_string())
        .env_clear()
        .env("PATH", safe_path())
        .current_dir(&state.root)
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    prepare_service_child(&mut command).map_err(|_| Reason::Unavailable)?;
    Ok(command)
}

async fn wait(child: &mut Child, deadline: &mut Deadline) -> Result<()> {
    loop {
        if let Some(exit) = child.try_wait().map_err(|_| Reason::Unavailable)? {
            return if exit.success() {
                Ok(())
            } else {
                Err(Reason::Unavailable)
            };
        }
        deadline.pause().await?;
    }
}

impl Instance {
    pub(super) async fn initialize(&self, expected: &Installation) -> Result<Installation> {
        let result = self.initialize_inner(expected).await;
        self.finalize_pinned_locks(result)
    }

    async fn initialize_inner(&self, expected: &Installation) -> Result<Installation> {
        let mut deadline = Deadline::new();
        let check = |expected: &Installation| -> Result<Installation> {
            let current = self.state()?;
            if !same_enrollment(expected, &current) {
                return Err(Reason::IdentityConflict);
            }
            Ok(current)
        };
        let lock = loop {
            if let Some(lock) = self.sidecar(Service::Hub)? {
                break lock;
            }
            self.pin_live_lock(Service::Hub)?;
            check(expected)?;
            if let Err(error) = deadline.pause().await {
                check(expected)?;
                return Err(error);
            }
        };
        let current = check(expected)?;
        if current.phase != Phase::Initializing {
            return Ok(current);
        }
        check_address(current.port().map_err(|_| Reason::IdentityConflict)?)?;
        verify_binary(Service::Hub)?;
        if Instant::now() >= deadline.end {
            check(expected)?;
            return Err(Reason::Timeout);
        }
        let state = self.change(&current, |s| s.hub_launch_id = LocalId::new())?;
        drop(lock);
        let mut cmd = command(&state, Service::Hub, "init")?;
        cmd.arg("--admin-token-out")
            .arg(state.root.join("owner.token"));
        if Instant::now() >= deadline.end {
            check(&state)?;
            return Err(Reason::Timeout);
        }
        let mut helper = cmd.spawn().map_err(|_| Reason::Unavailable)?;
        let waited = wait(&mut helper, &mut deadline).await;
        let current = check(&state)?;
        let map_wait = |e| {
            if e == Reason::Timeout {
                e
            } else {
                Reason::IncompleteInit
            }
        };
        match self.pin_live_lock(Service::Hub) {
            Ok(_) => {}
            Err(Reason::IdentityConflict) => return Err(Reason::IdentityConflict),
            Err(error) => {
                waited.map_err(map_wait)?;
                return Err(error);
            }
        }
        waited.map_err(map_wait)?;
        if current.phase != Phase::Open {
            return Err(Reason::IncompleteInit);
        }
        Ok(current)
    }

    /// Enrolling is the only point before registration where a lost parent
    /// can safely abandon the intent. Exchanging waits until either the active
    /// Node registers Enrolled or releases node.lock, and rotates node.launch_id
    /// once node.lock is free to fence any late Node child.
    pub(super) async fn settle_enrollment(
        &self,
        expected: &Installation,
        deadline: Deadline,
    ) -> Result<Installation> {
        let result = self.settle_enrollment_inner(expected, deadline).await;
        self.finalize_pinned_locks(result)
    }

    async fn settle_enrollment_inner(
        &self,
        expected: &Installation,
        mut deadline: Deadline,
    ) -> Result<Installation> {
        let mut observed = expected.clone();
        let check_state = |observed: &mut Installation| -> Result<Installation> {
            let state = self.state()?;
            if !same_enrollment(observed, &state) {
                return Err(Reason::IdentityConflict);
            }
            *observed = state.clone();
            Ok(state)
        };
        loop {
            let state = check_state(&mut observed)?;
            let settling = state.node.as_ref().is_some_and(|n| {
                matches!(
                    n.registration,
                    Registration::Enrolling | Registration::Exchanging
                )
            });
            if !settling {
                return Ok(state);
            }
            if let Some(_lock) = self.sidecar(Service::Node)? {
                let state = check_state(&mut observed)?;
                return match state.node.as_ref().map(|n| n.registration) {
                    Some(Registration::Enrolling) => self.change(&state, |s| s.node = None),
                    Some(Registration::Exchanging) => self.change(&state, |s| {
                        if let Some(n) = &mut s.node {
                            n.launch_id = LocalId::new();
                        }
                    }),
                    _ => Ok(state),
                };
            }
            self.pin_live_lock(Service::Node)?;
            if let Err(error) = deadline.pause().await {
                check_state(&mut observed)?;
                return Err(error);
            }
        }
    }

    pub(super) async fn add_node(
        &self,
        expected: &Installation,
        work_root: PathBuf,
        output: Output,
    ) -> Result<Installation> {
        let result = self.add_node_inner(expected, work_root, output).await;
        self.finalize_pinned_locks(result)
    }

    async fn add_node_inner(
        &self,
        expected: &Installation,
        work_root: PathBuf,
        output: Output,
    ) -> Result<Installation> {
        verify_binary(Service::Node)?;
        let lock = self
            .sidecar(Service::Node)?
            .ok_or(Reason::IdentityConflict)?;
        let state = self.state_for(expected)?;
        if state.node.is_some() || state.phase != Phase::Open {
            return Err(Reason::IdentityConflict);
        }
        self.pin_live_lock(Service::Hub)?;
        let launch_id = LocalId::new();
        let state = self.change(&state, |s| {
            s.node = Some(LocalNode {
                work_root,
                launch_id,
                registration: Registration::Enrolling,
            })
        })?;
        drop(lock);
        let mut deadline = Deadline::new();
        let error = match timeout_at(deadline.end, self.enroll(&state, output, &mut deadline)).await
        {
            Ok(Ok(())) => {
                let current = self.state()?;
                if !same_enrollment(&state, &current) || current.node_id().is_none() {
                    return Err(Reason::IdentityConflict);
                }
                return Ok(current);
            }
            Ok(Err(error)) => error,
            Err(_) => Reason::Timeout,
        };
        // Recheck Hub's pinned lock before settle_enrollment can mutate
        // local.json so a compromised Hub sidecar fails closed immediately.
        self.recheck_lock_conflict(Service::Hub)?;
        // A lost response still needs a final observation, within the same
        // enrollment budget. A later up can reconcile a late helper.
        self.finish_add_node_error(&state, error, deadline).await
    }

    pub(super) async fn finish_add_node_error(
        &self,
        state: &Installation,
        error: Reason,
        deadline: Deadline,
    ) -> Result<Installation> {
        let result = self
            .finish_add_node_error_inner(state, error, deadline)
            .await;
        self.finalize_pinned_locks(result)
    }

    async fn finish_add_node_error_inner(
        &self,
        state: &Installation,
        error: Reason,
        deadline: Deadline,
    ) -> Result<Installation> {
        let end = deadline.end;
        let current = match self.settle_enrollment(state, deadline).await {
            Ok(current) => current,
            Err(_) if error == Reason::IdentityConflict => return Err(Reason::IdentityConflict),
            Err(settle_error) => return Err(settle_error),
        };
        if error == Reason::IdentityConflict {
            return Err(Reason::IdentityConflict);
        }
        if Instant::now() >= end {
            return Err(Reason::Timeout);
        }
        if current.node_id().is_some() {
            return Ok(current);
        }
        if current.node.is_some() {
            return Err(Reason::EnrollmentUncertain);
        }
        Err(error)
    }

    async fn enroll(
        &self,
        state: &Installation,
        output: Output,
        deadline: &mut Deadline,
    ) -> Result<()> {
        let hub = state.hub.ok_or(Reason::IdentityConflict)?;
        let runtime = self.runtime(state, output).await?;
        // An orchestrator can also mint tickets, but its Nodes have a
        // manager and cannot participate in this installation's shutdown.
        runtime
            .client
            .admin_status()
            .await
            .map_err(|error| map_client_error(&error, Reason::Unavailable))?;
        verify_binary(Service::Node)?;
        if Instant::now() >= deadline.end {
            self.state_for(state)?;
            return Err(Reason::Timeout);
        }
        let issued = runtime
            .client
            .mint_enrollment(&MintEnrollment {
                target_node_name: "local".into(),
                tags: Some(vec!["local".into()]),
                ttl_ms: Some(900_000),
            })
            .await
            .map_err(|error| map_client_error(&error, Reason::Unavailable))?;
        let mut cmd = command(state, Service::Node, "enroll")?;
        cmd.arg("--hub")
            .arg(&state.endpoint)
            .arg("--hub-id")
            .arg(hub.hub_id.to_string())
            .arg("--history-id")
            .arg(hub.history_id.to_string())
            .arg("--token-stdin")
            .stdin(Stdio::piped());
        if Instant::now() >= deadline.end {
            self.state_for(state)?;
            return Err(Reason::Timeout);
        }
        let mut helper = cmd.spawn().map_err(|_| Reason::Unavailable)?;
        // A single, bounded credential fits in a fresh pipe. Close it before
        // waiting so the helper sees EOF even if the coordinator survives.
        let write_result = helper
            .stdin
            .take()
            .ok_or(Reason::Unavailable)?
            .write_all(issued.enrollment_token.expose_secret().as_bytes());
        drop(issued);
        if write_result.is_err() {
            let _ = helper.try_wait();
            return Err(Reason::Unavailable);
        }
        wait(&mut helper, deadline).await
    }

    /// A missing Hub may be started only by up. Interrupted shutdown always
    /// boots with admission closed, even if its old Hub never saw freeze.
    pub(super) async fn ensure_hub(&self, initial: &Installation) -> Result<Installation> {
        let result = self.ensure_hub_inner(initial).await;
        self.finalize_pinned_locks(result)
    }

    async fn ensure_hub_inner(&self, initial: &Installation) -> Result<Installation> {
        let mut deadline = Deadline::new();
        let mut child = None;
        let mut expected = initial.clone();
        let port = expected.port().map_err(|_| Reason::IdentityConflict)?;
        let initially_exiting = matches!(
            expected.phase,
            Phase::StoppingHub { .. } | Phase::Stopped { .. }
        );
        loop {
            if exited(&mut child)? {
                self.state_for(&expected)?;
                self.pin_live_lock(Service::Hub)?;
                check_address(port)?;
                return Err(Reason::IdentityConflict);
            }
            if Instant::now() >= deadline.end {
                self.state_for(&expected)?;
                return Err(Reason::Timeout);
            }
            if child.is_none()
                && let Some(lock) = self.sidecar(Service::Hub)?
            {
                let current = self.state_for(&expected)?;
                if !initially_exiting
                    && matches!(
                        current.phase,
                        Phase::StoppingHub { .. } | Phase::Stopped { .. }
                    )
                {
                    return Ok(current);
                }
                check_address(current.port().map_err(|_| Reason::IdentityConflict)?)?;
                let recovering = current.phase != Phase::Open;
                // Always verify Node's sidecar and socket availability before
                // launching Hub so an occupied node.sock/.n.sock fails fast
                // without leaving Hub running with open admission.
                let node_lock = self.sidecar(Service::Node)?;
                if current.node.is_none() && node_lock.is_none() {
                    return Err(Reason::IdentityConflict);
                }
                if node_lock.is_none() {
                    self.pin_live_lock(Service::Node)?;
                }
                let lock = if recovering && node_lock.is_none() {
                    if matches!(
                        current.phase,
                        Phase::StoppingNode { .. } | Phase::NodeStopped { .. }
                    ) {
                        drop(lock);
                        self.released(&current, Service::Node, &mut deadline)
                            .await?;
                        continue;
                    }
                    if !matches!(
                        current.phase,
                        Phase::Checking { .. } | Phase::Frozen { .. } | Phase::Reopening { .. }
                    ) {
                        return Err(Reason::IdentityConflict);
                    }
                    // Release hub.lock before async Inspect: confirm Node
                    // ownership and only probe `.n.sock` once a live Node
                    // answers Inspect so a detached Node mid-`bind_socket`
                    // never triggers a false conflict. When Node is not yet
                    // serving (or stopped mid-transition in Frozen), re-acquire
                    // hub.lock and boot Hub with closed admission; CompleteReopen
                    // re-verifies `.n.sock` once Node reaches Ready.
                    drop(lock);
                    match timeout_at(deadline.end, self.inspect(&current, Service::Node)).await {
                        Ok(Ok(_)) => {
                            if self.pin_live_lock(Service::Node)?.is_some() {
                                self.dir
                                    .check_staging_socket_available("node.sock")
                                    .map_err(|err| super::classify_platform(&err))?;
                            }
                        }
                        Ok(Err(
                            Reason::Unavailable
                            | Reason::NodeUnavailable
                            | Reason::Interrupted
                            | Reason::Timeout,
                        )) => {}
                        Ok(Err(reason)) => return Err(reason),
                        Err(_) => {
                            self.state_for(&expected)?;
                            return Err(Reason::Timeout);
                        }
                    }
                    let Some(lock) = self.sidecar(Service::Hub)? else {
                        continue;
                    };
                    let node_live = self.pin_live_lock(Service::Node)?.is_some();
                    if self.state_for(&expected)? != current || !node_live {
                        drop(lock);
                        if let Err(error) = deadline.pause().await {
                            self.state_for(&expected)?;
                            return Err(error);
                        }
                        continue;
                    }
                    lock
                } else if !recovering && node_lock.is_none() {
                    // node.lock is held in Phase::Open: release hub.lock before
                    // async socket I/O and confirm the holder is our managed
                    // Node via Inspect before starting Hub with open admission.
                    drop(lock);
                    if current.node_id().is_some() {
                        match timeout_at(deadline.end, self.inspect(&current, Service::Node)).await
                        {
                            Ok(Ok(_)) => {
                                if self.pin_live_lock(Service::Node)?.is_none() {
                                    if let Err(error) = deadline.pause().await {
                                        self.state_for(&expected)?;
                                        return Err(error);
                                    }
                                    continue;
                                }
                                self.dir
                                    .check_staging_socket_available("node.sock")
                                    .map_err(|err| super::classify_platform(&err))?;
                                let Some(lock) = self.sidecar(Service::Hub)? else {
                                    continue;
                                };
                                let node_live = self.pin_live_lock(Service::Node)?.is_some();
                                if self.state_for(&expected)? != current || !node_live {
                                    drop(lock);
                                    if let Err(error) = deadline.pause().await {
                                        self.state_for(&expected)?;
                                        return Err(error);
                                    }
                                    continue;
                                }
                                lock
                            }
                            Ok(Err(
                                Reason::Unavailable
                                | Reason::NodeUnavailable
                                | Reason::Interrupted
                                | Reason::Timeout,
                            )) => {
                                if let Err(error) = deadline.pause().await {
                                    self.state_for(&expected)?;
                                    return Err(error);
                                }
                                continue;
                            }
                            Ok(Err(reason)) => return Err(reason),
                            Err(_) => {
                                self.state_for(&expected)?;
                                return Err(Reason::Timeout);
                            }
                        }
                    } else {
                        if let Err(error) = deadline.pause().await {
                            self.state_for(&expected)?;
                            return Err(error);
                        }
                        continue;
                    }
                } else {
                    lock
                };
                verify_binary(Service::Hub)?;
                if Instant::now() >= deadline.end {
                    self.state_for(&expected)?;
                    return Err(Reason::Timeout);
                }
                let state = match self.change(&current, |s| {
                    s.hub_launch_id = LocalId::new();
                    if recovering {
                        s.phase = Phase::Reopening {
                            attempt_id: LocalId::new(),
                        };
                        if let Some(node) = s.node.as_mut()
                            && node_lock.is_some()
                        {
                            node.launch_id = LocalId::new();
                        }
                    }
                }) {
                    Ok(state) => state,
                    Err(Reason::Interrupted) => {
                        drop(node_lock);
                        drop(lock);
                        let latest = self.state_for(&expected)?;
                        if matches!(
                            latest.phase,
                            Phase::StoppingNode { .. } | Phase::NodeStopped { .. }
                        ) {
                            self.released(&latest, Service::Node, &mut deadline).await?;
                            continue;
                        }
                        if !initially_exiting
                            && matches!(
                                latest.phase,
                                Phase::StoppingHub { .. } | Phase::Stopped { .. }
                            )
                        {
                            return Ok(latest);
                        }
                        return Err(Reason::Interrupted);
                    }
                    Err(error) => return Err(error),
                };
                drop(node_lock);
                drop(lock);
                expected = state.clone();
                let mut cmd = command(&state, Service::Hub, "serve")?;
                cmd.arg("--listen").arg(format!(
                    "127.0.0.1:{}",
                    state.port().map_err(|_| Reason::IdentityConflict)?
                ));
                if Instant::now() >= deadline.end {
                    self.state_for(&expected)?;
                    return Err(Reason::Timeout);
                }
                child = Some(cmd.spawn().map_err(|_| Reason::Unavailable)?);
            }
            let state = self.state_for(&expected)?;
            let inspect = timeout_at(deadline.end, self.inspect(&state, Service::Hub)).await;
            let inspect_conflict = matches!(inspect, Ok(Err(Reason::IdentityConflict)));
            let latest = self.state_for_after(&expected, inspect_conflict)?;
            if inspect_conflict {
                return Err(Reason::IdentityConflict);
            }
            // A previously accepted Finish can close the listener during
            // discovery. Let restore wait for this specific launch to exit.
            if child.is_none()
                && !initially_exiting
                && matches!(
                    latest.phase,
                    Phase::StoppingHub { .. } | Phase::Stopped { .. }
                )
            {
                return Ok(latest);
            }
            match inspect {
                Ok(Ok(reply)) if reply.ready => return Ok(latest),
                Ok(Err(Reason::Unavailable | Reason::Interrupted | Reason::Timeout)) => {}
                Ok(Err(reason)) => return Err(reason),
                Ok(Ok(_)) => return Err(Reason::Unavailable),
                Err(_) => return Err(Reason::Timeout),
            }
            if let Err(error) = deadline.pause().await {
                self.state_for(&expected)?;
                return Err(error);
            }
        }
    }

    pub(super) async fn ensure_node(&self, expected: &Installation) -> Result<Installation> {
        let result = self.ensure_node_inner(expected).await;
        self.finalize_pinned_locks(result)
    }

    async fn ensure_node_inner(&self, expected: &Installation) -> Result<Installation> {
        let mut deadline = Deadline::new();
        let mut child = None;
        let mut expected = expected.clone();
        let check_state = |expected: &mut Installation| -> Result<Installation> {
            let state = self.state()?;
            let ok = if expected
                .node
                .as_ref()
                .is_some_and(|node| node.registration == Registration::Exchanging)
            {
                same_enrollment(expected, &state)
                    && state
                        .node
                        .as_ref()
                        .is_some_and(|node| node.registration != Registration::Enrolling)
            } else {
                same_hub(expected, &state)
            };
            if !ok {
                return Err(Reason::IdentityConflict);
            }
            if expected.node_id().is_none() && state.node_id().is_some() {
                *expected = state.clone();
            }
            Ok(state)
        };
        loop {
            let state = check_state(&mut expected)?;
            let Some(node) = &state.node else {
                return Ok(state);
            };
            if !matches!(state.phase, Phase::Open | Phase::Reopening { .. }) {
                return Err(Reason::Interrupted);
            }
            if exited(&mut child)? {
                let latest = check_state(&mut expected)?;
                self.pin_live_lock(Service::Node)?;
                self.recheck_lock_conflict(Service::Hub)?;
                let exchanging = latest
                    .node
                    .as_ref()
                    .is_some_and(|n| n.registration == Registration::Exchanging);
                return Err(if exchanging {
                    Reason::EnrollmentUncertain
                } else {
                    Reason::NodeUnavailable
                });
            }
            if child.is_none()
                && let Some(lock) = self.sidecar(Service::Node)?
            {
                if node.registration == Registration::Enrolling {
                    return Err(Reason::Interrupted);
                }
                self.pin_live_lock(Service::Hub)?;
                verify_binary(Service::Node)?;
                if Instant::now() >= deadline.end {
                    check_state(&mut expected)?;
                    return Err(Reason::Timeout);
                }
                let next = self.change(&state, |s| {
                    if let Some(n) = &mut s.node {
                        n.launch_id = LocalId::new()
                    }
                })?;
                drop(lock);
                expected = next.clone();
                let mut cmd = command(&next, Service::Node, "serve")?;
                if Instant::now() >= deadline.end {
                    check_state(&mut expected)?;
                    return Err(Reason::Timeout);
                }
                child = Some(cmd.spawn().map_err(|_| Reason::Unavailable)?);
            } else {
                self.pin_live_lock(Service::Node)?;
                if state.node_id().is_some() {
                    // SyncComplete can still be in the socket when the Node
                    // reports Ready. Wait for the Hub to publish that same epoch.
                    let ready = timeout_at(deadline.end, self.ready_epoch_with(&state, true)).await;
                    let latest = super::resolve_post_rpc_state(
                        check_state(&mut expected),
                        matches!(ready, Ok(Err(Reason::IdentityConflict))),
                    )?;
                    match ready {
                        Ok(Ok(_)) => return Ok(latest),
                        Ok(Err(Reason::Unavailable)) if self.sidecar_free(Service::Hub)? => {
                            return Err(Reason::Unavailable);
                        }
                        Ok(Err(
                            Reason::NodeUnavailable
                            | Reason::Unavailable
                            | Reason::Interrupted
                            | Reason::Timeout,
                        )) => {}
                        Ok(Err(error)) => return Err(error),
                        Err(_) => return Err(Reason::Timeout),
                    }
                }
            }
            if let Err(error) = deadline.pause().await {
                check_state(&mut expected)?;
                return Err(error);
            }
        }
    }

    pub(super) async fn ready_epoch(
        &self,
        state: &Installation,
    ) -> Result<Option<(u64, NodePins)>> {
        let result = self.ready_epoch_inner(state).await;
        self.finalize_pinned_locks(result)
    }

    async fn ready_epoch_inner(&self, state: &Installation) -> Result<Option<(u64, NodePins)>> {
        let deadline = Deadline::new();
        for attempt in 0..super::control::INSPECT_RETRY_ATTEMPTS {
            let outcome = deadline.run(self.ready_epoch_with(state, false)).await?;
            match outcome {
                Err(Reason::NodeUnavailable)
                    if attempt + 1 < super::control::INSPECT_RETRY_ATTEMPTS
                        && self.pin_live_lock(Service::Node)?.is_some() =>
                {
                    deadline
                        .run(tokio::time::sleep(super::control::INSPECT_RETRY_DELAY))
                        .await?;
                }
                outcome => return outcome,
            }
        }
        Err(Reason::NodeUnavailable)
    }

    pub(super) async fn ready_epoch_with(
        &self,
        state: &Installation,
        allow_startup_rotation: bool,
    ) -> Result<Option<(u64, NodePins)>> {
        let hub = self.inspect(state, Service::Hub).await?;
        let expected = match state.phase {
            Phase::Open => Admission::Open,
            Phase::Reopening { .. } => Admission::Closed,
            _ => return Err(Reason::Interrupted),
        };
        if !hub.ready || hub.admission != expected {
            return Err(Reason::Unavailable);
        }
        let Some(node_state) = &state.node else {
            return Ok(None);
        };
        let node_launch_id = node_state.launch_id;
        let socket_pin = self.node_socket_pin(node_launch_id);
        let mut confirmed_socket = match socket_pin {
            super::SocketPin::Confirmed(sock) => Some(sock),
            _ => None,
        };
        let observed_socket = match socket_pin {
            super::SocketPin::Observed(sock) => Some(sock),
            _ => None,
        };
        let socket_seen = socket_pin != super::SocketPin::Unseen;
        let Some(pre_lock) = self.pin_live_lock(Service::Node)? else {
            return Err(Reason::NodeUnavailable);
        };
        let (_, pre_socket) = self
            .dir
            .verify_socket_with_inode("node.sock")
            .map_err(|err| match err {
                efferian_platform::PlatformError::Io { source, .. }
                    if source.kind() == std::io::ErrorKind::NotFound =>
                {
                    if socket_seen {
                        Reason::IdentityConflict
                    } else {
                        Reason::NodeUnavailable
                    }
                }
                ref err => super::classify_platform(err),
            })?;
        if confirmed_socket.is_some_and(|sock| sock != pre_socket) {
            return Err(Reason::IdentityConflict);
        }
        if let Some(prev_observed) = observed_socket
            && prev_observed != pre_socket
        {
            if !allow_startup_rotation {
                return Err(Reason::IdentityConflict);
            }
            // One atomic startup rotation S_old -> S_new completed between
            // polls; promote directly to Confirmed(S_new) so no second
            // rotation or staging socket is accepted for this launch_id.
            self.record_node_socket(node_launch_id, super::SocketPin::Confirmed(pre_socket))?;
            confirmed_socket = Some(pre_socket);
        } else {
            self.record_node_socket(node_launch_id, super::SocketPin::Observed(pre_socket))?;
        }
        // Perform a single Node Inspect attempt so inner retries cannot hide
        // intermediate socket disappearance or multi-step rotations.
        let inspected = self.inspect_once(state, Service::Node).await;
        if let Err(Reason::IdentityConflict) = inspected {
            return Err(Reason::IdentityConflict);
        }
        match self.pin_live_lock(Service::Node) {
            Ok(Some(_)) => {}
            Ok(None) => {
                return Err(match inspected {
                    Err(reason) => reason,
                    Ok(_) => Reason::NodeUnavailable,
                });
            }
            Err(Reason::IdentityConflict) => return Err(Reason::IdentityConflict),
            Err(reason) => {
                return Err(match inspected {
                    Err(other) => other,
                    Ok(_) => reason,
                });
            }
        }
        let (_, post_socket) = match self.dir.verify_socket_with_inode("node.sock") {
            Ok(verified) => verified,
            Err(efferian_platform::PlatformError::Io { ref source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                return Err(Reason::IdentityConflict);
            }
            Err(ref err) => {
                let reason = super::classify_platform(err);
                if reason == Reason::IdentityConflict {
                    return Err(reason);
                }
                return Err(match inspected {
                    Err(other) => other,
                    Ok(_) => reason,
                });
            }
        };
        if post_socket != pre_socket {
            if confirmed_socket.is_none()
                && allow_startup_rotation
                && matches!(
                    inspected,
                    Ok(_) | Err(Reason::NodeUnavailable | Reason::Interrupted | Reason::Timeout)
                )
            {
                // During a benign Node restart over a stale node.sock, the new
                // Node acquires node.lock before bind_socket() atomically
                // renames .n.sock -> node.sock. Pin post_socket before checking
                // .n.sock so a transient staging-probe error never re-opens the
                // single startup rotation window.
                self.record_node_socket(node_launch_id, super::SocketPin::Confirmed(post_socket))?;
                if let Err(ref err) = self.dir.check_staging_socket_available("node.sock") {
                    let reason = super::classify_platform(err);
                    if reason == Reason::IdentityConflict {
                        return Err(reason);
                    }
                    return Err(match inspected {
                        Err(other) => other,
                        Ok(_) => reason,
                    });
                }
                return Err(Reason::NodeUnavailable);
            }
            return Err(Reason::IdentityConflict);
        }
        // Only skip probing .n.sock while a starting Node mid-bind_socket() has
        // not yet replaced a stale node.sock (so Inspect fails with
        // NodeUnavailable). Any other outcome, any confirmed socket, or any
        // post-ensure_node call checks .n.sock strictly.
        if (!matches!(inspected, Err(Reason::NodeUnavailable))
            || confirmed_socket.is_some()
            || !allow_startup_rotation)
            && let Err(ref err) = self.dir.check_staging_socket_available("node.sock")
        {
            let reason = super::classify_platform(err);
            if reason == Reason::IdentityConflict {
                return Err(reason);
            }
            return Err(match inspected {
                Err(other) => other,
                Ok(_) => reason,
            });
        }
        let node = inspected?;
        self.record_node_socket(node_launch_id, super::SocketPin::Confirmed(post_socket))?;
        let Some(epoch) = node.epoch.filter(|_| node.ready && node.epoch == hub.epoch) else {
            return Err(Reason::NodeUnavailable);
        };
        Ok(Some((
            epoch,
            NodePins {
                lock: FileInode {
                    dev: pre_lock.0,
                    ino: pre_lock.1,
                },
                socket: FileInode {
                    dev: post_socket.0,
                    ino: post_socket.1,
                },
            },
        )))
    }

    pub(super) async fn confirm_ready(&self, expected: &Installation) -> Result<Installation> {
        let result = self.confirm_ready_inner(expected).await;
        self.finalize_pinned_locks(result)
    }

    async fn confirm_ready_inner(&self, expected: &Installation) -> Result<Installation> {
        let state = self.state_for(expected)?;
        if state.phase != Phase::Open {
            return Err(Reason::Interrupted);
        }
        let ready = self.ready_epoch(&state).await;
        let latest =
            self.state_for_after(expected, matches!(ready, Err(Reason::IdentityConflict)))?;
        ready?;
        if latest.phase != Phase::Open {
            return Err(Reason::Interrupted);
        }
        Ok(latest)
    }
}

fn exited(child: &mut Option<Child>) -> Result<bool> {
    match child {
        Some(child) => child
            .try_wait()
            .map(|exit| exit.is_some())
            .map_err(|_| Reason::Unavailable),
        None => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };

    use super::*;

    struct TempDir(PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn verify_binary_requires_executable_regular_file()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir =
            TempDir(std::env::temp_dir().join(format!("efferian-bin-{}", uuid::Uuid::now_v7())));
        fs::create_dir(&dir.0)?;
        let bin = dir.0.join("efferian-node");
        fs::write(&bin, b"#!/bin/sh\n")?;

        fs::set_permissions(&bin, fs::Permissions::from_mode(0o644))?;
        assert_eq!(verify_binary_at(&bin), Err(Reason::Unavailable));

        if efferian_platform::current_euid() != 0 {
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o655))?;
            assert_eq!(verify_binary_at(&bin), Err(Reason::Unavailable));
        }

        // Use the running test executable for the positive case so the test
        // stays portable even when `/tmp` or `$TMPDIR` is mounted `noexec`.
        let exe = std::env::current_exe()?.canonicalize()?;
        assert_eq!(verify_binary_at(&exe), Ok(exe.clone()));

        let link = dir.0.join("efferian-node-link");
        symlink(&exe, &link)?;
        assert_eq!(verify_binary_at(&link), Err(Reason::Unavailable));
        Ok(())
    }
}
