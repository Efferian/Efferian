//! One local request per Unix connection. Admission to a stop is part of
//! Runtime's sequential session loop, never an interrupt of ExecuteReq.
use std::{
    future::pending,
    sync::{Arc, OnceLock},
    time::Duration,
};

use efferian_platform::{MonotonicClock, PlatformError, ServiceLockState};
use efferian_protocol::{
    NodeId,
    local::{
        Admission, CONTROL_LIMIT, Control, ControlReply, ControlRequest, Identity, Installation,
        Phase, Reason, Service,
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::watch,
    task::JoinSet,
    time::{Instant, timeout, timeout_at},
};

use super::{Link, Runtime, Stop, Window};
use crate::{
    Error,
    local::{CONFLICT, Owner},
    storage,
};

const MAX_HANDLERS: usize = 4;
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const CHECK_TIMEOUT: Duration = Duration::from_secs(10);

#[cfg(test)]
type StopWriteHook = Arc<std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>>;

pub(super) struct Server {
    owner: Owner,
    node: NodeId,
    socket: UnixListener,
    socket_inode: (u64, u64),
    handlers: JoinSet<Option<Command>>,
    replies: JoinSet<()>,
    decision: Arc<OnceLock<Installation>>,
    #[cfg(test)]
    before_stop_write: StopWriteHook,
}

enum Publication {
    Durable(Installation),
    Uncertain(Installation),
}

pub(super) struct Command {
    stream: UnixStream,
    request: ControlRequest,
    state: Installation,
    deadline: Instant,
}

async fn send_reply(stream: &mut UnixStream, reply: &ControlReply) {
    if let Ok(mut bytes) = serde_json::to_vec(reply)
        && bytes.len() <= CONTROL_LIMIT
    {
        bytes.push(b'\n');
        let _ = timeout(IO_TIMEOUT, stream.write_all(&bytes)).await;
    }
}

fn status_reply(
    identity: Identity,
    state: Installation,
    epoch: Option<u64>,
    error: Option<Reason>,
) -> ControlReply {
    ControlReply {
        identity,
        endpoint: state.endpoint,
        phase: state.phase,
        admission: Admission::Unknown,
        reopen_required: false,
        ready: epoch.is_some(),
        epoch,
        error,
    }
}

pub(super) fn classify_auth_error(err: &Error) -> Reason {
    match err {
        Error::Platform(platform) if platform.is_transient_io() => Reason::VerificationFailed,
        _ => Reason::IdentityConflict,
    }
}

pub(super) fn combine_post_error_reason(stop_reason: Reason, auth_error: &Error) -> Reason {
    let auth_reason = classify_auth_error(auth_error);
    if stop_reason == Reason::IdentityConflict || auth_reason == Reason::IdentityConflict {
        Reason::IdentityConflict
    } else {
        auth_reason
    }
}

fn error_reply(identity: Identity, endpoint: String, reason: Reason) -> ControlReply {
    ControlReply {
        identity,
        endpoint,
        phase: Phase::Initializing,
        admission: Admission::Unknown,
        reopen_required: false,
        ready: false,
        epoch: None,
        error: Some(reason),
    }
}

impl Command {
    async fn read(
        stream: UnixStream,
        owner: Owner,
        node: NodeId,
        socket_inode: (u64, u64),
    ) -> Option<Self> {
        Self::read_with(stream, owner, node, move |owner, node, identity| {
            authenticate_owner(owner, node, socket_inode, identity)
        })
        .await
    }

    pub(super) async fn read_with(
        mut stream: UnixStream,
        owner: Owner,
        node: NodeId,
        authenticate: impl FnOnce(&Owner, NodeId, Identity) -> Result<Installation, Error>
        + Send
        + 'static,
    ) -> Option<Self> {
        // Require a half-close. A second request or trailing garbage cannot
        // arrive in a later packet after the first line has been acted on.
        let mut bytes = vec![0; CONTROL_LIMIT + 2];
        let mut size = 0;
        timeout(IO_TIMEOUT, async {
            while size < bytes.len() {
                let read = stream.read(&mut bytes[size..]).await?;
                if read == 0 {
                    break;
                }
                size += read;
            }
            std::io::Result::Ok(())
        })
        .await
        .ok()?
        .ok()?;
        let line = bytes[..size].strip_suffix(b"\n")?;
        if line.contains(&b'\n') {
            return None;
        }
        let request = ControlRequest::decode(line).ok()?;
        if !matches!(
            request.command,
            Control::Inspect | Control::StopIfIdle { .. }
        ) {
            return None;
        }
        let identity = request.identity;
        let endpoint = owner.endpoint.clone();
        let state =
            match tokio::task::spawn_blocking(move || authenticate(&owner, node, identity)).await {
                Ok(Ok(state)) => state,
                Ok(Err(error)) => {
                    let reason = classify_auth_error(&error);
                    send_reply(&mut stream, &error_reply(identity, endpoint, reason)).await;
                    return None;
                }
                Err(_) => return None,
            };
        Some(Self {
            stream,
            request,
            state,
            deadline: Instant::now() + CHECK_TIMEOUT,
        })
    }

    async fn reply(mut self, state: Installation, epoch: Option<u64>, error: Option<Reason>) {
        let reply = status_reply(self.request.identity, state, epoch, error);
        send_reply(&mut self.stream, &reply).await;
    }

    fn check_deadline(&self, expires_ns: u64) -> Result<(), Reason> {
        check_stop_deadline(self.deadline, expires_ns)
    }
}

impl Server {
    pub fn bind(owner: Owner, node: NodeId) -> Result<Self, Error> {
        owner.snapshot()?;
        let (std_socket, socket_inode) = owner.dir.bind_socket("node.sock")?;
        let socket = UnixListener::from_std(std_socket)?;
        Ok(Self {
            owner,
            node,
            socket,
            socket_inode,
            handlers: JoinSet::new(),
            replies: JoinSet::new(),
            decision: Arc::new(OnceLock::new()),
            #[cfg(test)]
            before_stop_write: Arc::new(std::sync::Mutex::new(None)),
        })
    }

    #[cfg(test)]
    pub(super) fn owner_clone(&self) -> Owner {
        self.owner.clone()
    }

    #[cfg(test)]
    pub(super) fn set_before_stop_write(&self, hook: impl FnOnce() + Send + 'static) {
        if let Ok(mut slot) = self.before_stop_write.lock() {
            *slot = Some(Box::new(hook));
        }
    }

    pub fn stopping(&self) -> bool {
        self.decision.get().is_some()
    }

    #[cfg(test)]
    pub(super) async fn drain_handlers(&mut self) {
        while self.handlers.join_next().await.is_some() {}
        while self.replies.join_next().await.is_some() {}
    }

    pub fn finish(self) -> Result<(), Error> {
        let Some(mut state) = self.decision.get().cloned() else {
            return Ok(());
        };
        let Phase::StoppingNode { attempt_id } = state.phase else {
            return Err(CONFLICT);
        };
        let lock = self.owner.dir.lock()?;
        if self.owner.snapshot()? != state {
            return Err(CONFLICT);
        }
        state.phase = Phase::NodeStopped { attempt_id };
        lock.write(&state.encode().map_err(|_| CONFLICT)?)?;
        Ok(())
    }

    // A rename can be visible even when the directory sync failed. Until
    // its outcome is known, neither reconnect nor accept another ExecuteReq.
    // The control connection is already closed and the independent signal
    // path remains available if the storage failure cannot be repaired.
    pub(super) async fn confirm_publication(
        &mut self,
        proposed: Installation,
        control: &watch::Sender<Stop>,
    ) -> bool {
        loop {
            let owner = self.owner.clone();
            let node = self.node;
            let expected = proposed.clone();
            let decision = Arc::clone(&self.decision);
            let control = control.clone();
            let outcome = tokio::task::spawn_blocking(move || {
                if *control.borrow() != Stop::Running {
                    return Some(false);
                }
                let Ok(_lock) = owner.dir.lock() else {
                    return None;
                };
                let Ok(current) = owner.snapshot() else {
                    return None;
                };
                if current.node_id() != Some(node) {
                    return None;
                }
                let running = control.borrow();
                if *running != Stop::Running {
                    return Some(false);
                }
                if current == expected && owner.dir.sync().is_ok() {
                    let _ = decision.set(current);
                    return Some(true);
                }
                drop(running);
                if matches!(
                    current.phase,
                    Phase::Open
                        | Phase::Checking { .. }
                        | Phase::Frozen { .. }
                        | Phase::Reopening { .. }
                ) {
                    return Some(false);
                }
                None
            })
            .await
            .ok()
            .flatten();
            if let Some(confirmed) = outcome {
                return confirmed;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    async fn authenticate_async(&self, identity: Identity) -> Result<Installation, Error> {
        let owner = self.owner.clone();
        let node = self.node;
        let socket_inode = self.socket_inode;
        tokio::task::spawn_blocking(move || {
            authenticate_owner(&owner, node, socket_inode, identity)
        })
        .await
        .map_err(|_| CONFLICT)?
    }

    pub async fn next(local: &mut Option<&mut Self>) -> Command {
        let Some(server) = local.as_deref_mut() else {
            return pending().await;
        };
        loop {
            tokio::select! {
                biased;
                Some(_) = server.replies.join_next(), if !server.replies.is_empty() => {}
                Some(completed) = server.handlers.join_next(), if !server.handlers.is_empty() => {
                    if let Ok(Some(message)) = completed { return message; }
                }
                connection = server.socket.accept() => {
                    match connection {
                        Ok((stream, _)) if server.handlers.len() < MAX_HANDLERS => {
                            server.handlers.spawn(Command::read(
                                stream,
                                server.owner.clone(),
                                server.node,
                                server.socket_inode,
                            ));
                        }
                        Ok((stream, _)) => drop(stream),
                        Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                    }
                }
            }
        }
    }

    // Before HelloAck or while reconnecting there is no session to stop.
    pub async fn offline(local: &mut Option<&mut Self>, command: Command) {
        let Some(server) = local.as_deref_mut() else {
            return;
        };
        let state = command.state.clone();
        let error =
            (command.request.command != Control::Inspect).then_some(Reason::NodeUnavailable);
        server.respond(command, state, None, error);
    }

    fn respond_reply(&mut self, mut command: Command, reply: ControlReply) {
        while self.replies.try_join_next().is_some() {}
        if self.replies.len() < MAX_HANDLERS {
            self.replies.spawn(async move {
                send_reply(&mut command.stream, &reply).await;
            });
        }
    }

    fn respond(
        &mut self,
        command: Command,
        state: Installation,
        epoch: Option<u64>,
        error: Option<Reason>,
    ) {
        let reply = status_reply(command.request.identity, state, epoch, error);
        self.respond_reply(command, reply);
    }
}

impl Runtime<'_> {
    pub(super) async fn local_command(
        &mut self,
        command: Command,
        link: &Link,
        epoch: u64,
        window: &Window,
        control: &watch::Sender<Stop>,
    ) -> bool {
        if self.local.is_none() {
            return false;
        }
        let mut state = command.state.clone();
        let live = |state: &Installation| {
            (window.started
                && window.snapshot.is_none()
                && link
                    .managed_hub
                    .is_some_and(|hub| hub.launch_id == state.hub_launch_id)
                && *control.borrow() == Stop::Running
                && link.while_open(|| ()).is_some())
            .then_some(epoch)
        };
        let failure = match command.request.command {
            Control::Inspect => None,
            Control::StopIfIdle { expected } if state.phase != expected => {
                Some(Reason::IdentityConflict)
            }
            Control::StopIfIdle { .. } if live(&state).is_none() => Some(Reason::NodeUnavailable),
            Control::StopIfIdle { .. } => {
                let result = self
                    .stop_if_idle(&command, link, epoch, window, control)
                    .await;
                let Some(server) = self.local.as_deref_mut() else {
                    return false;
                };
                match result {
                    Ok(Publication::Durable(committed)) => {
                        command.reply(committed, None, None).await;
                        return true;
                    }
                    Ok(Publication::Uncertain(proposed)) => {
                        drop(command);
                        return server.confirm_publication(proposed, control).await;
                    }
                    Err(reason) => {
                        // Resume can win the race with a queued Store check.
                        match server.authenticate_async(command.request.identity).await {
                            Ok(latest) => {
                                state = latest;
                                Some(reason)
                            }
                            Err(error) => {
                                let final_reason = combine_post_error_reason(reason, &error);
                                let reply = error_reply(
                                    command.request.identity,
                                    server.owner.endpoint.clone(),
                                    final_reason,
                                );
                                server.respond_reply(command, reply);
                                return false;
                            }
                        }
                    }
                }
            }
            _ => return false,
        };
        let ready = live(&state);
        if let Some(server) = self.local.as_deref_mut() {
            server.respond(command, state, ready, failure);
        }
        false
    }

    pub(super) fn idle(&self, window: &Window) -> Result<(), Reason> {
        if self.reserving.is_some() || !self.active.is_empty() || !self.jobs.is_empty() {
            return Err(Reason::Busy);
        }
        if !self.pending.is_empty()
            || window.snapshot.is_some()
            || !window.in_flight.is_empty()
            || !window.acknowledged.is_empty()
        {
            return Err(Reason::ReceiptsPending);
        }
        Ok(())
    }

    async fn stop_if_idle(
        &self,
        command: &Command,
        link: &Link,
        epoch: u64,
        window: &Window,
        control: &watch::Sender<Stop>,
    ) -> Result<Publication, Reason> {
        let Control::StopIfIdle {
            expected:
                expected @ Phase::Frozen {
                    attempt_id,
                    expires_ns,
                    session: Some(proof),
                },
        } = command.request.command
        else {
            return Err(Reason::IdentityConflict);
        };
        if proof.epoch != epoch {
            return Err(Reason::NodeUnavailable);
        }
        if proof.enqueued != window.handled {
            return Err(Reason::DispatchPending);
        }
        if link.receipt_slot.available_permits() != 1 {
            return Err(Reason::ReceiptsPending);
        }
        self.idle(window)?;
        command.check_deadline(expires_ns)?;
        if timeout_at(
            command.deadline,
            self.store.call(storage::has_unacknowledged),
        )
        .await
        .map_err(|_| Reason::Timeout)?
        .map_err(|_| Reason::VerificationFailed)?
        {
            return Err(Reason::ReceiptsPending);
        }
        // No other Runtime handler can change these collections while the
        // Store checks disk or during the blocking state.lock CAS.
        self.idle(window)?;
        let server = self.local.as_deref().ok_or(Reason::NodeUnavailable)?;
        let owner = server.owner.clone();
        let node = server.node;
        let node_socket_inode = server.socket_inode;
        let decision = Arc::clone(&server.decision);
        let identity = command.request.identity;
        let deadline = command.deadline;
        let managed_hub = link.managed_hub.ok_or(Reason::IdentityConflict)?;
        let open_guard = link.open_guard();
        let control = control.clone();
        #[cfg(test)]
        let before_stop_write = Arc::clone(&server.before_stop_write);
        tokio::task::spawn_blocking(move || {
            let classify_platform = |err: &PlatformError| {
                if err.is_transient_io() {
                    Reason::VerificationFailed
                } else {
                    Reason::IdentityConflict
                }
            };
            let lock = owner.dir.lock().map_err(|err| {
                if err.is_transient_io() || matches!(err, PlatformError::LockContended { .. }) {
                    Reason::VerificationFailed
                } else {
                    Reason::IdentityConflict
                }
            })?;
            let mut state = authenticate_owner(&owner, node, node_socket_inode, identity)
                .map_err(|err| classify_auth_error(&err))?;
            if state.phase != expected || managed_hub.launch_id != state.hub_launch_id {
                return Err(Reason::IdentityConflict);
            }
            match owner.dir.check_service_lock(
                "hub",
                &state.installation_id.to_string(),
                managed_hub.lock_inode,
            ) {
                Ok(ServiceLockState::Locked) => {}
                Ok(ServiceLockState::Unlocked(shared_lock)) => {
                    let check = owner
                        .dir
                        .check_socket_available("hub.sock")
                        .map_err(|err| classify_platform(&err));
                    drop(shared_lock);
                    check?;
                    return Err(Reason::Unavailable);
                }
                Err(ref err) => return Err(classify_platform(err)),
            }
            let (_, socket_inode) = owner
                .dir
                .verify_socket_with_inode("hub.sock")
                .map_err(|err| classify_platform(&err))?;
            if socket_inode != managed_hub.socket_inode {
                return Err(Reason::IdentityConflict);
            }
            owner
                .dir
                .check_staging_socket_available("hub.sock")
                .map_err(|err| classify_platform(&err))?;
            let running = control.borrow();
            if *running != Stop::Running {
                return Err(Reason::NodeUnavailable);
            }
            open_guard
                .while_open(|| {
                    check_stop_deadline(deadline, expires_ns)?;
                    state.phase = Phase::StoppingNode { attempt_id };
                    let bytes = state.encode().map_err(|_| Reason::VerificationFailed)?;
                    #[cfg(test)]
                    if let Some(hook) = before_stop_write.lock().ok().and_then(|mut s| s.take()) {
                        hook();
                    }
                    match lock.write(&bytes) {
                        Ok(()) => {
                            // Record the durable decision before releasing
                            // control.borrow() and state.lock so a racing
                            // SIGTERM/SIGINT still runs Server::finish().
                            let _ = decision.set(state.clone());
                            Ok(Publication::Durable(state))
                        }
                        Err(PlatformError::Io {
                            operation: "sync_published_parent",
                            ..
                        }) => Ok(Publication::Uncertain(state)),
                        Err(_) => Err(Reason::VerificationFailed),
                    }
                })
                .ok_or(Reason::NodeUnavailable)?
        })
        .await
        .map_err(|_| Reason::VerificationFailed)?
    }
}

fn authenticate_owner(
    owner: &Owner,
    node: NodeId,
    socket_inode: (u64, u64),
    identity: Identity,
) -> Result<Installation, Error> {
    let state = owner.snapshot()?;
    let (_, current_socket_inode) = owner.dir.verify_socket_with_inode("node.sock")?;
    if current_socket_inode != socket_inode {
        return Err(CONFLICT);
    }
    owner.dir.check_staging_socket_available("node.sock")?;
    if identity.node_id != Some(node)
        || state.identity(Service::Node).map_err(|_| CONFLICT)? != identity
    {
        return Err(CONFLICT);
    }
    Ok(state)
}

fn check_stop_deadline(deadline: Instant, expires_ns: u64) -> Result<(), Reason> {
    if Instant::now() >= deadline
        || MonotonicClock::now()
            .map_err(|_| Reason::VerificationFailed)?
            .as_nanos()
            >= expires_ns
    {
        return Err(Reason::Timeout);
    }
    Ok(())
}
