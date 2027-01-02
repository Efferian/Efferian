//! An attempt is reversible until the first service commits to exiting.
//! Lost transport replies are resolved from the record and both sidecars.

use std::time::Duration;

use efferian_protocol::local::*;
use tokio::time::sleep;

use super::{Instance, Result, process::Deadline, same_hub};

const CONTROL_RETRY_ATTEMPTS: usize = 5;
const CONTROL_RETRY_DELAY: Duration = Duration::from_millis(15);

fn is_verified_stale_cas(
    state: &Installation,
    latest: &Installation,
    service: Service,
    reply: &ControlReply,
) -> bool {
    let phase_valid = match service {
        Service::Hub => reply.phase != state.phase && latest.phase != state.phase,
        // Node StopIfIdle only yields a legitimate stale CAS after Hub rolls
        // the attempt back to Phase::Open.
        Service::Node => reply.phase == Phase::Open && latest.phase == Phase::Open,
    };
    reply.error == Some(Reason::IdentityConflict)
        && phase_valid
        && same_hub(state, latest)
        && state
            .identity(service)
            .ok()
            .is_some_and(|id| reply.identity == id && latest.identity(service).ok() == Some(id))
        && !(latest.phase == Phase::Open && latest.last_failure == Some(Reason::IdentityConflict))
}

impl Instance {
    pub(super) async fn released(
        &self,
        expected: &Installation,
        service: Service,
        deadline: &mut Deadline,
    ) -> Result<Installation> {
        self.released_with_hook(expected, service, deadline, || {})
            .await
    }

    async fn released_with_hook(
        &self,
        expected: &Installation,
        service: Service,
        deadline: &mut Deadline,
        before_verify: impl FnOnce(),
    ) -> Result<Installation> {
        let result = self
            .released_with_hook_inner(expected, service, deadline, before_verify)
            .await;
        self.escalate_lock_conflict(result)
    }

    async fn released_with_hook_inner(
        &self,
        expected: &Installation,
        service: Service,
        deadline: &mut Deadline,
        before_verify: impl FnOnce(),
    ) -> Result<Installation> {
        let _sidecar = loop {
            let Some(remaining) = deadline.remaining() else {
                self.state_for(expected)?;
                return Err(Reason::Interrupted);
            };
            if let Some(lock) = self.sidecar_within(
                service,
                remaining.min(std::time::Duration::from_millis(250)),
            )? {
                break lock;
            }
            self.pin_live_lock(service)?;
            self.state_for(expected)?;
            if deadline.pause().await.is_err() {
                self.state_for(expected)?;
                return Err(Reason::Interrupted);
            }
        };
        let Some(remaining) = deadline.remaining() else {
            self.state_for(expected)?;
            return Err(Reason::Interrupted);
        };
        let _guard = match self
            .dir
            .lock_within(remaining.min(std::time::Duration::from_millis(250)))
        {
            Ok(guard) => guard,
            Err(err) => {
                let reason = super::classify_state_lock(&err, Reason::Interrupted);
                if reason != Reason::IdentityConflict {
                    self.state_for(expected)?;
                }
                return Err(reason);
            }
        };
        let state = self.state_for(expected)?;
        self.dir
            .sync()
            .map_err(|err| super::classify_platform(&err))?;
        before_verify();
        self.verify_pinned_locks()?;
        if deadline.remaining().is_none() {
            return Err(Reason::Interrupted);
        }
        Ok(state)
    }

    async fn wait_hub_open(&self, expected: &Installation) -> Result<Installation> {
        self.wait_hub_open_within(expected, Deadline::new()).await
    }

    async fn wait_hub_open_within(
        &self,
        expected: &Installation,
        deadline: Deadline,
    ) -> Result<Installation> {
        let result = self.wait_hub_open_within_inner(expected, deadline).await;
        self.finalize_pinned_locks(result)
    }

    async fn wait_hub_open_within_inner(
        &self,
        expected: &Installation,
        mut deadline: Deadline,
    ) -> Result<Installation> {
        loop {
            let state = self.state_for(expected)?;
            if state.phase != Phase::Open {
                return Err(Reason::Interrupted);
            }
            let Ok(inspect) = deadline.run(self.inspect(&state, Service::Hub)).await else {
                self.state_for(expected)?;
                return Err(Reason::Timeout);
            };
            let latest =
                self.state_for_after(expected, matches!(inspect, Err(Reason::IdentityConflict)))?;
            match inspect {
                Ok(hub) if hub.ready && hub.admission == Admission::Open => {
                    if latest.phase != Phase::Open {
                        return Err(Reason::Interrupted);
                    }
                    return Ok(latest);
                }
                Ok(hub) if hub.ready && hub.admission == Admission::Closed => {}
                Ok(_) => return Err(Reason::Unavailable),
                Err(Reason::Unavailable) if self.sidecar_free(Service::Hub)? => {
                    return Err(Reason::Unavailable);
                }
                Err(Reason::Unavailable | Reason::Timeout) => {}
                Err(error) => return Err(error),
            }
            if let Err(error) = deadline.pause().await {
                self.state_for(expected)?;
                return Err(error);
            }
        }
    }

    async fn check_node_ownership(
        &self,
        state: &Installation,
        expected: &Installation,
    ) -> Result<()> {
        if state.node.is_none() {
            if !self.sidecar_free(Service::Node)? {
                return Err(Reason::IdentityConflict);
            }
            return Ok(());
        }
        if state.node_id().is_some() && !self.sidecar_free(Service::Node)? {
            self.dir
                .check_staging_socket_available("node.sock")
                .map_err(|err| super::classify_platform(&err))?;
            let inspect = self.inspect(state, Service::Node).await;
            self.state_for_after(expected, matches!(inspect, Err(Reason::IdentityConflict)))?;
            match inspect {
                Ok(_) => {}
                Err(
                    Reason::Unavailable
                    | Reason::NodeUnavailable
                    | Reason::Interrupted
                    | Reason::Timeout,
                ) => {}
                Err(reason) => return Err(reason),
            }
            if self.pin_live_lock(Service::Node)?.is_some() {
                self.dir
                    .check_staging_socket_available("node.sock")
                    .map_err(|err| super::classify_platform(&err))?;
            }
        }
        Ok(())
    }

    /// A delayed freeze can move checking to frozen while abort is in flight.
    /// Retry the comparison only for this attempt and never undo a decision.
    async fn abort(
        &self,
        initial: &Installation,
        attempt: LocalId,
        reason: Reason,
    ) -> Result<Installation> {
        self.abort_within(initial, attempt, reason, Deadline::new())
            .await
    }

    async fn abort_within(
        &self,
        initial: &Installation,
        attempt: LocalId,
        reason: Reason,
        deadline: Deadline,
    ) -> Result<Installation> {
        let result = self
            .abort_within_inner(initial, attempt, reason, deadline)
            .await;
        self.finalize_pinned_locks(result)
    }

    async fn abort_within_inner(
        &self,
        initial: &Installation,
        attempt: LocalId,
        reason: Reason,
        mut unavailable: Deadline,
    ) -> Result<Installation> {
        let mut transitions = 0usize;
        while transitions < 3 {
            let state = self.state_for(initial)?;
            match state.phase {
                Phase::Open => {
                    let latest = self
                        .wait_hub_open_within(&state, unavailable)
                        .await
                        .map_err(|error| {
                            if error == Reason::IdentityConflict
                                || state.last_failure == Some(Reason::IdentityConflict)
                            {
                                Reason::IdentityConflict
                            } else {
                                Reason::Interrupted
                            }
                        })?;
                    if state.last_failure == Some(Reason::IdentityConflict)
                        || latest.last_failure == Some(Reason::IdentityConflict)
                    {
                        return Err(Reason::IdentityConflict);
                    }
                    if latest.node.is_some() {
                        self.pin_live_lock(Service::Node)?;
                    } else if !self.sidecar_free(Service::Node)? {
                        return Err(Reason::IdentityConflict);
                    }
                    return Ok(latest);
                }
                Phase::Checking { attempt_id } | Phase::Frozen { attempt_id, .. }
                    if attempt_id == attempt =>
                {
                    if self.pin_live_lock(Service::Hub)?.is_some() {
                        self.dir
                            .check_staging_socket_available("hub.sock")
                            .map_err(|err| super::classify_platform(&err))?;
                    }
                    let Ok(ownership) = unavailable
                        .run(self.check_node_ownership(&state, initial))
                        .await
                    else {
                        self.state_for(initial)?;
                        return Err(Reason::Interrupted);
                    };
                    ownership?;
                    let command = Control::AbortCheck {
                        expected: state.phase,
                        reason,
                    };
                    let Some(remaining) = unavailable.remaining() else {
                        self.state_for(initial)?;
                        return Err(Reason::Interrupted);
                    };
                    let raw = self
                        .control_raw_within(
                            &state,
                            Service::Hub,
                            command,
                            super::control::CONTROL.min(remaining),
                        )
                        .await;
                    let raw_conflict = matches!(
                        raw,
                        Err(Reason::IdentityConflict)
                            | Ok(ControlReply {
                                error: Some(Reason::IdentityConflict),
                                ..
                            })
                    );
                    let free = matches!(raw, Err(Reason::Unavailable))
                        && self.sidecar_free(Service::Hub)?;
                    let lock_conflict = match raw {
                        Err(Reason::IdentityConflict) => false,
                        Err(Reason::Unavailable) => {
                            self.recheck_pinned_lock(Service::Node).is_err()
                        }
                        _ => self.recheck_pinned_locks().is_err(),
                    };
                    let latest = self.state_for_after(initial, raw_conflict || lock_conflict)?;
                    if lock_conflict {
                        return Err(Reason::IdentityConflict);
                    }
                    match raw {
                        Ok(reply) if reply.error.is_none() => {}
                        Ok(reply)
                            if is_verified_stale_cas(&state, &latest, Service::Hub, &reply) => {}
                        Ok(reply) if reply.error == Some(Reason::IdentityConflict) => {
                            return Err(Reason::IdentityConflict);
                        }
                        Err(Reason::IdentityConflict) => return Err(Reason::IdentityConflict),
                        Ok(_) | Err(_) if latest.phase == state.phase => {
                            if matches!(raw, Err(Reason::Unavailable)) && !free {
                                if unavailable.pause().await.is_err() {
                                    self.state_for(initial)?;
                                    return Err(Reason::Interrupted);
                                }
                                continue;
                            }
                            return Err(Reason::Interrupted);
                        }
                        Ok(_) | Err(_) => {}
                    }
                    transitions += 1;
                }
                _ if state.phase.attempt() == Some(attempt) => return Ok(state),
                _ => return Err(Reason::IdentityConflict),
            }
        }
        Err(Reason::Interrupted)
    }

    async fn send_hub_mutation(
        &self,
        expected: &Installation,
        command: Control,
    ) -> Result<(Installation, Result<ControlReply>)> {
        let result = self.send_hub_mutation_inner(expected, command).await;
        self.escalate_lock_conflict(result)
    }

    async fn send_hub_mutation_inner(
        &self,
        expected: &Installation,
        command: Control,
    ) -> Result<(Installation, Result<ControlReply>)> {
        let mut unavailable = Deadline::new();
        loop {
            let state = self.state_for(expected)?;
            if state.phase != expected.phase {
                self.recheck_pinned_locks()?;
                return Ok((state, Err(Reason::Interrupted)));
            }
            if self.pin_live_lock(Service::Hub)?.is_some() {
                self.dir
                    .check_staging_socket_available("hub.sock")
                    .map_err(|err| super::classify_platform(&err))?;
            }
            match command {
                Control::CompleteReopen { node_pins, .. } => {
                    if state.node.is_some() {
                        let Some(expected_pins) = node_pins else {
                            return Err(Reason::IdentityConflict);
                        };
                        let expected_lock = (expected_pins.lock.dev, expected_pins.lock.ino);
                        self.record_lock_inode(Service::Node, expected_lock)?;
                        if self.pin_live_lock(Service::Node)?.is_none() {
                            return Ok((state, Err(Reason::NodeUnavailable)));
                        }
                        let (_, socket_inode) = self
                            .dir
                            .verify_socket_with_inode("node.sock")
                            .map_err(|err| super::classify_platform(&err))?;
                        if socket_inode != (expected_pins.socket.dev, expected_pins.socket.ino) {
                            return Err(Reason::IdentityConflict);
                        }
                        self.dir
                            .check_staging_socket_available("node.sock")
                            .map_err(|err| super::classify_platform(&err))?;
                    } else if node_pins.is_some() || !self.sidecar_free(Service::Node)? {
                        return Err(Reason::IdentityConflict);
                    }
                }
                Control::Finish { .. } | Control::BeginReopen { .. } => {
                    if !self.sidecar_free(Service::Node)? {
                        return if state.node.is_none() {
                            Err(Reason::IdentityConflict)
                        } else {
                            Ok((state, Err(Reason::NodeUnavailable)))
                        };
                    }
                }
                Control::Freeze { .. } => {
                    if state.node.is_none() {
                        if !self.sidecar_free(Service::Node)? {
                            return Err(Reason::IdentityConflict);
                        }
                    } else {
                        self.pin_live_lock(Service::Node)?;
                    }
                }
                Control::Inspect | Control::AbortCheck { .. } | Control::StopIfIdle { .. } => {}
            }
            let Some(remaining) = unavailable.remaining() else {
                self.state_for(expected)?;
                return Err(Reason::Timeout);
            };
            let raw = self
                .control_raw_within(
                    &state,
                    Service::Hub,
                    command,
                    super::control::CONTROL.min(remaining),
                )
                .await;
            let raw_conflict = matches!(
                raw,
                Err(Reason::IdentityConflict)
                    | Ok(ControlReply {
                        error: Some(Reason::IdentityConflict),
                        ..
                    })
            );
            let free =
                matches!(raw, Err(Reason::Unavailable)) && self.sidecar_free(Service::Hub)?;
            let pin_check = match raw {
                Ok(ControlReply { error: None, .. }) => self.verify_pinned_locks(),
                Err(Reason::IdentityConflict) => Ok(()),
                Err(Reason::Unavailable) => self.recheck_pinned_lock(Service::Node),
                _ => self.recheck_pinned_locks(),
            };
            let lock_conflict = pin_check == Err(Reason::IdentityConflict);
            let latest = self.state_for_after(expected, raw_conflict || lock_conflict)?;
            pin_check?;
            if matches!(raw, Err(Reason::Unavailable)) && latest.phase == expected.phase && !free {
                if let Err(error) = unavailable.pause().await {
                    self.state_for(expected)?;
                    return Err(error);
                }
                continue;
            }
            let result = match raw {
                Ok(reply) => match reply.error {
                    None => Ok(reply),
                    Some(Reason::IdentityConflict)
                        if is_verified_stale_cas(&state, &latest, Service::Hub, &reply) =>
                    {
                        Err(Reason::Interrupted)
                    }
                    Some(Reason::IdentityConflict) => return Err(Reason::IdentityConflict),
                    Some(reason) => Err(reason),
                },
                Err(Reason::IdentityConflict) => return Err(Reason::IdentityConflict),
                Err(reason) => Err(reason),
            };
            return Ok((latest, result));
        }
    }

    pub(super) async fn restore(&self, expected: &Installation) -> Result<Installation> {
        let result = self.restore_inner(expected).await;
        self.finalize_pinned_locks(result)
    }

    async fn restore_inner(&self, expected: &Installation) -> Result<Installation> {
        let initial = self.state_for(expected)?;
        match initial.phase {
            Phase::StoppingNode { .. } | Phase::NodeStopped { .. } => {
                self.released(&initial, Service::Node, &mut Deadline::new())
                    .await?;
            }
            Phase::StoppingHub { .. } | Phase::Stopped { .. } => {
                self.released(&initial, Service::Hub, &mut Deadline::new())
                    .await?;
            }
            _ => {}
        }
        let mut state = self.ensure_hub(&initial).await?;
        if let Phase::Checking { attempt_id } | Phase::Frozen { attempt_id, .. } = state.phase {
            state = self.abort(&state, attempt_id, Reason::Interrupted).await?;
        }
        if matches!(
            state.phase,
            Phase::StoppingNode { .. } | Phase::NodeStopped { .. }
        ) {
            state = self
                .released(&state, Service::Node, &mut Deadline::new())
                .await?;
            if matches!(
                state.phase,
                Phase::StoppingNode { .. } | Phase::NodeStopped { .. }
            ) {
                let (latest, result) = self
                    .send_hub_mutation(
                        &state,
                        Control::BeginReopen {
                            expected: state.phase,
                            new_attempt: LocalId::new(),
                            new_launch: LocalId::new(),
                        },
                    )
                    .await?;
                state = latest;
                if !matches!(
                    state.phase,
                    Phase::Reopening { .. } | Phase::StoppingHub { .. } | Phase::Stopped { .. }
                ) {
                    return Err(result.err().unwrap_or(Reason::Interrupted));
                }
            }
        }
        // A detached Finish may have won against AbortCheck or BeginReopen.
        // Only this explicit up can continue past the old Hub's exit.
        if matches!(
            state.phase,
            Phase::StoppingHub { .. } | Phase::Stopped { .. }
        ) {
            let exited = self
                .released(&state, Service::Hub, &mut Deadline::new())
                .await?;
            state = self.ensure_hub(&exited).await?;
        }
        if matches!(state.phase, Phase::Reopening { .. }) {
            let current = self.ensure_node(&state).await?;
            if current.phase == Phase::Open {
                return self.wait_hub_open(&current).await;
            }
            if current.phase != state.phase {
                return Err(Reason::Interrupted);
            }
            let ready = match self.ready_epoch(&current).await {
                Ok(ready) => {
                    let latest = self.state_for(&current)?;
                    if latest.phase == Phase::Open {
                        return self.wait_hub_open(&latest).await;
                    }
                    ready
                }
                Err(error) => {
                    let latest =
                        self.state_for_after(&current, error == Reason::IdentityConflict)?;
                    if matches!(error, Reason::Interrupted | Reason::Unavailable)
                        && latest.phase == Phase::Open
                    {
                        return self.wait_hub_open(&latest).await;
                    }
                    return Err(error);
                }
            };
            let (latest, result) = self
                .send_hub_mutation(
                    &current,
                    Control::CompleteReopen {
                        node_launch: current.node.as_ref().map(|n| n.launch_id),
                        node_pins: ready.map(|(_, pins)| pins),
                        expected: current.phase,
                        epoch: ready.map(|(epoch, _)| epoch),
                    },
                )
                .await?;
            state = latest;
            if state.phase != Phase::Open {
                return Err(result.err().unwrap_or(Reason::Interrupted));
            }
        }
        self.wait_hub_open(&state).await
    }

    pub(super) async fn stop(&self, expected: &Installation) -> Result<()> {
        if expected.phase == Phase::Initializing {
            return Err(Reason::IncompleteInit);
        }
        if matches!(expected.phase, Phase::Reopening { .. }) {
            return Err(Reason::Interrupted);
        }
        let mut state = self.state_for(expected)?;
        if state
            .node
            .as_ref()
            .is_some_and(|node| node.registration == Registration::Exchanging)
        {
            return Err(Reason::EnrollmentUncertain);
        }
        if let Phase::Checking { attempt_id } | Phase::Frozen { attempt_id, .. } = state.phase {
            state = self.abort(&state, attempt_id, Reason::Interrupted).await?;
        }
        match state.phase {
            Phase::Open => self.begin_stop(&state).await,
            Phase::StoppingNode { attempt_id }
            | Phase::NodeStopped { attempt_id }
            | Phase::StoppingHub { attempt_id }
            | Phase::Stopped { attempt_id } => self.finish_stop(&state, attempt_id).await,
            _ => Err(Reason::Interrupted),
        }
    }

    async fn begin_stop(&self, state: &Installation) -> Result<()> {
        let result = self.begin_stop_inner(state).await;
        self.finalize_pinned_locks(result)
    }

    async fn begin_stop_inner(&self, state: &Installation) -> Result<()> {
        let inspect = self.inspect(state, Service::Hub).await;
        self.state_for_after(state, matches!(inspect, Err(Reason::IdentityConflict)))?;
        let mut hub = inspect?;
        if hub.ready && hub.admission == Admission::Closed {
            drop(
                self.dir
                    .lock()
                    .map_err(|err| super::classify_state_lock(&err, Reason::Interrupted))?,
            );
            self.state_for(state)?;
            let inspect = self.inspect(state, Service::Hub).await;
            self.state_for_after(state, matches!(inspect, Err(Reason::IdentityConflict)))?;
            hub = inspect?;
        }
        if !hub.ready || hub.admission != Admission::Open {
            return Err(Reason::Interrupted);
        }
        self.dir
            .check_staging_socket_available("hub.sock")
            .map_err(|err| super::classify_platform(&err))?;
        self.check_node_ownership(state, state).await?;
        let attempt_id = LocalId::new();
        let checking = self.change(state, |s| {
            s.phase = Phase::Checking { attempt_id };
            s.last_failure = None;
        })?;
        let decision = self.propose(&checking, attempt_id).await;
        if let Err(reason) = decision {
            if reason == Reason::IdentityConflict {
                return Err(Reason::IdentityConflict);
            }
            let observed = self.abort(&checking, attempt_id, reason).await?;
            if observed.phase == Phase::Open {
                if matches!(reason, Reason::VerificationFailed | Reason::Interrupted) {
                    return Err(observed.last_failure.unwrap_or(Reason::Interrupted));
                }
                return Err(reason);
            }
        }
        self.finish_stop(&checking, attempt_id).await
    }

    async fn propose(&self, checking: &Installation, attempt: LocalId) -> Result<()> {
        let result = self.propose_inner(checking, attempt).await;
        self.finalize_pinned_locks(result)
    }

    async fn propose_inner(&self, checking: &Installation, attempt: LocalId) -> Result<()> {
        let (frozen, result) = self
            .send_hub_mutation(
                checking,
                Control::Freeze {
                    expected: checking.phase,
                },
            )
            .await?;
        if frozen.phase == Phase::Open {
            return Err(frozen.last_failure.unwrap_or(Reason::Interrupted));
        }
        let reply = result?;
        let Phase::Frozen {
            attempt_id,
            session,
            ..
        } = frozen.phase
        else {
            return Err(Reason::VerificationFailed);
        };
        if !reply.ready
            || reply.admission != Admission::Closed
            || reply.phase != frozen.phase
            || attempt_id != attempt
            || reply.epoch != session.map(|s| s.epoch)
        {
            return Err(Reason::VerificationFailed);
        }
        if let Some(proof) = session {
            let inspect = self.inspect(&frozen, Service::Node).await;
            self.state_for_after(&frozen, matches!(inspect, Err(Reason::IdentityConflict)))?;
            if let Err(Reason::IdentityConflict) = inspect {
                return Err(Reason::IdentityConflict);
            }
            let node_live = match self.pin_live_lock(Service::Node) {
                Ok(lock) => lock.is_some(),
                Err(Reason::IdentityConflict) => return Err(Reason::IdentityConflict),
                Err(err) => {
                    inspect?;
                    return Err(err);
                }
            };
            let node = inspect?;
            if !node_live || !node.ready || node.epoch != Some(proof.epoch) {
                return Err(Reason::NodeUnavailable);
            }
            self.dir
                .check_staging_socket_available("hub.sock")
                .and_then(|()| self.dir.check_staging_socket_available("node.sock"))
                .map_err(|err| super::classify_platform(&err))?;
            self.stop_node_if_idle(&frozen).await?;
        } else {
            let (latest, result) = self
                .send_hub_mutation(
                    &frozen,
                    Control::Finish {
                        expected: frozen.phase,
                    },
                )
                .await?;
            if latest.phase == Phase::Open {
                return Err(latest.last_failure.unwrap_or(Reason::Interrupted));
            }
            if let Err(err) = result
                && !matches!(
                    latest.phase,
                    Phase::StoppingHub { attempt_id } | Phase::Stopped { attempt_id }
                        if attempt_id == attempt
                )
            {
                return Err(err);
            }
        }
        Ok(())
    }

    async fn stop_node_if_idle(&self, frozen: &Installation) -> Result<()> {
        let result = self.stop_node_if_idle_inner(frozen).await;
        self.finalize_pinned_locks(result)
    }

    async fn stop_node_if_idle_inner(&self, frozen: &Installation) -> Result<()> {
        let expected = frozen.phase;
        let deadline = Deadline::new();
        for attempt in 0..CONTROL_RETRY_ATTEMPTS {
            self.dir
                .check_staging_socket_available("hub.sock")
                .and_then(|()| self.dir.check_staging_socket_available("node.sock"))
                .map_err(|err| super::classify_platform(&err))?;
            let Some(remaining) = deadline.remaining() else {
                self.state_for(frozen)?;
                return Err(Reason::Timeout);
            };
            match self
                .control_raw_within(
                    frozen,
                    Service::Node,
                    Control::StopIfIdle { expected },
                    super::control::CONTROL.min(remaining),
                )
                .await
            {
                Ok(reply) => {
                    let result = match reply.error {
                        None => {
                            if matches!(
                                reply.phase,
                                Phase::StoppingNode { attempt_id }
                                    if Some(attempt_id) == expected.attempt()
                            ) {
                                Ok(())
                            } else {
                                Err(Reason::VerificationFailed)
                            }
                        }
                        Some(Reason::IdentityConflict) => Err(match self.state() {
                            Ok(latest)
                                if is_verified_stale_cas(
                                    frozen,
                                    &latest,
                                    Service::Node,
                                    &reply,
                                ) =>
                            {
                                Reason::Interrupted
                            }
                            _ => Reason::IdentityConflict,
                        }),
                        Some(reason) => Err(reason),
                    };
                    return result;
                }
                Err(Reason::NodeUnavailable)
                    if attempt + 1 < CONTROL_RETRY_ATTEMPTS
                        && self.pin_live_lock(Service::Node)?.is_some() =>
                {
                    let current = self.state_for(frozen)?;
                    if current.phase == Phase::Open
                        && current.last_failure == Some(Reason::IdentityConflict)
                    {
                        return Err(Reason::IdentityConflict);
                    }
                    if current.phase != expected {
                        return if current.phase.attempt() == expected.attempt()
                            && !matches!(
                                current.phase,
                                Phase::Checking { .. } | Phase::Frozen { .. }
                            ) {
                            Ok(())
                        } else {
                            Err(Reason::Interrupted)
                        };
                    }
                    if deadline.run(sleep(CONTROL_RETRY_DELAY)).await.is_err() {
                        self.state_for(frozen)?;
                        return Err(Reason::Timeout);
                    }
                }
                Err(reason) => {
                    self.state_for_after(frozen, reason == Reason::IdentityConflict)?;
                    return Err(reason);
                }
            }
        }
        self.state_for(frozen)?;
        Err(Reason::NodeUnavailable)
    }

    async fn finish_stop(&self, expected: &Installation, attempt: LocalId) -> Result<()> {
        let result = self.finish_stop_inner(expected, attempt).await;
        self.finalize_pinned_locks(result)
    }

    async fn finish_stop_inner(&self, expected: &Installation, attempt: LocalId) -> Result<()> {
        let state = self.state_for(expected)?;
        if state.phase.attempt() != Some(attempt) {
            return Err(Reason::Interrupted);
        }
        if matches!(
            state.phase,
            Phase::StoppingNode { .. } | Phase::NodeStopped { .. }
        ) {
            let exited = self
                .released(expected, Service::Node, &mut Deadline::new())
                .await?;
            if exited.phase
                == (Phase::NodeStopped {
                    attempt_id: attempt,
                })
            {
                let _ = self
                    .send_hub_mutation(
                        &exited,
                        Control::Finish {
                            expected: exited.phase,
                        },
                    )
                    .await?;
            }
        }
        let current = self.state_for(expected)?;
        if !matches!(
            current.phase,
            Phase::StoppingHub { attempt_id } | Phase::Stopped { attempt_id }
                if attempt_id == attempt
        ) {
            return Err(Reason::Interrupted);
        }
        let stopped = self
            .released(expected, Service::Hub, &mut Deadline::new())
            .await?;
        if stopped.phase
            != (Phase::Stopped {
                attempt_id: attempt,
            })
        {
            return Err(Reason::Interrupted);
        }
        if !self.sidecar_free(Service::Node)? {
            return Err(if stopped.node.is_none() {
                Reason::IdentityConflict
            } else {
                Reason::Interrupted
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use efferian_protocol::{API_CONTRACT_VERSION, HistoryId, HubId, NodeId};

    use super::*;

    fn sample_installation(phase: Phase) -> Installation {
        Installation {
            version: API_CONTRACT_VERSION,
            installation_id: LocalId::new(),
            root: PathBuf::from("/tmp/test-config/local"),
            endpoint: "http://127.0.0.1:4242".to_owned(),
            hub: Some(HubPins {
                hub_id: HubId::new(),
                history_id: HistoryId::new(),
            }),
            hub_launch_id: LocalId::new(),
            node: Some(LocalNode {
                launch_id: LocalId::new(),
                work_root: PathBuf::from("/tmp/test-work"),
                registration: Registration::Enrolled {
                    node_id: NodeId::new(),
                },
            }),
            phase,
            last_failure: None,
        }
    }

    fn conflict_reply(
        state: &Installation,
        service: Service,
        phase: Phase,
    ) -> std::result::Result<ControlReply, InvalidState> {
        Ok(ControlReply {
            identity: state.identity(service)?,
            endpoint: state.endpoint.clone(),
            phase,
            admission: Admission::Open,
            reopen_required: false,
            ready: true,
            epoch: Some(1),
            error: Some(Reason::IdentityConflict),
        })
    }

    #[test]
    fn same_hub_detects_hub_launch_or_endpoint_replacement() {
        let base = sample_installation(Phase::Open);
        assert!(same_hub(&base, &base));

        // Node launch_id rotation is rejected in Phase::Open and Reopening,
        // and allowed only on Hub BeginReopen (StoppingNode|NodeStopped -> Reopening).
        let mut rotated_node = base.clone();
        if let Some(node) = rotated_node.node.as_mut() {
            node.launch_id = LocalId::new();
        }
        assert!(!same_hub(&base, &rotated_node));

        let attempt = LocalId::new();
        let node_stopped = sample_installation(Phase::NodeStopped {
            attempt_id: attempt,
        });
        let stopping_node = sample_installation(Phase::StoppingNode {
            attempt_id: attempt,
        });
        let mut finishing = node_stopped.clone();
        finishing.phase = Phase::StoppingHub {
            attempt_id: attempt,
        };
        let mut finished = finishing.clone();
        finished.phase = Phase::Stopped {
            attempt_id: attempt,
        };
        assert!(same_hub(&node_stopped, &finishing));
        assert!(same_hub(&finishing, &finished));
        assert!(!same_hub(&finishing, &node_stopped));
        finished.phase = Phase::Stopped {
            attempt_id: LocalId::new(),
        };
        assert!(!same_hub(&node_stopped, &finished));
        assert!(!same_hub(&finishing, &finished));
        let mut reopened = node_stopped.clone();
        reopened.phase = Phase::Reopening {
            attempt_id: LocalId::new(),
        };
        if let Some(node) = reopened.node.as_mut() {
            node.launch_id = LocalId::new();
        }
        assert!(same_hub(&node_stopped, &reopened));
        let mut reopened_from_stopping = stopping_node.clone();
        reopened_from_stopping.phase = Phase::Reopening {
            attempt_id: LocalId::new(),
        };
        if let Some(node) = reopened_from_stopping.node.as_mut() {
            node.launch_id = LocalId::new();
        }
        assert!(same_hub(&stopping_node, &reopened_from_stopping));
        let mut rotated_in_reopening = reopened.clone();
        if let Some(node) = rotated_in_reopening.node.as_mut() {
            node.launch_id = LocalId::new();
        }
        assert!(!same_hub(&reopened, &rotated_in_reopening));

        let mut stopped_from_open = base.clone();
        stopped_from_open.phase = Phase::Stopped {
            attempt_id: LocalId::new(),
        };
        assert!(!same_hub(&base, &stopped_from_open));
        assert!(!same_hub(&stopped_from_open, &base));

        let mut replaced_hub = base.clone();
        replaced_hub.hub_launch_id = LocalId::new();
        assert!(!same_hub(&base, &replaced_hub));

        let mut moved_endpoint = base.clone();
        moved_endpoint.endpoint = "http://127.0.0.1:4243".to_owned();
        assert!(!same_hub(&base, &moved_endpoint));

        let mut moved_work_root = base.clone();
        if let Some(node) = moved_work_root.node.as_mut() {
            node.work_root = PathBuf::from("/tmp/other-work");
        }
        assert!(!same_hub(&base, &moved_work_root));

        let mut hub_only = base.clone();
        hub_only.node = None;
        let mut exchanging = base;
        if let Some(node) = exchanging.node.as_mut() {
            node.registration = Registration::Exchanging;
        }
        assert!(!same_hub(&hub_only, &exchanging));
    }

    #[test]
    fn same_enrollment_pins_node_and_rejects_exchanging_regressions() {
        use super::super::same_enrollment;

        let mut init = sample_installation(Phase::Initializing);
        init.hub = None;
        init.node = None;
        assert!(same_enrollment(&init, &init));

        let mut init_done = init.clone();
        init_done.hub = Some(HubPins {
            hub_id: HubId::new(),
            history_id: HistoryId::new(),
        });
        init_done.phase = Phase::Open;
        assert!(same_enrollment(&init, &init_done));

        let mut init_moved = init_done.clone();
        init_moved.endpoint = "http://127.0.0.1:4243".to_owned();
        assert!(!same_enrollment(&init, &init_moved));

        let mut init_other_launch = init_done.clone();
        init_other_launch.hub_launch_id = LocalId::new();
        assert!(!same_enrollment(&init, &init_other_launch));

        let mut init_other_id = init_done.clone();
        init_other_id.installation_id = LocalId::new();
        assert!(!same_enrollment(&init, &init_other_id));

        let mut init_with_node = init_done.clone();
        init_with_node.node = Some(LocalNode {
            launch_id: LocalId::new(),
            work_root: PathBuf::from("/tmp/test-work"),
            registration: Registration::Enrolling,
        });
        assert!(!same_enrollment(&init, &init_with_node));

        let mut init_stopped = init_done.clone();
        init_stopped.phase = Phase::Stopped {
            attempt_id: LocalId::new(),
        };
        assert!(!same_enrollment(&init, &init_stopped));

        let enrolled = sample_installation(Phase::Open);
        let mut hub_only = enrolled.clone();
        hub_only.node = None;
        assert!(same_enrollment(&hub_only, &hub_only));

        let mut enrolling = enrolled.clone();
        if let Some(node) = enrolling.node.as_mut() {
            node.registration = Registration::Enrolling;
        }
        let mut exchanging = enrolled.clone();
        if let Some(node) = exchanging.node.as_mut() {
            node.registration = Registration::Exchanging;
        }
        assert!(!same_enrollment(&hub_only, &enrolling));
        assert!(!same_enrollment(&hub_only, &exchanging));
        assert!(!same_enrollment(&hub_only, &enrolled));

        assert!(same_enrollment(&enrolling, &enrolling));
        assert!(same_enrollment(&enrolling, &exchanging));
        assert!(same_enrollment(&enrolling, &enrolled));
        assert!(!same_enrollment(&enrolling, &hub_only));

        let mut enrolling_drifted_root = enrolling.clone();
        if let Some(node) = enrolling_drifted_root.node.as_mut() {
            node.work_root = PathBuf::from("/tmp/other-work");
        }
        assert!(!same_enrollment(&enrolling, &enrolling_drifted_root));

        let mut enrolling_drifted_launch = enrolling.clone();
        if let Some(node) = enrolling_drifted_launch.node.as_mut() {
            node.launch_id = LocalId::new();
        }
        assert!(!same_enrollment(&enrolling, &enrolling_drifted_launch));

        assert!(same_enrollment(&exchanging, &exchanging));
        assert!(same_enrollment(&exchanging, &enrolled));
        assert!(!same_enrollment(&exchanging, &hub_only));
        assert!(same_enrollment(&exchanging, &enrolling));

        // Phase must stay Phase::Open during enrollment and on Open/Stopped installations.
        let mut stopped_none = hub_only.clone();
        stopped_none.phase = Phase::Stopped {
            attempt_id: LocalId::new(),
        };
        assert!(!same_enrollment(&hub_only, &stopped_none));
        assert!(!same_enrollment(&enrolling, &stopped_none));
        assert!(!same_enrollment(&exchanging, &stopped_none));
        assert!(!same_enrollment(&stopped_none, &hub_only));

        let mut checking_enrolled = enrolled.clone();
        checking_enrolled.phase = Phase::Checking {
            attempt_id: LocalId::new(),
        };
        assert!(!same_enrollment(&exchanging, &checking_enrolled));
        assert!(!same_enrollment(&enrolled, &checking_enrolled));

        let mut drifted_root = exchanging.clone();
        if let Some(node) = drifted_root.node.as_mut() {
            node.work_root = PathBuf::from("/tmp/other-work");
        }
        assert!(!same_enrollment(&exchanging, &drifted_root));

        let mut drifted_launch = exchanging.clone();
        if let Some(node) = drifted_launch.node.as_mut() {
            node.launch_id = LocalId::new();
        }
        assert!(!same_enrollment(&exchanging, &drifted_launch));

        let mut drifted_hub = exchanging.clone();
        drifted_hub.hub_launch_id = LocalId::new();
        assert!(!same_enrollment(&exchanging, &drifted_hub));

        assert!(same_enrollment(&enrolled, &enrolled));
        assert!(!same_enrollment(&enrolled, &hub_only));
        assert!(!same_enrollment(&enrolled, &exchanging));
        assert!(!same_enrollment(&enrolled, &enrolling));

        let mut other_node_id = enrolled.clone();
        if let Some(node) = other_node_id.node.as_mut() {
            node.registration = Registration::Enrolled {
                node_id: NodeId::new(),
            };
        }
        assert!(!same_enrollment(&enrolled, &other_node_id));

        let mut replaced_node_launch = enrolled.clone();
        if let Some(node) = replaced_node_launch.node.as_mut() {
            node.launch_id = LocalId::new();
        }
        assert!(!same_enrollment(&enrolled, &replaced_node_launch));

        // Detached Hub BeginReopen (StoppingNode|NodeStopped -> Reopening) legitimately rotates node.launch_id.
        let attempt = LocalId::new();
        let node_stopped = sample_installation(Phase::NodeStopped {
            attempt_id: attempt,
        });
        let mut reopened = node_stopped.clone();
        reopened.phase = Phase::Reopening {
            attempt_id: LocalId::new(),
        };
        if let Some(node) = reopened.node.as_mut() {
            node.launch_id = LocalId::new();
        }
        assert!(same_enrollment(&node_stopped, &reopened));

        let stopping_node = sample_installation(Phase::StoppingNode {
            attempt_id: attempt,
        });
        let mut reopened_from_stopping = stopping_node.clone();
        reopened_from_stopping.phase = Phase::Reopening {
            attempt_id: LocalId::new(),
        };
        if let Some(node) = reopened_from_stopping.node.as_mut() {
            node.launch_id = LocalId::new();
        }
        assert!(same_enrollment(&stopping_node, &reopened_from_stopping));
    }

    #[test]
    fn stale_cas_requires_same_hub_and_strict_node_open_phase()
    -> std::result::Result<(), InvalidState> {
        let attempt = LocalId::new();
        let expected = Phase::Frozen {
            attempt_id: attempt,
            expires_ns: 100,
            session: Some(SessionProof {
                epoch: 1,
                enqueued: 0,
            }),
        };
        let state = sample_installation(expected);

        let mut open = state.clone();
        open.phase = Phase::Open;
        let open_node_reply = conflict_reply(&state, Service::Node, Phase::Open)?;
        assert!(is_verified_stale_cas(
            &state,
            &open,
            Service::Node,
            &open_node_reply,
        ));

        // Node stale CAS rejects Hub launch replacement even when node launch_id matches.
        let mut replaced_hub = open.clone();
        replaced_hub.hub_launch_id = LocalId::new();
        assert!(!is_verified_stale_cas(
            &state,
            &replaced_hub,
            Service::Node,
            &open_node_reply,
        ));

        // Node stale CAS rejects non-Open phase mismatches (including Initializing auth conflicts).
        let mut checking = state.clone();
        checking.phase = Phase::Checking {
            attempt_id: LocalId::new(),
        };
        let checking_reply = conflict_reply(&state, Service::Node, checking.phase)?;
        assert!(!is_verified_stale_cas(
            &state,
            &checking,
            Service::Node,
            &checking_reply,
        ));

        // Hub stale CAS accepts legitimate phase transition, rejects same-phase and conflict rollbacks.
        let open_hub_reply = conflict_reply(&state, Service::Hub, Phase::Open)?;
        assert!(is_verified_stale_cas(
            &state,
            &open,
            Service::Hub,
            &open_hub_reply,
        ));

        let same_phase_reply = conflict_reply(&state, Service::Hub, expected)?;
        assert!(!is_verified_stale_cas(
            &state,
            &state,
            Service::Hub,
            &same_phase_reply,
        ));

        let mut failed_open = open;
        failed_open.last_failure = Some(Reason::IdentityConflict);
        assert!(!is_verified_stale_cas(
            &state,
            &failed_open,
            Service::Hub,
            &open_hub_reply,
        ));
        Ok(())
    }

    #[tokio::test]
    async fn wait_hub_open_rejects_late_ready_reply_past_deadline()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let _ = rustls::crypto::ring::default_provider().install_default();

        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let base = std::env::temp_dir().join(format!("efferian-cli-open-{}", LocalId::new()));
        let _cleanup = Cleanup(base.clone());
        let config = base.join("config");
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
            listener.local_addr()?.port()
        };
        let location = super::super::Location::resolve(&config).map_err(|r| format!("{r:?}"))?;
        let mut absent = false;
        let (_coordinator, instance, mut state) = location
            .create(port, None, None, &mut absent)
            .map_err(|r| format!("{r:?}"))?;
        state.hub = Some(HubPins {
            hub_id: HubId::new(),
            history_id: HistoryId::new(),
        });
        state.phase = Phase::Open;
        instance.dir.lock()?.write(&state.encode()?)?;

        let _hub_lock =
            efferian_platform::FileLock::acquire_exclusive(&location.root.join("hub/hub.lock"))?;
        let sock_path = location.root.join("hub.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path)?;
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))?;

        let body = serde_json::to_vec(&ControlReply {
            identity: state.identity(Service::Hub)?,
            endpoint: state.endpoint.clone(),
            phase: Phase::Open,
            admission: Admission::Open,
            reopen_required: false,
            ready: true,
            epoch: None,
            error: None,
        })?;
        let server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                tokio::time::sleep(Duration::from_millis(250)).await;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.write_all(&body).await;
            }
        });

        let started = tokio::time::Instant::now();
        let result = instance
            .wait_hub_open_within(&state, Deadline::with_timeout(Duration::from_millis(80)))
            .await;
        server.abort();
        assert_eq!(result, Err(Reason::Timeout));
        assert!(
            started.elapsed() < Duration::from_millis(220),
            "elapsed: {:?}",
            started.elapsed()
        );
        Ok(())
    }

    #[tokio::test]
    async fn shutdown_guards_reject_conflicts_and_skip_abort_on_identity_conflict()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::{fs::PermissionsExt, net::UnixListener as StdUnixListener};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let _ = rustls::crypto::ring::default_provider().install_default();

        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        struct TestEnv {
            _cleanup: Cleanup,
            location: super::super::Location,
            instance: Instance,
            state: Installation,
            _coordinator: efferian_platform::FileLock,
        }

        let new_env = |tag: &str,
                       with_node: bool|
         -> std::result::Result<TestEnv, Box<dyn std::error::Error>> {
            let base = std::env::temp_dir().join(format!("efferian-cli-{tag}-{}", LocalId::new()));
            let cleanup = Cleanup(base.clone());
            let config = base.join("config");
            let port = {
                let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
                listener.local_addr()?.port()
            };
            let location =
                super::super::Location::resolve(&config).map_err(|r| format!("{r:?}"))?;
            let mut absent = false;
            let (coordinator, instance, mut state) = location
                .create(port, None, None, &mut absent)
                .map_err(|r| format!("{r:?}"))?;
            state.hub = Some(HubPins {
                hub_id: HubId::new(),
                history_id: HistoryId::new(),
            });
            if with_node {
                state.node = Some(LocalNode {
                    launch_id: LocalId::new(),
                    work_root: base.join("work"),
                    registration: Registration::Enrolled {
                        node_id: NodeId::new(),
                    },
                });
            }
            state.phase = Phase::Open;
            instance.dir.lock()?.write(&state.encode()?)?;
            Ok(TestEnv {
                _cleanup: cleanup,
                location,
                instance,
                state,
                _coordinator: coordinator,
            })
        };

        // 1) Instance::abort rejects stray .h.sock and Hub-only occupied node.lock
        //    before touching hub.sock.
        {
            let mut env = new_env("abort", false)?;
            let attempt_id = LocalId::new();
            env.state.phase = Phase::Checking { attempt_id };
            env.instance.dir.lock()?.write(&env.state.encode()?)?;
            let _hub_lock = efferian_platform::FileLock::acquire_existing(
                &env.location.root.join("hub/hub.lock"),
            )?;

            let hub_stage = env.location.root.join(".h.sock");
            let bound = StdUnixListener::bind(&hub_stage)?;
            std::fs::set_permissions(&hub_stage, std::fs::Permissions::from_mode(0o600))?;
            assert_eq!(
                env.instance
                    .abort(&env.state, attempt_id, Reason::Interrupted)
                    .await,
                Err(Reason::IdentityConflict)
            );
            drop(bound);
            std::fs::remove_file(&hub_stage)?;

            let foreign_node_lock = efferian_platform::FileLock::acquire_existing(
                &env.location.root.join("node/node.lock"),
            )?;
            assert_eq!(
                env.instance
                    .abort(&env.state, attempt_id, Reason::Interrupted)
                    .await,
                Err(Reason::IdentityConflict)
            );
            drop(foreign_node_lock);
            assert_eq!(
                env.instance.state().map_err(|r| format!("{r:?}"))?.phase,
                env.state.phase
            );

            // Paired installation with occupied node.lock and stray .n.sock also
            // fails closed before touching hub.sock.
            let mut env2 = new_env("abort-paired", true)?;
            let attempt2 = LocalId::new();
            env2.state.phase = Phase::Checking {
                attempt_id: attempt2,
            };
            env2.instance.dir.lock()?.write(&env2.state.encode()?)?;
            let _hub_lock2 = efferian_platform::FileLock::acquire_existing(
                &env2.location.root.join("hub/hub.lock"),
            )?;
            let _node_lock2 = efferian_platform::FileLock::acquire_existing(
                &env2.location.root.join("node/node.lock"),
            )?;
            let node_stage2 = env2.location.root.join(".n.sock");
            let bound2 = StdUnixListener::bind(&node_stage2)?;
            std::fs::set_permissions(&node_stage2, std::fs::Permissions::from_mode(0o600))?;
            assert_eq!(
                env2.instance
                    .abort(&env2.state, attempt2, Reason::Interrupted)
                    .await,
                Err(Reason::IdentityConflict)
            );
            drop(bound2);
            std::fs::remove_file(&node_stage2)?;
            assert_eq!(
                env2.instance.state().map_err(|r| format!("{r:?}"))?.phase,
                env2.state.phase
            );

            // Paired installation whose node.sock returns malformed JSON (`{}\n`)
            // while node.lock is held must fail closed with VerificationFailed
            // before sending AbortCheck to Hub.
            let node_sock2 = env2.location.root.join("node.sock");
            let bad_node = tokio::net::UnixListener::bind(&node_sock2)?;
            std::fs::set_permissions(&node_sock2, std::fs::Permissions::from_mode(0o600))?;
            let bad_node_task = tokio::spawn(async move {
                if let Ok((mut stream, _)) = bad_node.accept().await {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream.write_all(b"{}\n").await;
                }
            });
            assert_eq!(
                env2.instance
                    .abort(&env2.state, attempt2, Reason::Interrupted)
                    .await,
                Err(Reason::VerificationFailed)
            );
            bad_node_task.abort();
            std::fs::remove_file(&node_sock2)?;
        }

        // 2) Instance::stop_node_if_idle rejects stray .h.sock and .n.sock while
        //    node.lock is held and node.sock is actively serving, without ever
        //    sending StopIfIdle to the Node socket.
        {
            let mut env = new_env("stop-node", true)?;
            env.state.phase = Phase::Frozen {
                attempt_id: LocalId::new(),
                expires_ns: u64::MAX,
                session: Some(SessionProof {
                    epoch: 1,
                    enqueued: 0,
                }),
            };
            env.instance.dir.lock()?.write(&env.state.encode()?)?;
            let _node_lock = efferian_platform::FileLock::acquire_existing(
                &env.location.root.join("node/node.lock"),
            )?;
            let node_sock = env.location.root.join("node.sock");
            let node_listener = tokio::net::UnixListener::bind(&node_sock)?;
            std::fs::set_permissions(&node_sock, std::fs::Permissions::from_mode(0o600))?;
            let node_requests = Arc::new(AtomicUsize::new(0));
            let node_requests_for_server = Arc::clone(&node_requests);
            let node_server = tokio::spawn(async move {
                while let Ok((mut stream, _)) = node_listener.accept().await {
                    node_requests_for_server.fetch_add(1, Ordering::SeqCst);
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                }
            });

            for stage in [".h.sock", ".n.sock"] {
                let path = env.location.root.join(stage);
                let bound = StdUnixListener::bind(&path)?;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
                assert_eq!(
                    env.instance.stop_node_if_idle(&env.state).await,
                    Err(Reason::IdentityConflict)
                );
                drop(bound);
                std::fs::remove_file(&path)?;
            }
            node_server.abort();
            assert_eq!(
                node_requests.load(Ordering::SeqCst),
                0,
                "stop_node_if_idle must not contact node.sock while .h.sock or .n.sock exists"
            );
        }

        // 3) Instance::begin_stop does NOT call abort() when propose() fails
        //    with IdentityConflict (HTTP 409 from Hub on Freeze).
        {
            let env = new_env("begin-stop", false)?;
            let _hub_lock = efferian_platform::FileLock::acquire_existing(
                &env.location.root.join("hub/hub.lock"),
            )?;
            let sock_path = env.location.root.join("hub.sock");
            let listener = tokio::net::UnixListener::bind(&sock_path)?;
            std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))?;

            let requests = Arc::new(AtomicUsize::new(0));
            let requests_for_server = Arc::clone(&requests);
            let inspect_body = serde_json::to_vec(&ControlReply {
                identity: env.state.identity(Service::Hub)?,
                endpoint: env.state.endpoint.clone(),
                phase: Phase::Open,
                admission: Admission::Open,
                reopen_required: false,
                ready: true,
                epoch: None,
                error: None,
            })?;
            let server = tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let count = requests_for_server.fetch_add(1, Ordering::SeqCst) + 1;
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let response = if count == 1 {
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            inspect_body.len()
                        )
                    } else {
                        "HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_owned()
                    };
                    let _ = stream.write_all(response.as_bytes()).await;
                    if count == 1 {
                        let _ = stream.write_all(&inspect_body).await;
                    }
                }
            });

            let result = env.instance.begin_stop(&env.state).await;
            server.abort();
            assert_eq!(result, Err(Reason::IdentityConflict));
            assert_eq!(
                requests.load(Ordering::SeqCst),
                2,
                "begin_stop must send Inspect + Freeze and never send AbortCheck after IdentityConflict"
            );
            assert!(matches!(
                env.instance.state().map_err(|r| format!("{r:?}"))?.phase,
                Phase::Checking { .. }
            ));
        }

        // 4) Instance::propose on Hub-only installation checks node.lock before
        //    sending Hub-only Finish (never dispatches Finish when occupied).
        {
            let mut env = new_env("hub-only-finish", false)?;
            let attempt_id = LocalId::new();
            env.state.phase = Phase::Checking { attempt_id };
            env.instance.dir.lock()?.write(&env.state.encode()?)?;
            let _hub_lock = efferian_platform::FileLock::acquire_existing(
                &env.location.root.join("hub/hub.lock"),
            )?;
            let sock_path = env.location.root.join("hub.sock");
            let listener = tokio::net::UnixListener::bind(&sock_path)?;
            std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))?;

            let requests = Arc::new(AtomicUsize::new(0));
            let requests_for_server = Arc::clone(&requests);
            let dir_for_server = env.instance.dir.clone();
            let state_for_server = env.state.clone();
            let node_lock_path = env.location.root.join("node/node.lock");
            let server = tokio::spawn(async move {
                let mut _held_node_locks = Vec::new();
                while let Ok((mut stream, _)) = listener.accept().await {
                    let count = requests_for_server.fetch_add(1, Ordering::SeqCst) + 1;
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    if count == 1 {
                        let mut frozen = state_for_server.clone();
                        frozen.phase = Phase::Frozen {
                            attempt_id,
                            expires_ns: u64::MAX,
                            session: None,
                        };
                        if let Ok(guard) = dir_for_server.lock()
                            && let Ok(bytes) = frozen.encode()
                        {
                            let _ = guard.write(&bytes);
                        }
                        if let Ok(lock) =
                            efferian_platform::FileLock::acquire_existing(&node_lock_path)
                        {
                            _held_node_locks.push(lock);
                        }
                        let Ok(identity) = frozen.identity(Service::Hub) else {
                            return;
                        };
                        let Ok(body) = serde_json::to_vec(&ControlReply {
                            identity,
                            endpoint: frozen.endpoint.clone(),
                            phase: frozen.phase,
                            admission: Admission::Closed,
                            reopen_required: false,
                            ready: true,
                            epoch: None,
                            error: None,
                        }) else {
                            return;
                        };
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(response.as_bytes()).await;
                        let _ = stream.write_all(&body).await;
                    } else {
                        let response = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(response.as_bytes()).await;
                    }
                }
            });

            let result = env.instance.propose(&env.state, attempt_id).await;
            server.abort();
            assert_eq!(result, Err(Reason::IdentityConflict));
            assert_eq!(
                requests.load(Ordering::SeqCst),
                1,
                "Hub-only propose must reject occupied node.lock before sending Finish"
            );
        }

        // 4b) Hub-only Finish retry inside send_hub_mutation after HTTP 503
        //     re-checks node.lock before sending a second Finish attempt.
        {
            let mut env = new_env("hub-only-finish-retry", false)?;
            let attempt_id = LocalId::new();
            env.state.phase = Phase::Frozen {
                attempt_id,
                expires_ns: u64::MAX,
                session: None,
            };
            env.instance.dir.lock()?.write(&env.state.encode()?)?;
            let _hub_lock = efferian_platform::FileLock::acquire_existing(
                &env.location.root.join("hub/hub.lock"),
            )?;
            let sock_path = env.location.root.join("hub.sock");
            let listener = tokio::net::UnixListener::bind(&sock_path)?;
            std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))?;

            let requests = Arc::new(AtomicUsize::new(0));
            let requests_for_server = Arc::clone(&requests);
            let node_lock_path = env.location.root.join("node/node.lock");
            let server = tokio::spawn(async move {
                let mut _held_node_locks = Vec::new();
                while let Ok((mut stream, _)) = listener.accept().await {
                    let count = requests_for_server.fetch_add(1, Ordering::SeqCst) + 1;
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    if count == 1
                        && let Ok(lock) =
                            efferian_platform::FileLock::acquire_existing(&node_lock_path)
                    {
                        _held_node_locks.push(lock);
                    }
                    let response = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(response.as_bytes()).await;
                }
            });

            let result = env
                .instance
                .send_hub_mutation(
                    &env.state,
                    Control::Finish {
                        expected: env.state.phase,
                    },
                )
                .await;
            server.abort();
            assert_eq!(result, Err(Reason::IdentityConflict));
            assert_eq!(
                requests.load(Ordering::SeqCst),
                1,
                "send_hub_mutation must not retry Hub-only Finish once node.lock is occupied"
            );
        }

        // 5) Report::error maps transient VerificationFailed to State::Degraded
        //    (preserving failed_command's original reason), classify_state_lock
        //    separates contention/transient I/O from permanent lock tampering,
        //    and state_for_after preserves an already-proved IdentityConflict.
        {
            use super::super::status::Report;
            use efferian_platform::PlatformError;

            let mut degraded = Report::error(Reason::VerificationFailed);
            let degraded_json = serde_json::to_value(&degraded)?;
            assert_eq!(degraded_json["state"], "degraded");
            assert_eq!(degraded_json["reason"], "verification_failed");
            degraded.failed_command(Reason::Busy, false);
            let degraded_after = serde_json::to_value(&degraded)?;
            assert_eq!(degraded_after["state"], "degraded");
            assert_eq!(degraded_after["reason"], "busy");

            // Degraded existing installation failing with AddressInUse must NOT
            // recommend `local up --init`, whereas an actually Absent one does.
            let mut degraded_port = Report::error(Reason::VerificationFailed);
            degraded_port.failed_command(Reason::AddressInUse, false);
            let degraded_port_json = serde_json::to_value(&degraded_port)?;
            assert_eq!(degraded_port_json["state"], "conflict");
            assert_eq!(
                degraded_port_json["next"],
                "free the configured loopback address, then run local up"
            );
            let mut absent_port = Report::absent();
            absent_port.failed_command(Reason::AddressInUse, false);
            let absent_port_json = serde_json::to_value(&absent_port)?;
            assert_eq!(absent_port_json["state"], "conflict");
            assert_eq!(
                absent_port_json["next"],
                "choose a free port, then run local up --init"
            );

            let mut conflict = Report::error(Reason::IdentityConflict);
            let conflict_json = serde_json::to_value(&conflict)?;
            assert_eq!(conflict_json["state"], "conflict");
            conflict.failed_command(Reason::Busy, false);
            let conflict_after = serde_json::to_value(&conflict)?;
            assert_eq!(conflict_after["state"], "conflict");
            assert_eq!(conflict_after["reason"], "identity_conflict");
            conflict.failed_command(Reason::AddressInUse, false);
            let conflict_port = serde_json::to_value(&conflict)?;
            assert_eq!(conflict_port["state"], "conflict");
            assert_eq!(conflict_port["reason"], "identity_conflict");
            assert_eq!(
                conflict_port["next"],
                "verify ownership, permissions and installation identity"
            );

            let contended = PlatformError::LockContended {
                path: PathBuf::from("/tmp/state.lock"),
            };
            assert_eq!(
                super::super::classify_state_lock(&contended, Reason::Interrupted),
                Reason::Interrupted
            );
            assert_eq!(
                super::super::classify_state_lock(&contended, Reason::VerificationFailed),
                Reason::VerificationFailed
            );
            let transient_eio = PlatformError::Io {
                operation: "open_lock",
                path: Some(PathBuf::from("/tmp/state.lock")),
                source: std::io::Error::from_raw_os_error(libc::EIO),
            };
            assert_eq!(
                super::super::classify_state_lock(&transient_eio, Reason::Interrupted),
                Reason::VerificationFailed
            );
            let tampered = PlatformError::LockFileChanged {
                path: PathBuf::from("/tmp/state.lock"),
            };
            assert_eq!(
                super::super::classify_state_lock(&tampered, Reason::Interrupted),
                Reason::IdentityConflict
            );
            let transient_emfile = PlatformError::Io {
                operation: "validate_path",
                path: Some(PathBuf::from("/tmp/work")),
                source: std::io::Error::from_raw_os_error(libc::EMFILE),
            };
            assert_eq!(
                super::super::classify_root_error(&transient_emfile),
                Reason::VerificationFailed
            );
            assert_eq!(
                super::super::classify_root_error(&tampered),
                Reason::InvalidRoot
            );

            // resolve_post_rpc_state must preserve proved IdentityConflict even
            // when post-RPC state verification fails (for instance on a transient
            // VerificationFailed or mismatched read).
            let env = new_env("preserve-conflict-after-rpc", false)?;
            assert_eq!(
                super::super::resolve_post_rpc_state(Err(Reason::VerificationFailed), true),
                Err(Reason::IdentityConflict)
            );
            assert_eq!(
                super::super::resolve_post_rpc_state(Err(Reason::VerificationFailed), false),
                Err(Reason::VerificationFailed)
            );
            assert_eq!(
                super::super::resolve_post_rpc_state(Ok(env.state.clone()), true),
                Ok(env.state)
            );
        }

        // 6a) ready_epoch uses 1-FD check_service_lock on post-check so
        //     replacing node.lock with an unlocked foreign 0600 file reports
        //     IdentityConflict, while cleanly releasing the original node.lock
        //     still reports NodeUnavailable.
        {
            for replace_with_foreign in [true, false] {
                let name = if replace_with_foreign { "re-f" } else { "re-c" };
                let env = new_env(name, true)?;
                let _hub_lock = efferian_platform::FileLock::acquire_existing(
                    &env.location.root.join("hub/hub.lock"),
                )?;
                let node_lock_path = env.location.root.join("node/node.lock");
                let node_lock = efferian_platform::FileLock::acquire_existing(&node_lock_path)?;

                let hub_sock = env.location.root.join("hub.sock");
                let hub_listener = tokio::net::UnixListener::bind(&hub_sock)?;
                std::fs::set_permissions(&hub_sock, std::fs::Permissions::from_mode(0o600))?;
                let node_sock = env.location.root.join("node.sock");
                let node_listener = tokio::net::UnixListener::bind(&node_sock)?;
                std::fs::set_permissions(&node_sock, std::fs::Permissions::from_mode(0o600))?;

                let hub_state = env.state.clone();
                let hub_server = tokio::spawn(async move {
                    if let Ok((mut stream, _)) = hub_listener.accept().await {
                        let mut buf = [0u8; 4096];
                        let _ = stream.read(&mut buf).await;
                        let Ok(identity) = hub_state.identity(Service::Hub) else {
                            return;
                        };
                        let Ok(body) = serde_json::to_vec(&ControlReply {
                            identity,
                            endpoint: hub_state.endpoint.clone(),
                            phase: hub_state.phase,
                            admission: Admission::Open,
                            reopen_required: false,
                            ready: true,
                            epoch: Some(7),
                            error: None,
                        }) else {
                            return;
                        };
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(response.as_bytes()).await;
                        let _ = stream.write_all(&body).await;
                    }
                });

                let node_state = env.state.clone();
                let retained_lock = env.location.root.join("node/node.lock.old");
                let retained_for_cleanup = retained_lock.clone();
                let node_lock_for_server = node_lock_path.clone();
                let node_server = tokio::spawn(async move {
                    let mut node_lock = Some(node_lock);
                    let accepted = node_listener.accept().await;
                    drop(node_listener);
                    if let Ok((mut stream, _)) = accepted {
                        let mut buf = [0u8; 4096];
                        let _ = stream.read(&mut buf).await;
                        drop(node_lock.take());
                        if replace_with_foreign {
                            let _ = std::fs::rename(&node_lock_for_server, &retained_lock);
                            if let Ok(foreign) = efferian_platform::FileLock::acquire_exclusive(
                                &node_lock_for_server,
                            ) {
                                drop(foreign);
                            }
                        }
                        let Ok(identity) = node_state.identity(Service::Node) else {
                            return;
                        };
                        let Ok(mut body) = serde_json::to_vec(&ControlReply {
                            identity,
                            endpoint: node_state.endpoint.clone(),
                            phase: node_state.phase,
                            admission: Admission::Open,
                            reopen_required: false,
                            ready: true,
                            epoch: Some(7),
                            error: None,
                        }) else {
                            return;
                        };
                        body.push(b'\n');
                        let _ = stream.write_all(&body).await;
                    }
                });

                let result = env.instance.ready_epoch(&env.state).await;
                hub_server.abort();
                node_server.abort();
                let _ = std::fs::remove_file(&retained_for_cleanup);
                let expected_reason = if replace_with_foreign {
                    Reason::IdentityConflict
                } else {
                    Reason::NodeUnavailable
                };
                assert_eq!(result, Err(expected_reason));
            }

            // 6a2) ready_epoch still catches deleted node.sock as
            //      IdentityConflict when original node.lock stays Locked and
            //      Inspect replies ready=false, epoch=None.
            let env = new_env("re-u", true)?;
            let _hub_lock = efferian_platform::FileLock::acquire_existing(
                &env.location.root.join("hub/hub.lock"),
            )?;
            let _node_lock = efferian_platform::FileLock::acquire_existing(
                &env.location.root.join("node/node.lock"),
            )?;
            let hub_sock = env.location.root.join("hub.sock");
            let hub_listener = tokio::net::UnixListener::bind(&hub_sock)?;
            std::fs::set_permissions(&hub_sock, std::fs::Permissions::from_mode(0o600))?;
            let node_sock = env.location.root.join("node.sock");
            let node_listener = tokio::net::UnixListener::bind(&node_sock)?;
            std::fs::set_permissions(&node_sock, std::fs::Permissions::from_mode(0o600))?;

            let hub_state = env.state.clone();
            let hub_server = tokio::spawn(async move {
                if let Ok((mut stream, _)) = hub_listener.accept().await {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let Ok(identity) = hub_state.identity(Service::Hub) else {
                        return;
                    };
                    let Ok(body) = serde_json::to_vec(&ControlReply {
                        identity,
                        endpoint: hub_state.endpoint.clone(),
                        phase: hub_state.phase,
                        admission: Admission::Open,
                        reopen_required: false,
                        ready: true,
                        epoch: Some(7),
                        error: None,
                    }) else {
                        return;
                    };
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                }
            });

            let node_state = env.state.clone();
            let node_sock_for_server = node_sock.clone();
            let node_server = tokio::spawn(async move {
                let accepted = node_listener.accept().await;
                drop(node_listener);
                if let Ok((mut stream, _)) = accepted {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let _ = std::fs::remove_file(&node_sock_for_server);
                    let Ok(identity) = node_state.identity(Service::Node) else {
                        return;
                    };
                    let Ok(mut body) = serde_json::to_vec(&ControlReply {
                        identity,
                        endpoint: node_state.endpoint.clone(),
                        phase: node_state.phase,
                        admission: Admission::Open,
                        reopen_required: false,
                        ready: false,
                        epoch: None,
                        error: None,
                    }) else {
                        return;
                    };
                    body.push(b'\n');
                    let _ = stream.write_all(&body).await;
                }
            });

            let result = env.instance.ready_epoch(&env.state).await;
            hub_server.abort();
            node_server.abort();
            assert_eq!(result, Err(Reason::IdentityConflict));

            // 6a3) Deterministic startup-rotation & pinning coverage for
            //      ready_epoch_with / ready_epoch / ensure_node:
            //      (a) Window A: live .n.sock on stale node.sock is rejected
            //          by strict ready_epoch(false), tolerated on
            //          NodeUnavailable by ready_epoch_with(true) (recording
            //          SocketPin::Observed), rejected on VerificationFailed,
            //          and removing node.sock afterwards while node.lock stays
            //          Locked immediately returns IdentityConflict.
            //      (b) Window B (zero-sleep deterministic via live S_old
            //          listener): strict ready_epoch(false) rejects rotation;
            //          ready_epoch_with(true) rejects rotation paired with
            //          VerificationFailed; benign rotation pins
            //          Confirmed(S_new) in one transition, confirms on
            //          ready=false, and rejects in-flight substitution,
            //          between-poll substitution, and between-poll NotFound.
            //      (c) ensure_node refuses a swapped unlocked foreign
            //          node.lock once node.lock was pinned for this launch_id.
            let spawn_hub = |root: &std::path::Path,
                             state: &Installation|
             -> std::result::Result<
                tokio::task::JoinHandle<()>,
                Box<dyn std::error::Error>,
            > {
                let hub_sock = root.join("hub.sock");
                let hub_listener = tokio::net::UnixListener::bind(&hub_sock)?;
                std::fs::set_permissions(&hub_sock, std::fs::Permissions::from_mode(0o600))?;
                let hub_state = state.clone();
                Ok(tokio::spawn(async move {
                    while let Ok((mut stream, _)) = hub_listener.accept().await {
                        let mut buf = [0u8; 4096];
                        let _ = stream.read(&mut buf).await;
                        let Ok(identity) = hub_state.identity(Service::Hub) else {
                            return;
                        };
                        let Ok(body) = serde_json::to_vec(&ControlReply {
                            identity,
                            endpoint: hub_state.endpoint.clone(),
                            phase: hub_state.phase,
                            admission: Admission::Open,
                            reopen_required: false,
                            ready: true,
                            epoch: Some(7),
                            error: None,
                        }) else {
                            return;
                        };
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(response.as_bytes()).await;
                        let _ = stream.write_all(&body).await;
                    }
                }))
            };

            // (a) Window A + negative contrast (false) + VerificationFailed +
            //     post-Window-A NotFound while Locked.
            {
                let env = new_env("re-a", true)?;
                let _hub_lock = efferian_platform::FileLock::acquire_existing(
                    &env.location.root.join("hub/hub.lock"),
                )?;
                let _node_lock = efferian_platform::FileLock::acquire_existing(
                    &env.location.root.join("node/node.lock"),
                )?;
                let hub_server = spawn_hub(&env.location.root, &env.state)?;
                let node_sock = env.location.root.join("node.sock");
                let stale_listener = StdUnixListener::bind(&node_sock)?;
                std::fs::set_permissions(&node_sock, std::fs::Permissions::from_mode(0o600))?;
                drop(stale_listener);
                let node_stage = env.location.root.join(".n.sock");
                let live_stage = StdUnixListener::bind(&node_stage)?;
                std::fs::set_permissions(&node_stage, std::fs::Permissions::from_mode(0o600))?;

                // Strict mode (allow_startup_rotation = false) rejects Window A.
                assert_eq!(
                    env.instance.ready_epoch(&env.state).await,
                    Err(Reason::IdentityConflict)
                );

                // Startup mode tolerates Window A on NodeUnavailable and pins
                // lock_inode + SocketPin::Observed.
                let env_allow = new_env("re-a2", true)?;
                let _hub_lock2 = efferian_platform::FileLock::acquire_existing(
                    &env_allow.location.root.join("hub/hub.lock"),
                )?;
                let node_lock2 = efferian_platform::FileLock::acquire_existing(
                    &env_allow.location.root.join("node/node.lock"),
                )?;
                let node_lock2_inode = node_lock2.inode()?;
                let hub_server2 = spawn_hub(&env_allow.location.root, &env_allow.state)?;
                let node_sock2 = env_allow.location.root.join("node.sock");
                let stale2 = StdUnixListener::bind(&node_sock2)?;
                std::fs::set_permissions(&node_sock2, std::fs::Permissions::from_mode(0o600))?;
                drop(stale2);
                let (_, stale2_inode) = env_allow
                    .instance
                    .dir
                    .verify_socket_with_inode("node.sock")?;
                let node_stage2 = env_allow.location.root.join(".n.sock");
                let live_stage2 = StdUnixListener::bind(&node_stage2)?;
                std::fs::set_permissions(&node_stage2, std::fs::Permissions::from_mode(0o600))?;
                assert_eq!(
                    env_allow
                        .instance
                        .ready_epoch_with(&env_allow.state, true)
                        .await,
                    Err(Reason::NodeUnavailable)
                );
                let launch_id2 = env_allow.state.node.as_ref().ok_or("node")?.launch_id;
                assert_eq!(
                    env_allow.instance.lock_inode_pin(Service::Node),
                    Some(node_lock2_inode)
                );
                assert_eq!(
                    env_allow.instance.node_socket_pin(launch_id2),
                    crate::local::SocketPin::Observed(stale2_inode)
                );

                // Deleting node.sock after Window A while node.lock stays
                // Locked must immediately return IdentityConflict (not retry).
                // Move to a backup path so the kernel cannot reuse stale2_inode
                // on the subsequent bind.
                let retained_stale2 = env_allow.location.root.join("node.sock.stale");
                std::fs::rename(&node_sock2, &retained_stale2)?;
                assert_eq!(
                    env_allow
                        .instance
                        .ready_epoch_with(&env_allow.state, true)
                        .await,
                    Err(Reason::IdentityConflict)
                );
                // Rebinding a rotated stale socket S1 while .n.sock is still
                // live promotes Observed(stale2) -> Confirmed(S1) and fails
                // immediately on the live .n.sock (no second startup rotation).
                let rotated_stale = StdUnixListener::bind(&node_sock2)?;
                std::fs::set_permissions(&node_sock2, std::fs::Permissions::from_mode(0o600))?;
                drop(rotated_stale);
                let (_, s1_inode) = env_allow
                    .instance
                    .dir
                    .verify_socket_with_inode("node.sock")?;
                assert_ne!(s1_inode, stale2_inode);
                assert_eq!(
                    env_allow
                        .instance
                        .ready_epoch_with(&env_allow.state, true)
                        .await,
                    Err(Reason::IdentityConflict)
                );
                assert_eq!(
                    env_allow.instance.lock_inode_pin(Service::Node),
                    Some(node_lock2_inode)
                );
                assert_eq!(
                    env_allow.instance.node_socket_pin(launch_id2),
                    crate::local::SocketPin::Confirmed(s1_inode)
                );
                drop(live_stage2);
                let _ = std::fs::remove_file(&node_stage2);
                let _ = std::fs::remove_file(&retained_stale2);
                hub_server2.abort();

                // Live listener returning VerificationFailed alongside live
                // .n.sock must return IdentityConflict even in startup mode on
                // a fresh unconfirmed Instance (confirmed_socket == None).
                drop(live_stage);
                let _ = std::fs::remove_file(&node_stage);
                hub_server.abort();

                let env3 = new_env("re-a3", true)?;
                let _hub_lock3 = efferian_platform::FileLock::acquire_existing(
                    &env3.location.root.join("hub/hub.lock"),
                )?;
                let node_lock3 = efferian_platform::FileLock::acquire_existing(
                    &env3.location.root.join("node/node.lock"),
                )?;
                let node_lock3_inode = node_lock3.inode()?;
                let hub_server3 = spawn_hub(&env3.location.root, &env3.state)?;
                let node_sock3 = env3.location.root.join("node.sock");
                let bad_listener = tokio::net::UnixListener::bind(&node_sock3)?;
                std::fs::set_permissions(&node_sock3, std::fs::Permissions::from_mode(0o600))?;
                let (_, bad_inode) = env3.instance.dir.verify_socket_with_inode("node.sock")?;
                let node_stage3 = env3.location.root.join(".n.sock");
                let live_stage3 = StdUnixListener::bind(&node_stage3)?;
                std::fs::set_permissions(&node_stage3, std::fs::Permissions::from_mode(0o600))?;
                let bad_server = tokio::spawn(async move {
                    if let Ok((mut stream, _)) = bad_listener.accept().await {
                        let mut buf = [0u8; 4096];
                        let _ = stream.read(&mut buf).await;
                        let _ = stream.write_all(b"not-json\n").await;
                    }
                });
                assert_eq!(
                    env3.instance.ready_epoch_with(&env3.state, true).await,
                    Err(Reason::IdentityConflict)
                );
                let launch_id3 = env3.state.node.as_ref().ok_or("node")?.launch_id;
                assert_eq!(
                    env3.instance.lock_inode_pin(Service::Node),
                    Some(node_lock3_inode)
                );
                assert_eq!(
                    env3.instance.node_socket_pin(launch_id3),
                    crate::local::SocketPin::Observed(bad_inode)
                );
                bad_server.abort();
                drop(live_stage3);
                let _ = std::fs::remove_file(&node_stage3);
                hub_server3.abort();
            }

            // (b) Window B (100% deterministic, zero sleep): live S_old accepts
            //     attempt 0, drops its listening fd so bind_socket sees a stale
            //     path, atomically publishes S_new via bind_socket("node.sock"),
            //     then closes attempt 0 with EOF so Inspect retries onto S_new.
            //     First verify strict ready_epoch(false) rejects Window B.
            {
                let env = new_env("re-b0", true)?;
                let _hub_lock = efferian_platform::FileLock::acquire_existing(
                    &env.location.root.join("hub/hub.lock"),
                )?;
                let _node_lock = efferian_platform::FileLock::acquire_existing(
                    &env.location.root.join("node/node.lock"),
                )?;
                let hub_server = spawn_hub(&env.location.root, &env.state)?;
                let node_sock = env.location.root.join("node.sock");
                let old_listener = tokio::net::UnixListener::bind(&node_sock)?;
                std::fs::set_permissions(&node_sock, std::fs::Permissions::from_mode(0o600))?;
                let (_, s_old_inode) = env.instance.dir.verify_socket_with_inode("node.sock")?;
                let dir_for_bind = efferian_platform::LocalDir::open(&env.location.root)?;
                let (bound_tx, mut bound_rx) = tokio::sync::oneshot::channel::<(u64, u64)>();
                let rotator = tokio::spawn(async move {
                    let Ok((mut stream, _)) = old_listener.accept().await else {
                        return;
                    };
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    drop(old_listener);
                    let Ok((new_std, new_inode)) = dir_for_bind.bind_socket("node.sock") else {
                        return;
                    };
                    let _ = bound_tx.send(new_inode);
                    drop(stream);
                    let Ok(new_listener) = tokio::net::UnixListener::from_std(new_std) else {
                        return;
                    };
                    let _ = new_listener.accept().await;
                });
                assert_eq!(
                    env.instance.ready_epoch(&env.state).await,
                    Err(Reason::IdentityConflict)
                );
                let s_new_inode = bound_rx.try_recv()?;
                assert_ne!(s_new_inode, s_old_inode);
                rotator.abort();
                hub_server.abort();
            }

            // (b2) Window B paired with VerificationFailed must fail with
            //      IdentityConflict rather than retrying as NodeUnavailable.
            {
                let env = new_env("re-b1", true)?;
                let _hub_lock = efferian_platform::FileLock::acquire_existing(
                    &env.location.root.join("hub/hub.lock"),
                )?;
                let _node_lock = efferian_platform::FileLock::acquire_existing(
                    &env.location.root.join("node/node.lock"),
                )?;
                let hub_server = spawn_hub(&env.location.root, &env.state)?;
                let node_sock = env.location.root.join("node.sock");
                let old_listener = tokio::net::UnixListener::bind(&node_sock)?;
                std::fs::set_permissions(&node_sock, std::fs::Permissions::from_mode(0o600))?;
                let (_, s_old_inode) = env.instance.dir.verify_socket_with_inode("node.sock")?;
                let dir_for_bind = efferian_platform::LocalDir::open(&env.location.root)?;
                let (bound_tx, mut bound_rx) = tokio::sync::oneshot::channel::<(u64, u64)>();
                let rotator = tokio::spawn(async move {
                    let Ok((mut stream, _)) = old_listener.accept().await else {
                        return;
                    };
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    drop(old_listener);
                    let Ok((_new_std, new_inode)) = dir_for_bind.bind_socket("node.sock") else {
                        return;
                    };
                    let _ = bound_tx.send(new_inode);
                    let _ = stream.write_all(b"not-json\n").await;
                });
                assert_eq!(
                    env.instance.ready_epoch_with(&env.state, true).await,
                    Err(Reason::IdentityConflict)
                );
                let s_new_inode = bound_rx.try_recv()?;
                assert_ne!(s_new_inode, s_old_inode);
                rotator.abort();
                hub_server.abort();
            }

            // (b3) Benign Window B rotates S_old -> S_new deterministically,
            //      pins Confirmed(S_new) immediately, accepts ready=false on
            //      poll 2, then rejects in-flight substitution (S_new -> S_evil),
            //      between-poll substitution, and between-poll NotFound.
            {
                let env = new_env("re-s", true)?;
                let _hub_lock = efferian_platform::FileLock::acquire_existing(
                    &env.location.root.join("hub/hub.lock"),
                )?;
                let node_lock = efferian_platform::FileLock::acquire_existing(
                    &env.location.root.join("node/node.lock"),
                )?;
                let node_lock_inode = node_lock.inode()?;
                let hub_server = spawn_hub(&env.location.root, &env.state)?;
                let node_sock = env.location.root.join("node.sock");
                let retained_new = env.location.root.join("node.sock.new");
                let old_listener = tokio::net::UnixListener::bind(&node_sock)?;
                std::fs::set_permissions(&node_sock, std::fs::Permissions::from_mode(0o600))?;
                let (_, s_old_inode) = env.instance.dir.verify_socket_with_inode("node.sock")?;
                let dir_for_bind = efferian_platform::LocalDir::open(&env.location.root)?;
                let node_state = env.state.clone();
                let node_sock_for_swap = node_sock.clone();
                let retained_for_swap = retained_new.clone();
                let (bound_tx, mut bound_rx) = tokio::sync::oneshot::channel::<(u64, u64)>();
                let (evil_tx, mut evil_rx) = tokio::sync::oneshot::channel::<StdUnixListener>();
                let node_server = tokio::spawn(async move {
                    let Ok(identity) = node_state.identity(Service::Node) else {
                        return;
                    };
                    let Ok(mut body) = serde_json::to_vec(&ControlReply {
                        identity,
                        endpoint: node_state.endpoint.clone(),
                        phase: node_state.phase,
                        admission: Admission::Open,
                        reopen_required: false,
                        ready: false,
                        epoch: None,
                        error: None,
                    }) else {
                        return;
                    };
                    body.push(b'\n');

                    // Poll 1: accept on S_old, drop S_old listener, atomically
                    // publish S_new via bind_socket, then EOF attempt 0 so
                    // Inspect retries attempt 1 against S_new.
                    let Ok((mut first, _)) = old_listener.accept().await else {
                        return;
                    };
                    let mut buf = [0u8; 4096];
                    let _ = first.read(&mut buf).await;
                    drop(old_listener);
                    let Ok((std_listener, s_new_inode)) = dir_for_bind.bind_socket("node.sock")
                    else {
                        return;
                    };
                    let Ok(new_listener) = tokio::net::UnixListener::from_std(std_listener) else {
                        return;
                    };
                    let _ = bound_tx.send(s_new_inode);
                    drop(first);

                    // Serve Poll 2 on S_new with ready=false (Poll 1 used
                    // single-shot inspect_once and immediately pinned S_new).
                    let Ok((mut stream, _)) = new_listener.accept().await else {
                        return;
                    };
                    let _ = stream.read(&mut buf).await;
                    let _ = stream.write_all(&body).await;
                    drop(stream);

                    // Poll 3: accept on S_new, substitute S_new -> S_evil in
                    // flight before answering so pre_socket != post_socket on
                    // an already-confirmed socket.
                    let Ok((mut stream, _)) = new_listener.accept().await else {
                        return;
                    };
                    let _ = stream.read(&mut buf).await;
                    if std::fs::rename(&node_sock_for_swap, &retained_for_swap).is_err() {
                        return;
                    }
                    let Ok(evil_listener) = StdUnixListener::bind(&node_sock_for_swap) else {
                        return;
                    };
                    if std::fs::set_permissions(
                        &node_sock_for_swap,
                        std::fs::Permissions::from_mode(0o600),
                    )
                    .is_err()
                    {
                        return;
                    }
                    let _ = evil_tx.send(evil_listener);
                    let _ = stream.write_all(&body).await;
                });

                // Poll 1: Window B rotates S_old -> S_new and pins Confirmed(S_new).
                assert_eq!(
                    env.instance.ready_epoch_with(&env.state, true).await,
                    Err(Reason::NodeUnavailable)
                );
                let s_new_inode = bound_rx.try_recv()?;
                assert_ne!(s_new_inode, s_old_inode);
                let launch_id = env.state.node.as_ref().ok_or("node")?.launch_id;
                assert_eq!(
                    env.instance.lock_inode_pin(Service::Node),
                    Some(node_lock_inode)
                );
                assert_eq!(
                    env.instance.node_socket_pin(launch_id),
                    crate::local::SocketPin::Confirmed(s_new_inode)
                );

                // Poll 2: S_new == S_new answers ready=false, keeping pin.
                assert_eq!(
                    env.instance.ready_epoch_with(&env.state, true).await,
                    Err(Reason::NodeUnavailable)
                );

                // Poll 3: in-flight substitution S_new -> S_evil fails with
                // IdentityConflict immediately.
                assert_eq!(
                    env.instance.ready_epoch_with(&env.state, true).await,
                    Err(Reason::IdentityConflict)
                );
                let evil_listener = evil_rx.try_recv()?;

                // Poll 4: between-poll substitution (node.sock is now S_evil)
                // fails before Inspect with IdentityConflict.
                assert_eq!(
                    env.instance.ready_epoch_with(&env.state, true).await,
                    Err(Reason::IdentityConflict)
                );

                // Poll 5: between-poll NotFound while node.lock stays Locked
                // fails immediately with IdentityConflict.
                drop(evil_listener);
                std::fs::remove_file(&node_sock)?;
                assert_eq!(
                    env.instance.ready_epoch_with(&env.state, true).await,
                    Err(Reason::IdentityConflict)
                );

                hub_server.abort();
                node_server.abort();
                let _ = std::fs::remove_file(&retained_new);
            }

            // (c) Once node.lock is pinned for this launch_id, ensure_node
            //     must reject a swapped unlocked foreign node.lock with
            //     IdentityConflict without rotating launch_id or spawning.
            {
                let env = new_env("re-l", true)?;
                let _hub_lock = efferian_platform::FileLock::acquire_existing(
                    &env.location.root.join("hub/hub.lock"),
                )?;
                let node_lock_path = env.location.root.join("node/node.lock");
                let retained_lock = env.location.root.join("node/node.lock.old");
                let _orig_node_lock =
                    efferian_platform::FileLock::acquire_existing(&node_lock_path)?;
                let hub_server = spawn_hub(&env.location.root, &env.state)?;
                // Poll once with no node.sock yet -> pins (launch_id, K1, Unseen).
                assert_eq!(
                    env.instance.ready_epoch_with(&env.state, true).await,
                    Err(Reason::NodeUnavailable)
                );
                let orig_launch = env.state.node.as_ref().ok_or("node")?.launch_id;
                // Swap node.lock with an unlocked foreign 0600 regular file K2.
                std::fs::rename(&node_lock_path, &retained_lock)?;
                std::fs::write(&node_lock_path, b"")?;
                std::fs::set_permissions(&node_lock_path, std::fs::Permissions::from_mode(0o600))?;
                assert_eq!(
                    env.instance.ensure_node(&env.state).await,
                    Err(Reason::IdentityConflict)
                );
                assert_eq!(
                    env.instance
                        .state()
                        .map_err(|r| format!("{r:?}"))?
                        .node
                        .as_ref()
                        .map(|n| n.launch_id),
                    Some(orig_launch)
                );
                hub_server.abort();
                let _ = std::fs::remove_file(&retained_lock);
            }

            // (b4) Multi-step rotation S0 -> S1 -> S2 across single-shot
            //      inspect_once polls pins Confirmed(S1) on Poll 1 and
            //      immediately rejects S1 -> S2 with IdentityConflict on Poll 2.
            {
                let env = new_env("re-b4", true)?;
                let _hub_lock = efferian_platform::FileLock::acquire_existing(
                    &env.location.root.join("hub/hub.lock"),
                )?;
                let node_lock = efferian_platform::FileLock::acquire_existing(
                    &env.location.root.join("node/node.lock"),
                )?;
                let node_lock_inode = node_lock.inode()?;
                let hub_server = spawn_hub(&env.location.root, &env.state)?;
                let node_sock = env.location.root.join("node.sock");
                let l0 = tokio::net::UnixListener::bind(&node_sock)?;
                std::fs::set_permissions(&node_sock, std::fs::Permissions::from_mode(0o600))?;
                let (_, s0_inode) = env.instance.dir.verify_socket_with_inode("node.sock")?;
                let dir_for_bind = efferian_platform::LocalDir::open(&env.location.root)?;
                let (s1_tx, mut s1_rx) = tokio::sync::oneshot::channel::<(u64, u64)>();
                let (s2_tx, mut s2_rx) = tokio::sync::oneshot::channel::<(u64, u64)>();
                let chain = tokio::spawn(async move {
                    let Ok((mut stream0, _)) = l0.accept().await else {
                        return;
                    };
                    let mut buf = [0u8; 4096];
                    let _ = stream0.read(&mut buf).await;
                    drop(l0);
                    let Ok((l1_std, s1_inode)) = dir_for_bind.bind_socket("node.sock") else {
                        return;
                    };
                    let Ok(l1) = tokio::net::UnixListener::from_std(l1_std) else {
                        return;
                    };
                    let _ = s1_tx.send(s1_inode);
                    drop(stream0);

                    let Ok((mut stream1, _)) = l1.accept().await else {
                        return;
                    };
                    let _ = stream1.read(&mut buf).await;
                    drop(l1);
                    let Ok((_l2_std, s2_inode)) = dir_for_bind.bind_socket("node.sock") else {
                        return;
                    };
                    let _ = s2_tx.send(s2_inode);
                    drop(stream1);
                });

                assert_eq!(
                    env.instance.ready_epoch_with(&env.state, true).await,
                    Err(Reason::NodeUnavailable)
                );
                let s1_inode = s1_rx.try_recv()?;
                assert_ne!(s1_inode, s0_inode);
                let launch_id = env.state.node.as_ref().ok_or("node")?.launch_id;
                assert_eq!(
                    env.instance.lock_inode_pin(Service::Node),
                    Some(node_lock_inode)
                );
                assert_eq!(
                    env.instance.node_socket_pin(launch_id),
                    crate::local::SocketPin::Confirmed(s1_inode)
                );

                assert_eq!(
                    env.instance.ready_epoch_with(&env.state, true).await,
                    Err(Reason::IdentityConflict)
                );
                let s2_inode = s2_rx.try_recv()?;
                assert_ne!(s2_inode, s1_inode);
                chain.abort();
                hub_server.abort();
            }

            // (d) SD-1: check_node_ownership and released() pin node.lock
            //     so swapping K1 -> unlocked foreign K2 before release fails
            //     with IdentityConflict in finish_stop (without sending Finish)
            //     and on a fresh Instance attaching directly to released().
            {
                let mut env = new_env("re-d", true)?;
                let _hub_lock = efferian_platform::FileLock::acquire_existing(
                    &env.location.root.join("hub/hub.lock"),
                )?;
                let node_lock_path = env.location.root.join("node/node.lock");
                let retained_lock = env.location.root.join("node/node.lock.old");
                let _orig_node_lock =
                    efferian_platform::FileLock::acquire_existing(&node_lock_path)?;
                let finish_called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                let finish_flag = std::sync::Arc::clone(&finish_called);
                let hub_sock = env.location.root.join("hub.sock");
                let hub_listener = tokio::net::UnixListener::bind(&hub_sock)?;
                std::fs::set_permissions(&hub_sock, std::fs::Permissions::from_mode(0o600))?;
                let hub_server = tokio::spawn(async move {
                    if let Ok((mut stream, _)) = hub_listener.accept().await {
                        let mut buf = [0u8; 4096];
                        let _ = stream.read(&mut buf).await;
                        finish_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                });
                // check_node_ownership pins K1 while node.lock is held.
                env.instance
                    .check_node_ownership(&env.state, &env.state)
                    .await
                    .map_err(|r| format!("{r:?}"))?;
                let attempt_id = LocalId::new();
                env.state.phase = Phase::NodeStopped { attempt_id };
                {
                    let guard = env.instance.dir.lock()?;
                    guard.write(&env.state.encode()?)?;
                }
                // Swap node.lock with an unlocked foreign 0600 file K2 while
                // the original Node still holds K1.
                std::fs::rename(&node_lock_path, &retained_lock)?;
                std::fs::write(&node_lock_path, b"")?;
                std::fs::set_permissions(&node_lock_path, std::fs::Permissions::from_mode(0o600))?;
                assert_eq!(
                    env.instance.finish_stop(&env.state, attempt_id).await,
                    Err(Reason::IdentityConflict)
                );
                assert!(!finish_called.load(std::sync::atomic::Ordering::SeqCst));
                hub_server.abort();
                let _ = std::fs::remove_file(&retained_lock);

                // Fresh Instance attaching directly to StoppingNode via
                // released() pins K1 on its first contended poll and rejects
                // swapping K1 -> unlocked foreign K2 with IdentityConflict.
                let mut env2 = new_env("re-d2", true)?;
                let attempt_id2 = LocalId::new();
                env2.state.phase = Phase::StoppingNode {
                    attempt_id: attempt_id2,
                };
                {
                    let guard = env2.instance.dir.lock()?;
                    guard.write(&env2.state.encode()?)?;
                }
                let node_lock_path2 = env2.location.root.join("node/node.lock");
                let retained_lock2 = env2.location.root.join("node/node.lock.old");
                let _orig_node_lock2 =
                    efferian_platform::FileLock::acquire_existing(&node_lock_path2)?;
                let (released_res, swap_res) = tokio::join!(
                    async {
                        env2.instance
                            .released(&env2.state, Service::Node, &mut Deadline::new())
                            .await
                    },
                    async {
                        for _ in 0..500 {
                            if env2.instance.lock_inode_pin(Service::Node).is_some() {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(2)).await;
                        }
                        if env2.instance.lock_inode_pin(Service::Node).is_none() {
                            return Err(std::io::Error::other("released never pinned node.lock"));
                        }
                        std::fs::rename(&node_lock_path2, &retained_lock2)?;
                        std::fs::write(&node_lock_path2, b"")?;
                        std::fs::set_permissions(
                            &node_lock_path2,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        Ok::<_, std::io::Error>(())
                    }
                );
                swap_res?;
                assert_eq!(released_res, Err(Reason::IdentityConflict));
                let _ = std::fs::remove_file(&retained_lock2);
            }

            // (e) Installation-wide lock pinning covers Hub released(),
            //     settle_enrollment() on Exchanging, first unlocked acquire in
            //     released(Node), and launch_id rotations (BeginReopen).
            {
                // (e1) released(Service::Hub) pins H1 on contended poll and
                //      rejects swapping H1 -> unlocked foreign H2.
                let mut env_h = new_env("re-e1", false)?;
                let attempt_h = LocalId::new();
                env_h.state.phase = Phase::StoppingHub {
                    attempt_id: attempt_h,
                };
                {
                    let guard = env_h.instance.dir.lock()?;
                    guard.write(&env_h.state.encode()?)?;
                }
                let hub_lock_path = env_h.location.root.join("hub/hub.lock");
                let retained_hub_lock = env_h.location.root.join("hub/hub.lock.old");
                let _orig_hub_lock = efferian_platform::FileLock::acquire_existing(&hub_lock_path)?;
                let (hub_rel_res, hub_swap_res) = tokio::join!(
                    async {
                        env_h
                            .instance
                            .released(&env_h.state, Service::Hub, &mut Deadline::new())
                            .await
                    },
                    async {
                        for _ in 0..500 {
                            if env_h.instance.lock_inode_pin(Service::Hub).is_some() {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(2)).await;
                        }
                        if env_h.instance.lock_inode_pin(Service::Hub).is_none() {
                            return Err(std::io::Error::other("released never pinned hub.lock"));
                        }
                        std::fs::rename(&hub_lock_path, &retained_hub_lock)?;
                        std::fs::write(&hub_lock_path, b"")?;
                        std::fs::set_permissions(
                            &hub_lock_path,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        Ok::<_, std::io::Error>(())
                    }
                );
                hub_swap_res?;
                assert_eq!(hub_rel_res, Err(Reason::IdentityConflict));
                let _ = std::fs::remove_file(&retained_hub_lock);

                // (e2) settle_enrollment pins K1 on contended Exchanging poll
                //      and rejects K1 -> unlocked foreign K2 without rotating
                //      node.launch_id.
                let mut env_ex = new_env("re-e2", false)?;
                let work_root = env_ex
                    .location
                    .config
                    .parent()
                    .ok_or("parent")?
                    .join("w-e2");
                std::fs::create_dir_all(&work_root)?;
                let ex_launch = LocalId::new();
                env_ex.state.node = Some(efferian_protocol::local::LocalNode {
                    work_root,
                    launch_id: ex_launch,
                    registration: Registration::Exchanging,
                });
                {
                    let guard = env_ex.instance.dir.lock()?;
                    guard.write(&env_ex.state.encode()?)?;
                }
                let node_lock_ex = env_ex.location.root.join("node/node.lock");
                let retained_ex = env_ex.location.root.join("node/node.lock.old");
                let _orig_ex_lock = efferian_platform::FileLock::acquire_existing(&node_lock_ex)?;
                let (settle_res, ex_swap_res) = tokio::join!(
                    async {
                        env_ex
                            .instance
                            .settle_enrollment(&env_ex.state, Deadline::new())
                            .await
                    },
                    async {
                        for _ in 0..500 {
                            if env_ex.instance.lock_inode_pin(Service::Node).is_some() {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(2)).await;
                        }
                        if env_ex.instance.lock_inode_pin(Service::Node).is_none() {
                            return Err(std::io::Error::other(
                                "settle_enrollment never pinned node.lock",
                            ));
                        }
                        std::fs::rename(&node_lock_ex, &retained_ex)?;
                        std::fs::write(&node_lock_ex, b"")?;
                        std::fs::set_permissions(
                            &node_lock_ex,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        Ok::<_, std::io::Error>(())
                    }
                );
                ex_swap_res?;
                assert_eq!(settle_res, Err(Reason::IdentityConflict));
                assert_eq!(
                    env_ex
                        .instance
                        .state()
                        .map_err(|r| format!("{r:?}"))?
                        .node
                        .as_ref()
                        .map(|n| n.launch_id),
                    Some(ex_launch)
                );
                let _ = std::fs::remove_file(&retained_ex);

                // (e3) First unlocked acquire in released(Service::Node) pins
                //      K1 and retains it across a launch_id rotation (as in
                //      BeginReopen -> ensure_node and finish_stop).
                let mut env_rot = new_env("re-e3", true)?;
                let attempt_rot = LocalId::new();
                env_rot.state.phase = Phase::NodeStopped {
                    attempt_id: attempt_rot,
                };
                {
                    let guard = env_rot.instance.dir.lock()?;
                    guard.write(&env_rot.state.encode()?)?;
                }
                let released_state = env_rot
                    .instance
                    .released(&env_rot.state, Service::Node, &mut Deadline::new())
                    .await
                    .map_err(|r| format!("{r:?}"))?;
                assert_eq!(released_state.phase, env_rot.state.phase);
                assert!(env_rot.instance.lock_inode_pin(Service::Node).is_some());

                // Rotate launch_id (simulating BeginReopen -> Reopening) and
                // swap K1 -> unlocked K2: ensure_node and sidecar_free must
                // both fail closed with IdentityConflict.
                env_rot.state.phase = Phase::Reopening {
                    attempt_id: LocalId::new(),
                };
                if let Some(node) = env_rot.state.node.as_mut() {
                    node.launch_id = LocalId::new();
                }
                {
                    let guard = env_rot.instance.dir.lock()?;
                    guard.write(&env_rot.state.encode()?)?;
                }
                let node_lock_rot = env_rot.location.root.join("node/node.lock");
                let retained_rot = env_rot.location.root.join("node/node.lock.old");
                std::fs::rename(&node_lock_rot, &retained_rot)?;
                std::fs::write(&node_lock_rot, b"")?;
                std::fs::set_permissions(&node_lock_rot, std::fs::Permissions::from_mode(0o600))?;
                assert_eq!(
                    env_rot.instance.sidecar_free(Service::Node),
                    Err(Reason::IdentityConflict)
                );
                assert_eq!(
                    env_rot.instance.ensure_node(&env_rot.state).await,
                    Err(Reason::IdentityConflict)
                );
                let _ = std::fs::remove_file(&retained_rot);

                // (e4) Instance::initialize pins H1 on contended Phase::Initializing
                //      poll and rejects H1 -> unlocked foreign H2 without rotating
                //      hub_launch_id; probe_lock also rejects a live foreign
                //      hub.sock while hub.lock is unlocked.
                let mut env_init = new_env("re-e4", false)?;
                env_init.state.hub = None;
                env_init.state.phase = Phase::Initializing;
                let init_launch = env_init.state.hub_launch_id;
                {
                    let guard = env_init.instance.dir.lock()?;
                    guard.write(&env_init.state.encode()?)?;
                }
                let init_hub_lock = env_init.location.root.join("hub/hub.lock");
                let retained_init_lock = env_init.location.root.join("hub/hub.lock.old");
                let _orig_init_lock =
                    efferian_platform::FileLock::acquire_existing(&init_hub_lock)?;
                let (init_res, init_swap_res) = tokio::join!(
                    async { env_init.instance.initialize(&env_init.state).await },
                    async {
                        for _ in 0..500 {
                            if env_init.instance.lock_inode_pin(Service::Hub).is_some() {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(2)).await;
                        }
                        if env_init.instance.lock_inode_pin(Service::Hub).is_none() {
                            return Err(std::io::Error::other("initialize never pinned hub.lock"));
                        }
                        std::fs::rename(&init_hub_lock, &retained_init_lock)?;
                        std::fs::write(&init_hub_lock, b"")?;
                        std::fs::set_permissions(
                            &init_hub_lock,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        Ok::<_, std::io::Error>(())
                    }
                );
                init_swap_res?;
                assert_eq!(init_res, Err(Reason::IdentityConflict));
                assert_eq!(
                    env_init
                        .instance
                        .state()
                        .map_err(|r| format!("{r:?}"))?
                        .hub_launch_id,
                    init_launch
                );
                let _ = std::fs::remove_file(&retained_init_lock);

                // (e5) Paired send_hub_mutation rejects swapped node.lock
                //      (K1 -> unlocked K2) on BeginReopen, Finish, and Freeze
                //      before contacting Hub, and rejects a live foreign
                //      hub.sock while hub.lock is unlocked before contacting Hub.
                let mut env_mut = new_env("re-e5", true)?;
                let attempt_mut = LocalId::new();
                env_mut.state.phase = Phase::NodeStopped {
                    attempt_id: attempt_mut,
                };
                {
                    let guard = env_mut.instance.dir.lock()?;
                    guard.write(&env_mut.state.encode()?)?;
                }
                let hub_lock_mut = efferian_platform::FileLock::acquire_existing(
                    &env_mut.location.root.join("hub/hub.lock"),
                )?;
                let hub_sock_mut = env_mut.location.root.join("hub.sock");
                let hub_listener_mut = tokio::net::UnixListener::bind(&hub_sock_mut)?;
                std::fs::set_permissions(&hub_sock_mut, std::fs::Permissions::from_mode(0o600))?;
                let mut_requests = Arc::new(AtomicUsize::new(0));
                let mut_requests_srv = Arc::clone(&mut_requests);
                let mut_server = tokio::spawn(async move {
                    while let Ok((mut stream, _)) = hub_listener_mut.accept().await {
                        mut_requests_srv.fetch_add(1, Ordering::SeqCst);
                        let mut buf = [0u8; 4096];
                        let _ = stream.read(&mut buf).await;
                    }
                });
                // Unlocked hub.lock + live foreign hub.sock must fail before RPC.
                drop(hub_lock_mut);
                assert_eq!(
                    env_mut
                        .instance
                        .send_hub_mutation(
                            &env_mut.state,
                            Control::Finish {
                                expected: env_mut.state.phase,
                            },
                        )
                        .await,
                    Err(Reason::IdentityConflict)
                );
                assert_eq!(mut_requests.load(Ordering::SeqCst), 0);

                // With hub.lock held, pin K1 via released(Node), then swap
                // K1 -> unlocked K2 and check BeginReopen, Finish, and Freeze.
                let _hub_lock_mut = efferian_platform::FileLock::acquire_existing(
                    &env_mut.location.root.join("hub/hub.lock"),
                )?;
                env_mut
                    .instance
                    .released(&env_mut.state, Service::Node, &mut Deadline::new())
                    .await
                    .map_err(|r| format!("{r:?}"))?;
                let node_lock_mut = env_mut.location.root.join("node/node.lock");
                let retained_node_mut = env_mut.location.root.join("node/node.lock.old");
                std::fs::rename(&node_lock_mut, &retained_node_mut)?;
                std::fs::write(&node_lock_mut, b"")?;
                std::fs::set_permissions(&node_lock_mut, std::fs::Permissions::from_mode(0o600))?;
                assert_eq!(
                    env_mut
                        .instance
                        .send_hub_mutation(
                            &env_mut.state,
                            Control::BeginReopen {
                                expected: env_mut.state.phase,
                                new_attempt: LocalId::new(),
                                new_launch: LocalId::new(),
                            },
                        )
                        .await,
                    Err(Reason::IdentityConflict)
                );
                assert_eq!(
                    env_mut
                        .instance
                        .send_hub_mutation(
                            &env_mut.state,
                            Control::Finish {
                                expected: env_mut.state.phase,
                            },
                        )
                        .await,
                    Err(Reason::IdentityConflict)
                );
                env_mut.state.phase = Phase::Checking {
                    attempt_id: attempt_mut,
                };
                {
                    let guard = env_mut.instance.dir.lock()?;
                    guard.write(&env_mut.state.encode()?)?;
                }
                assert_eq!(
                    env_mut
                        .instance
                        .send_hub_mutation(
                            &env_mut.state,
                            Control::Freeze {
                                expected: env_mut.state.phase,
                            },
                        )
                        .await,
                    Err(Reason::IdentityConflict)
                );
                assert_eq!(mut_requests.load(Ordering::SeqCst), 0);
                mut_server.abort();
                let _ = std::fs::remove_file(&retained_node_mut);

                // (e6) propose(session = Some(proof)) preserves proved
                //      IdentityConflict from inspect(Node) and detects
                //      K1 -> unlocked K2 during inspect(Node); stop_node_if_idle
                //      and inspect escalate K1 -> unlocked K2 on terminal
                //      VerificationFailed to IdentityConflict.
                let mut env_p = new_env("re-e6", true)?;
                let attempt_p = LocalId::new();
                env_p.state.phase = Phase::Checking {
                    attempt_id: attempt_p,
                };
                {
                    let guard = env_p.instance.dir.lock()?;
                    guard.write(&env_p.state.encode()?)?;
                }
                let _hub_lock_p = efferian_platform::FileLock::acquire_existing(
                    &env_p.location.root.join("hub/hub.lock"),
                )?;
                let node_lock_p_path = env_p.location.root.join("node/node.lock");
                let _node_lock_p =
                    efferian_platform::FileLock::acquire_existing(&node_lock_p_path)?;
                let proof_p = SessionProof {
                    epoch: 7,
                    enqueued: 0,
                };
                let frozen_phase_p = Phase::Frozen {
                    attempt_id: attempt_p,
                    expires_ns: u64::MAX,
                    session: Some(proof_p),
                };
                let hub_sock_p = env_p.location.root.join("hub.sock");
                let hub_listener_p = tokio::net::UnixListener::bind(&hub_sock_p)?;
                std::fs::set_permissions(&hub_sock_p, std::fs::Permissions::from_mode(0o600))?;
                let dir_p = env_p.instance.dir.clone();
                let state_p = env_p.state.clone();
                let hub_p = tokio::spawn(async move {
                    if let Ok((mut stream, _)) = hub_listener_p.accept().await {
                        let mut buf = [0u8; 4096];
                        let _ = stream.read(&mut buf).await;
                        let mut frozen = state_p.clone();
                        frozen.phase = frozen_phase_p;
                        if let Ok(guard) = dir_p.lock()
                            && let Ok(encoded) = frozen.encode()
                        {
                            let _ = guard.write(&encoded);
                        }
                        if let Ok(identity) = frozen.identity(Service::Hub)
                            && let Ok(body) = serde_json::to_vec(&ControlReply {
                                identity,
                                endpoint: frozen.endpoint.clone(),
                                phase: frozen_phase_p,
                                admission: Admission::Closed,
                                reopen_required: false,
                                ready: true,
                                epoch: Some(proof_p.epoch),
                                error: None,
                            })
                        {
                            let response = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = stream.write_all(response.as_bytes()).await;
                            let _ = stream.write_all(&body).await;
                        }
                    }
                });
                // Mock Node replies with IdentityConflict on Inspect -> propose
                // must preserve IdentityConflict even before post-inspect lock check.
                let node_sock_p = env_p.location.root.join("node.sock");
                let node_listener_p = tokio::net::UnixListener::bind(&node_sock_p)?;
                std::fs::set_permissions(&node_sock_p, std::fs::Permissions::from_mode(0o600))?;
                let mut frozen_for_node = env_p.state.clone();
                frozen_for_node.phase = frozen_phase_p;
                let node_conflict_reply = serde_json::to_vec(&ControlReply {
                    identity: frozen_for_node.identity(Service::Node)?,
                    endpoint: frozen_for_node.endpoint.clone(),
                    phase: frozen_phase_p,
                    admission: Admission::Closed,
                    reopen_required: false,
                    ready: true,
                    epoch: Some(proof_p.epoch),
                    error: Some(Reason::IdentityConflict),
                })?;
                let node_p = tokio::spawn(async move {
                    if let Ok((mut stream, _)) = node_listener_p.accept().await {
                        let mut buf = [0u8; 4096];
                        let _ = stream.read(&mut buf).await;
                        let _ = stream.write_all(&node_conflict_reply).await;
                        let _ = stream.write_all(b"\n").await;
                    }
                });
                assert_eq!(
                    env_p.instance.propose(&env_p.state, attempt_p).await,
                    Err(Reason::IdentityConflict)
                );
                hub_p.abort();
                node_p.abort();

                // propose(session = Some(proof)) when K1 -> unlocked K2 happens
                // while inspect(Node) returns NodeUnavailable (EOF) must
                // escalate via pin_live_lock(Node) to IdentityConflict.
                let mut env_p2 = new_env("re-e6-propose-swap", true)?;
                let attempt_p2 = LocalId::new();
                env_p2.state.phase = Phase::Checking {
                    attempt_id: attempt_p2,
                };
                {
                    let guard = env_p2.instance.dir.lock()?;
                    guard.write(&env_p2.state.encode()?)?;
                }
                let _hub_lock_p2 = efferian_platform::FileLock::acquire_existing(
                    &env_p2.location.root.join("hub/hub.lock"),
                )?;
                let node_lock_p2_path = env_p2.location.root.join("node/node.lock");
                let retained_p2 = env_p2.location.root.join("node/node.lock.old");
                let _node_lock_p2 =
                    efferian_platform::FileLock::acquire_existing(&node_lock_p2_path)?;
                let frozen_phase_p2 = Phase::Frozen {
                    attempt_id: attempt_p2,
                    expires_ns: u64::MAX,
                    session: Some(proof_p),
                };
                let hub_sock_p2 = env_p2.location.root.join("hub.sock");
                let hub_listener_p2 = tokio::net::UnixListener::bind(&hub_sock_p2)?;
                std::fs::set_permissions(&hub_sock_p2, std::fs::Permissions::from_mode(0o600))?;
                let dir_p2 = env_p2.instance.dir.clone();
                let state_p2 = env_p2.state.clone();
                let hub_p2 = tokio::spawn(async move {
                    if let Ok((mut stream, _)) = hub_listener_p2.accept().await {
                        let mut buf = [0u8; 4096];
                        let _ = stream.read(&mut buf).await;
                        let mut frozen = state_p2.clone();
                        frozen.phase = frozen_phase_p2;
                        if let Ok(guard) = dir_p2.lock()
                            && let Ok(encoded) = frozen.encode()
                        {
                            let _ = guard.write(&encoded);
                        }
                        if let Ok(identity) = frozen.identity(Service::Hub)
                            && let Ok(body) = serde_json::to_vec(&ControlReply {
                                identity,
                                endpoint: frozen.endpoint.clone(),
                                phase: frozen_phase_p2,
                                admission: Admission::Closed,
                                reopen_required: false,
                                ready: true,
                                epoch: Some(proof_p.epoch),
                                error: None,
                            })
                        {
                            let response = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = stream.write_all(response.as_bytes()).await;
                            let _ = stream.write_all(&body).await;
                        }
                    }
                });
                let node_sock_p2 = env_p2.location.root.join("node.sock");
                let node_listener_p2 = tokio::net::UnixListener::bind(&node_sock_p2)?;
                std::fs::set_permissions(&node_sock_p2, std::fs::Permissions::from_mode(0o600))?;
                let swap_lock_p2 = node_lock_p2_path.clone();
                let swap_ret_p2 = retained_p2.clone();
                let node_p2 = tokio::spawn(async move {
                    if let Ok((mut stream, _)) = node_listener_p2.accept().await {
                        let mut buf = [0u8; 4096];
                        let _ = stream.read(&mut buf).await;
                        if std::fs::rename(&swap_lock_p2, &swap_ret_p2).is_ok()
                            && std::fs::write(&swap_lock_p2, b"").is_ok()
                        {
                            let _ = std::fs::set_permissions(
                                &swap_lock_p2,
                                std::fs::Permissions::from_mode(0o600),
                            );
                        }
                    }
                });
                assert_eq!(
                    env_p2.instance.propose(&env_p2.state, attempt_p2).await,
                    Err(Reason::IdentityConflict)
                );
                hub_p2.abort();
                node_p2.abort();
                let _ = std::fs::remove_file(&retained_p2);

                // stop_node_if_idle: mock Node swaps K1 -> unlocked K2 in flight
                // and replies with malformed JSON (VerificationFailed) -> must
                // escalate to IdentityConflict.
                let mut env_sn = new_env("re-e6-stop", true)?;
                env_sn.state.phase = Phase::Frozen {
                    attempt_id: LocalId::new(),
                    expires_ns: u64::MAX,
                    session: Some(SessionProof {
                        epoch: 2,
                        enqueued: 0,
                    }),
                };
                {
                    let guard = env_sn.instance.dir.lock()?;
                    guard.write(&env_sn.state.encode()?)?;
                }
                let node_lock_sn_path = env_sn.location.root.join("node/node.lock");
                let retained_sn = env_sn.location.root.join("node/node.lock.old");
                let _orig_sn_lock =
                    efferian_platform::FileLock::acquire_existing(&node_lock_sn_path)?;
                env_sn
                    .instance
                    .pin_live_lock(Service::Node)
                    .map_err(|r| format!("{r:?}"))?;
                let node_sock_sn = env_sn.location.root.join("node.sock");
                let node_listener_sn = tokio::net::UnixListener::bind(&node_sock_sn)?;
                std::fs::set_permissions(&node_sock_sn, std::fs::Permissions::from_mode(0o600))?;
                let swap_lock_sn = node_lock_sn_path.clone();
                let swap_ret_sn = retained_sn.clone();
                let node_sn = tokio::spawn(async move {
                    if let Ok((mut stream, _)) = node_listener_sn.accept().await {
                        let mut buf = [0u8; 4096];
                        let _ = stream.read(&mut buf).await;
                        if std::fs::rename(&swap_lock_sn, &swap_ret_sn).is_ok()
                            && std::fs::write(&swap_lock_sn, b"").is_ok()
                        {
                            let _ = std::fs::set_permissions(
                                &swap_lock_sn,
                                std::fs::Permissions::from_mode(0o600),
                            );
                        }
                        let _ = stream.write_all(b"{}\n").await;
                    }
                });
                assert_eq!(
                    env_sn.instance.stop_node_if_idle(&env_sn.state).await,
                    Err(Reason::IdentityConflict)
                );
                // Inspect terminal VerificationFailed when K1 -> unlocked K2
                // happens in-flight also escalates to IdentityConflict.
                let env_insp = new_env("re-e6-insp", true)?;
                let node_lock_insp_path = env_insp.location.root.join("node/node.lock");
                let retained_insp = env_insp.location.root.join("node/node.lock.old");
                let _orig_insp_lock =
                    efferian_platform::FileLock::acquire_existing(&node_lock_insp_path)?;
                let node_sock_insp = env_insp.location.root.join("node.sock");
                let node_listener_insp = tokio::net::UnixListener::bind(&node_sock_insp)?;
                std::fs::set_permissions(&node_sock_insp, std::fs::Permissions::from_mode(0o600))?;
                let swap_lock_insp = node_lock_insp_path.clone();
                let swap_ret_insp = retained_insp.clone();
                let node_sn2 = tokio::spawn(async move {
                    if let Ok((mut stream, _)) = node_listener_insp.accept().await {
                        let mut buf = [0u8; 4096];
                        let _ = stream.read(&mut buf).await;
                        if std::fs::rename(&swap_lock_insp, &swap_ret_insp).is_ok()
                            && std::fs::write(&swap_lock_insp, b"").is_ok()
                        {
                            let _ = std::fs::set_permissions(
                                &swap_lock_insp,
                                std::fs::Permissions::from_mode(0o600),
                            );
                        }
                        let _ = stream.write_all(b"{}\n").await;
                    }
                });
                assert_eq!(
                    env_insp
                        .instance
                        .inspect(&env_insp.state, Service::Node)
                        .await,
                    Err(Reason::IdentityConflict)
                );
                node_sn.abort();
                node_sn2.abort();
                let _ = std::fs::remove_file(&retained_sn);
                let _ = std::fs::remove_file(&retained_insp);

                // (e7) Instance::ensure_node with enrolled node_id pins K1
                //      before ready_epoch_with inspects Hub, so K1 -> unlocked
                //      K2 while Hub is unavailable fails with IdentityConflict
                //      without rotating node.launch_id.
                let env_en = new_env("re-e7", true)?;
                let _hub_lock_en = efferian_platform::FileLock::acquire_existing(
                    &env_en.location.root.join("hub/hub.lock"),
                )?;
                let node_lock_en = env_en.location.root.join("node/node.lock");
                let retained_en = env_en.location.root.join("node/node.lock.old");
                let _orig_node_en = efferian_platform::FileLock::acquire_existing(&node_lock_en)?;
                let orig_en_launch = env_en.state.node.as_ref().ok_or("node")?.launch_id;
                let (en_res, en_swap_res) = tokio::join!(
                    async { env_en.instance.ensure_node(&env_en.state).await },
                    async {
                        for _ in 0..500 {
                            if env_en.instance.lock_inode_pin(Service::Node).is_some() {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(2)).await;
                        }
                        if env_en.instance.lock_inode_pin(Service::Node).is_none() {
                            return Err(std::io::Error::other(
                                "ensure_node never pinned node.lock",
                            ));
                        }
                        std::fs::rename(&node_lock_en, &retained_en)?;
                        std::fs::write(&node_lock_en, b"")?;
                        std::fs::set_permissions(
                            &node_lock_en,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        Ok::<_, std::io::Error>(())
                    }
                );
                en_swap_res?;
                assert_eq!(en_res, Err(Reason::IdentityConflict));
                assert_eq!(
                    env_en
                        .instance
                        .state()
                        .map_err(|r| format!("{r:?}"))?
                        .node
                        .as_ref()
                        .map(|n| n.launch_id),
                    Some(orig_en_launch)
                );
                let _ = std::fs::remove_file(&retained_en);

                // (e8) Fresh Instance::inspect pre-pins hub.lock before
                //      inspect_once (catching H1 -> locked foreign H2 in-flight),
                //      stale-CAS Ok(reply) downgrades in stop_node_if_idle and
                //      send_hub_mutation escalate in-flight lock swaps to
                //      IdentityConflict, and ensure_node checks pinned hub.lock
                //      before rotating node.launch_id.
                {
                    // (e8a) Fresh Instance::inspect(Hub) pre-pins H1 so an
                    //       in-flight swap H1 -> locked foreign H2 fails with
                    //       IdentityConflict even when Hub returns 200 OK.
                    let env_pre = new_env("re-e8a", false)?;
                    let hub_lock_pre = env_pre.location.root.join("hub/hub.lock");
                    let retained_pre = env_pre.location.root.join("hub/hub.lock.old");
                    let _orig_pre = efferian_platform::FileLock::acquire_existing(&hub_lock_pre)?;
                    let hub_sock_pre = env_pre.location.root.join("hub.sock");
                    let hub_listener_pre = tokio::net::UnixListener::bind(&hub_sock_pre)?;
                    std::fs::set_permissions(
                        &hub_sock_pre,
                        std::fs::Permissions::from_mode(0o600),
                    )?;
                    let ok_body = serde_json::to_vec(&ControlReply {
                        identity: env_pre.state.identity(Service::Hub)?,
                        endpoint: env_pre.state.endpoint.clone(),
                        phase: Phase::Open,
                        admission: Admission::Open,
                        reopen_required: false,
                        ready: true,
                        epoch: None,
                        error: None,
                    })?;
                    let swap_lock_pre = hub_lock_pre.clone();
                    let swap_ret_pre = retained_pre.clone();
                    let (foreign_tx, mut foreign_rx) = tokio::sync::oneshot::channel();
                    let pre_srv = tokio::spawn(async move {
                        let (mut stream, _) = hub_listener_pre
                            .accept()
                            .await
                            .map_err(|e| format!("accept: {e}"))?;
                        let mut buf = [0u8; 4096];
                        let _ = stream.read(&mut buf).await;
                        std::fs::rename(&swap_lock_pre, &swap_ret_pre)
                            .map_err(|e| format!("rename: {e}"))?;
                        let foreign =
                            efferian_platform::FileLock::acquire_exclusive(&swap_lock_pre)
                                .map_err(|e| format!("acquire foreign: {e}"))?;
                        foreign_tx
                            .send(foreign)
                            .map_err(|_| "foreign_tx dropped".to_owned())?;
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            ok_body.len()
                        );
                        stream
                            .write_all(response.as_bytes())
                            .await
                            .map_err(|e| format!("write headers: {e}"))?;
                        stream
                            .write_all(&ok_body)
                            .await
                            .map_err(|e| format!("write body: {e}"))?;
                        Ok::<(), String>(())
                    });
                    assert_eq!(
                        env_pre.instance.inspect(&env_pre.state, Service::Hub).await,
                        Err(Reason::IdentityConflict)
                    );
                    tokio::time::timeout(Duration::from_secs(2), pre_srv).await???;
                    let _foreign_guard = foreign_rx.try_recv()?;
                    let _ = std::fs::remove_file(&retained_pre);

                    // (e8b) stop_node_if_idle: control runs confirm stale-CAS
                    //       (Frozen -> Open) without swap yields Interrupted
                    //       and real durable-stop StoppingNode reply without
                    //       swap yields Ok(()); with in-flight K1 -> unlocked
                    //       K2 or H1 -> unlocked H2 both paths escalate to
                    //       IdentityConflict via finalize_pinned_locks.
                    for (tag, swap_node_lock, swap_hub_lock, reply_ok_stopping) in [
                        ("re-e8b-ctrl", false, false, false),
                        ("re-e8b-swap", true, false, false),
                        ("re-e8b-ok-ctrl", false, false, true),
                        ("re-e8b-ok", true, false, true),
                        ("re-e8b-ok-hub-swap", false, true, true),
                    ] {
                        let mut env_sc_node = new_env(tag, true)?;
                        let attempt_sc = LocalId::new();
                        env_sc_node.state.phase = Phase::Frozen {
                            attempt_id: attempt_sc,
                            expires_ns: u64::MAX,
                            session: Some(SessionProof {
                                epoch: 3,
                                enqueued: 0,
                            }),
                        };
                        {
                            let guard = env_sc_node.instance.dir.lock()?;
                            guard.write(&env_sc_node.state.encode()?)?;
                        }
                        let hub_lock_sc = env_sc_node.location.root.join("hub/hub.lock");
                        let retained_sc_hub = env_sc_node.location.root.join("hub/hub.lock.old");
                        let _orig_sc_hub =
                            efferian_platform::FileLock::acquire_existing(&hub_lock_sc)?;
                        env_sc_node
                            .instance
                            .pin_live_lock(Service::Hub)
                            .map_err(|r| format!("{r:?}"))?;
                        let node_lock_sc = env_sc_node.location.root.join("node/node.lock");
                        let retained_sc_node = env_sc_node.location.root.join("node/node.lock.old");
                        let _orig_sc_node =
                            efferian_platform::FileLock::acquire_existing(&node_lock_sc)?;
                        env_sc_node
                            .instance
                            .pin_live_lock(Service::Node)
                            .map_err(|r| format!("{r:?}"))?;
                        let node_sock_sc = env_sc_node.location.root.join("node.sock");
                        let node_listener_sc = tokio::net::UnixListener::bind(&node_sock_sc)?;
                        std::fs::set_permissions(
                            &node_sock_sc,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        let dir_sc = env_sc_node.instance.dir.clone();
                        let mut open_sc = env_sc_node.state.clone();
                        open_sc.phase = Phase::Open;
                        let reply_bytes = serde_json::to_vec(&if reply_ok_stopping {
                            ControlReply {
                                identity: env_sc_node.state.identity(Service::Node)?,
                                endpoint: env_sc_node.state.endpoint.clone(),
                                phase: Phase::StoppingNode {
                                    attempt_id: attempt_sc,
                                },
                                admission: Admission::Unknown,
                                reopen_required: false,
                                ready: false,
                                epoch: None,
                                error: None,
                            }
                        } else {
                            ControlReply {
                                identity: env_sc_node.state.identity(Service::Node)?,
                                endpoint: env_sc_node.state.endpoint.clone(),
                                phase: Phase::Open,
                                admission: Admission::Open,
                                reopen_required: false,
                                ready: true,
                                epoch: Some(3),
                                error: Some(Reason::IdentityConflict),
                            }
                        })?;
                        let swap_sc_node_lock = node_lock_sc.clone();
                        let swap_sc_node_ret = retained_sc_node.clone();
                        let swap_sc_hub_lock = hub_lock_sc.clone();
                        let swap_sc_hub_ret = retained_sc_hub.clone();
                        let sc_node_srv = tokio::spawn(async move {
                            let (mut stream, _) = node_listener_sc
                                .accept()
                                .await
                                .map_err(|e| format!("accept: {e}"))?;
                            let mut buf = [0u8; 4096];
                            let _ = stream.read(&mut buf).await;
                            if !reply_ok_stopping {
                                let guard =
                                    dir_sc.lock().map_err(|e| format!("state.lock: {e}"))?;
                                let encoded =
                                    open_sc.encode().map_err(|e| format!("encode: {e}"))?;
                                guard.write(&encoded).map_err(|e| format!("write: {e}"))?;
                            }
                            if swap_node_lock {
                                std::fs::rename(&swap_sc_node_lock, &swap_sc_node_ret)
                                    .map_err(|e| format!("rename: {e}"))?;
                                std::fs::write(&swap_sc_node_lock, b"")
                                    .map_err(|e| format!("write lock: {e}"))?;
                                std::fs::set_permissions(
                                    &swap_sc_node_lock,
                                    std::fs::Permissions::from_mode(0o600),
                                )
                                .map_err(|e| format!("chmod: {e}"))?;
                            }
                            if swap_hub_lock {
                                std::fs::rename(&swap_sc_hub_lock, &swap_sc_hub_ret)
                                    .map_err(|e| format!("rename hub: {e}"))?;
                                std::fs::write(&swap_sc_hub_lock, b"")
                                    .map_err(|e| format!("write hub lock: {e}"))?;
                                std::fs::set_permissions(
                                    &swap_sc_hub_lock,
                                    std::fs::Permissions::from_mode(0o600),
                                )
                                .map_err(|e| format!("chmod hub: {e}"))?;
                            }
                            stream
                                .write_all(&reply_bytes)
                                .await
                                .map_err(|e| format!("write reply: {e}"))?;
                            stream
                                .write_all(b"\n")
                                .await
                                .map_err(|e| format!("write nl: {e}"))?;
                            Ok::<(), String>(())
                        });
                        let expected_res = if swap_node_lock || swap_hub_lock {
                            Err(Reason::IdentityConflict)
                        } else if reply_ok_stopping {
                            Ok(())
                        } else {
                            Err(Reason::Interrupted)
                        };
                        assert_eq!(
                            env_sc_node
                                .instance
                                .stop_node_if_idle(&env_sc_node.state)
                                .await,
                            expected_res
                        );
                        tokio::time::timeout(Duration::from_secs(2), sc_node_srv).await???;
                        let _ = std::fs::remove_file(&retained_sc_node);
                        let _ = std::fs::remove_file(&retained_sc_hub);
                    }

                    // (e8c) send_hub_mutation:
                    //   1) stale-CAS downgrade (NodeStopped -> Reopening with
                    //      rotated node.launch_id): control yields Interrupted;
                    //      in-flight H1 -> unlocked H2 escalates to Conflict.
                    //   2) nested Ok((_, Err(Timeout))) on BeginReopen (HTTP 408)
                    //      and Ok((_, Err(NodeUnavailable))) on CompleteReopen:
                    //      control preserves inner error; in-flight K1 ->
                    //      unlocked K2 escalates to IdentityConflict.
                    //   3) pre-RPC phase change (NodeStopped -> Reopening):
                    //      control yields Interrupted; K1 -> unlocked K2
                    //      escalates to IdentityConflict.
                    //   4) Hub-only CompleteReopen 200 OK (error: None):
                    //      control yields Ok; in-flight K1 -> unlocked K2
                    //      escalates to IdentityConflict.
                    for (tag, swap_lock) in [("re-e8c-ctrl", false), ("re-e8c-swap", true)] {
                        let mut env_sc_hub = new_env(tag, true)?;
                        env_sc_hub.state.phase = Phase::NodeStopped {
                            attempt_id: LocalId::new(),
                        };
                        {
                            let guard = env_sc_hub.instance.dir.lock()?;
                            guard.write(&env_sc_hub.state.encode()?)?;
                        }
                        let hub_lock_sc = env_sc_hub.location.root.join("hub/hub.lock");
                        let retained_sc_hub = env_sc_hub.location.root.join("hub/hub.lock.old");
                        let _orig_sc_hub =
                            efferian_platform::FileLock::acquire_existing(&hub_lock_sc)?;
                        let hub_sock_sc = env_sc_hub.location.root.join("hub.sock");
                        let hub_listener_sc = tokio::net::UnixListener::bind(&hub_sock_sc)?;
                        std::fs::set_permissions(
                            &hub_sock_sc,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        let dir_sc_hub = env_sc_hub.instance.dir.clone();
                        let mut reopening_sc = env_sc_hub.state.clone();
                        reopening_sc.phase = Phase::Reopening {
                            attempt_id: LocalId::new(),
                        };
                        if let Some(node) = reopening_sc.node.as_mut() {
                            node.launch_id = LocalId::new();
                        }
                        let stale_hub_reply = serde_json::to_vec(&ControlReply {
                            identity: env_sc_hub.state.identity(Service::Hub)?,
                            endpoint: env_sc_hub.state.endpoint.clone(),
                            phase: reopening_sc.phase,
                            admission: Admission::Closed,
                            reopen_required: true,
                            ready: true,
                            epoch: None,
                            error: Some(Reason::IdentityConflict),
                        })?;
                        let swap_sc_hub = hub_lock_sc.clone();
                        let swap_sc_hub_ret = retained_sc_hub.clone();
                        let sc_hub_srv = tokio::spawn(async move {
                            let (mut stream, _) = hub_listener_sc
                                .accept()
                                .await
                                .map_err(|e| format!("accept: {e}"))?;
                            let mut buf = [0u8; 4096];
                            let _ = stream.read(&mut buf).await;
                            let guard =
                                dir_sc_hub.lock().map_err(|e| format!("state.lock: {e}"))?;
                            let encoded =
                                reopening_sc.encode().map_err(|e| format!("encode: {e}"))?;
                            guard.write(&encoded).map_err(|e| format!("write: {e}"))?;
                            if swap_lock {
                                std::fs::rename(&swap_sc_hub, &swap_sc_hub_ret)
                                    .map_err(|e| format!("rename: {e}"))?;
                                std::fs::write(&swap_sc_hub, b"")
                                    .map_err(|e| format!("write lock: {e}"))?;
                                std::fs::set_permissions(
                                    &swap_sc_hub,
                                    std::fs::Permissions::from_mode(0o600),
                                )
                                .map_err(|e| format!("chmod: {e}"))?;
                            }
                            let response = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                stale_hub_reply.len()
                            );
                            stream
                                .write_all(response.as_bytes())
                                .await
                                .map_err(|e| format!("write headers: {e}"))?;
                            stream
                                .write_all(&stale_hub_reply)
                                .await
                                .map_err(|e| format!("write body: {e}"))?;
                            Ok::<(), String>(())
                        });
                        let got = env_sc_hub
                            .instance
                            .send_hub_mutation(
                                &env_sc_hub.state,
                                Control::Finish {
                                    expected: env_sc_hub.state.phase,
                                },
                            )
                            .await;
                        if swap_lock {
                            assert_eq!(got, Err(Reason::IdentityConflict));
                        } else {
                            let (latest, reply_res) = got.map_err(|r| format!("{r:?}"))?;
                            assert_eq!(reply_res, Err(Reason::Interrupted));
                            assert!(matches!(latest.phase, Phase::Reopening { .. }));
                        }
                        tokio::time::timeout(Duration::from_secs(2), sc_hub_srv).await???;
                        let _ = std::fs::remove_file(&retained_sc_hub);
                    }

                    // (e8c-2a) BeginReopen HTTP 408 (Timeout) with pinned
                    //          unlocked node.lock K1 -> unlocked K2.
                    for (tag, swap_node) in [("re-e8c-to-ctrl", false), ("re-e8c-to-swap", true)] {
                        let mut env_to = new_env(tag, true)?;
                        env_to.state.phase = Phase::NodeStopped {
                            attempt_id: LocalId::new(),
                        };
                        {
                            let guard = env_to.instance.dir.lock()?;
                            guard.write(&env_to.state.encode()?)?;
                        }
                        let hub_lock_to = env_to.location.root.join("hub/hub.lock");
                        let _orig_hub_to =
                            efferian_platform::FileLock::acquire_existing(&hub_lock_to)?;
                        let node_lock_to = env_to.location.root.join("node/node.lock");
                        let retained_node_to = env_to.location.root.join("node/node.lock.old");
                        let hub_sock_to = env_to.location.root.join("hub.sock");
                        let hub_listener_to = tokio::net::UnixListener::bind(&hub_sock_to)?;
                        std::fs::set_permissions(
                            &hub_sock_to,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        let swap_node_lock = node_lock_to.clone();
                        let swap_node_ret = retained_node_to.clone();
                        let to_srv = tokio::spawn(async move {
                            let (mut stream, _) = hub_listener_to
                                .accept()
                                .await
                                .map_err(|e| format!("accept: {e}"))?;
                            let mut buf = [0u8; 4096];
                            let _ = stream.read(&mut buf).await;
                            if swap_node {
                                std::fs::rename(&swap_node_lock, &swap_node_ret)
                                    .map_err(|e| format!("rename: {e}"))?;
                                std::fs::write(&swap_node_lock, b"")
                                    .map_err(|e| format!("write lock: {e}"))?;
                                std::fs::set_permissions(
                                    &swap_node_lock,
                                    std::fs::Permissions::from_mode(0o600),
                                )
                                .map_err(|e| format!("chmod: {e}"))?;
                            }
                            stream
                                .write_all(
                                    b"HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await
                                .map_err(|e| format!("write 408: {e}"))?;
                            Ok::<(), String>(())
                        });
                        let got = env_to
                            .instance
                            .send_hub_mutation(
                                &env_to.state,
                                Control::BeginReopen {
                                    expected: env_to.state.phase,
                                    new_attempt: LocalId::new(),
                                    new_launch: LocalId::new(),
                                },
                            )
                            .await;
                        if swap_node {
                            assert_eq!(got, Err(Reason::IdentityConflict));
                        } else {
                            let (latest, reply_res) = got.map_err(|r| format!("{r:?}"))?;
                            assert_eq!(latest.phase, env_to.state.phase);
                            assert_eq!(reply_res, Err(Reason::Timeout));
                        }
                        tokio::time::timeout(Duration::from_secs(2), to_srv).await???;
                        let _ = std::fs::remove_file(&retained_node_to);
                    }

                    // (e8c-2b) CompleteReopen returning NodeUnavailable with
                    //          in-flight paired node.lock K1 -> unlocked K2.
                    for (tag, swap_node) in [("re-e8c-nu-ctrl", false), ("re-e8c-nu-swap", true)] {
                        let mut env_nu = new_env(tag, true)?;
                        env_nu.state.phase = Phase::Reopening {
                            attempt_id: LocalId::new(),
                        };
                        {
                            let guard = env_nu.instance.dir.lock()?;
                            guard.write(&env_nu.state.encode()?)?;
                        }
                        let hub_lock_nu = env_nu.location.root.join("hub/hub.lock");
                        let _orig_hub_nu =
                            efferian_platform::FileLock::acquire_existing(&hub_lock_nu)?;
                        let node_lock_nu = env_nu.location.root.join("node/node.lock");
                        let retained_node_nu = env_nu.location.root.join("node/node.lock.old");
                        let orig_node_nu =
                            efferian_platform::FileLock::acquire_existing(&node_lock_nu)?;
                        let node_lock_id = orig_node_nu.inode()?;
                        let node_sock_nu = env_nu.location.root.join("node.sock");
                        let node_listener_nu = tokio::net::UnixListener::bind(&node_sock_nu)?;
                        std::fs::set_permissions(
                            &node_sock_nu,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        let (_, node_sock_id) =
                            env_nu.instance.dir.verify_socket_with_inode("node.sock")?;
                        let hub_sock_nu = env_nu.location.root.join("hub.sock");
                        let hub_listener_nu = tokio::net::UnixListener::bind(&hub_sock_nu)?;
                        std::fs::set_permissions(
                            &hub_sock_nu,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        let nu_reply = serde_json::to_vec(&ControlReply {
                            identity: env_nu.state.identity(Service::Hub)?,
                            endpoint: env_nu.state.endpoint.clone(),
                            phase: env_nu.state.phase,
                            admission: Admission::Closed,
                            reopen_required: true,
                            ready: true,
                            epoch: None,
                            error: Some(Reason::NodeUnavailable),
                        })?;
                        let swap_node_lock = node_lock_nu.clone();
                        let swap_node_ret = retained_node_nu.clone();
                        let swap_node_sock = node_sock_nu.clone();
                        let nu_srv = tokio::spawn(async move {
                            let (mut stream, _) = hub_listener_nu
                                .accept()
                                .await
                                .map_err(|e| format!("accept: {e}"))?;
                            let mut buf = [0u8; 4096];
                            let _ = stream.read(&mut buf).await;
                            if swap_node {
                                drop(node_listener_nu);
                                let _ = std::fs::remove_file(&swap_node_sock);
                                std::fs::rename(&swap_node_lock, &swap_node_ret)
                                    .map_err(|e| format!("rename: {e}"))?;
                                std::fs::write(&swap_node_lock, b"")
                                    .map_err(|e| format!("write lock: {e}"))?;
                                std::fs::set_permissions(
                                    &swap_node_lock,
                                    std::fs::Permissions::from_mode(0o600),
                                )
                                .map_err(|e| format!("chmod: {e}"))?;
                            } else {
                                let _keep_node_listener = node_listener_nu;
                            }
                            let response = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                nu_reply.len()
                            );
                            stream
                                .write_all(response.as_bytes())
                                .await
                                .map_err(|e| format!("write headers: {e}"))?;
                            stream
                                .write_all(&nu_reply)
                                .await
                                .map_err(|e| format!("write body: {e}"))?;
                            Ok::<(), String>(())
                        });
                        let got = env_nu
                            .instance
                            .send_hub_mutation(
                                &env_nu.state,
                                Control::CompleteReopen {
                                    node_launch: env_nu.state.node.as_ref().map(|n| n.launch_id),
                                    node_pins: Some(NodePins {
                                        lock: FileInode {
                                            dev: node_lock_id.0,
                                            ino: node_lock_id.1,
                                        },
                                        socket: FileInode {
                                            dev: node_sock_id.0,
                                            ino: node_sock_id.1,
                                        },
                                    }),
                                    expected: env_nu.state.phase,
                                    epoch: Some(3),
                                },
                            )
                            .await;
                        if swap_node {
                            assert_eq!(got, Err(Reason::IdentityConflict));
                        } else {
                            let (latest, reply_res) = got.map_err(|r| format!("{r:?}"))?;
                            assert_eq!(latest.phase, env_nu.state.phase);
                            assert_eq!(reply_res, Err(Reason::NodeUnavailable));
                        }
                        tokio::time::timeout(Duration::from_secs(2), nu_srv).await???;
                        drop(orig_node_nu);
                        let _ = std::fs::remove_file(&retained_node_nu);
                    }

                    // (e8c-3) Pre-RPC phase change (NodeStopped -> Reopening)
                    //         escalates pinned node.lock K1 -> unlocked K2.
                    for (tag, swap_node) in
                        [("re-e8c-phase-ctrl", false), ("re-e8c-phase-swap", true)]
                    {
                        let mut env_ph = new_env(tag, true)?;
                        env_ph.state.phase = Phase::NodeStopped {
                            attempt_id: LocalId::new(),
                        };
                        {
                            let guard = env_ph.instance.dir.lock()?;
                            guard.write(&env_ph.state.encode()?)?;
                        }
                        let node_lock_ph = env_ph.location.root.join("node/node.lock");
                        let retained_node_ph = env_ph.location.root.join("node/node.lock.old");
                        assert!(
                            env_ph
                                .instance
                                .sidecar_free(Service::Node)
                                .map_err(|r| format!("{r:?}"))?
                        );
                        let mut moved = env_ph.state.clone();
                        moved.phase = Phase::Reopening {
                            attempt_id: LocalId::new(),
                        };
                        if let Some(node) = moved.node.as_mut() {
                            node.launch_id = LocalId::new();
                        }
                        {
                            let guard = env_ph.instance.dir.lock()?;
                            guard.write(&moved.encode()?)?;
                        }
                        if swap_node {
                            std::fs::rename(&node_lock_ph, &retained_node_ph)?;
                            std::fs::write(&node_lock_ph, b"")?;
                            std::fs::set_permissions(
                                &node_lock_ph,
                                std::fs::Permissions::from_mode(0o600),
                            )?;
                        }
                        let got = env_ph
                            .instance
                            .send_hub_mutation(
                                &env_ph.state,
                                Control::Finish {
                                    expected: env_ph.state.phase,
                                },
                            )
                            .await;
                        if swap_node {
                            assert_eq!(got, Err(Reason::IdentityConflict));
                        } else {
                            let (latest, reply_res) = got.map_err(|r| format!("{r:?}"))?;
                            assert!(matches!(latest.phase, Phase::Reopening { .. }));
                            assert_eq!(reply_res, Err(Reason::Interrupted));
                        }
                        let _ = std::fs::remove_file(&retained_node_ph);
                    }

                    // (e8c-4) Hub-only CompleteReopen returning 200 OK
                    //         (error: None) verifies pinned unlocked node.lock
                    //         K1 -> unlocked K2 fail-closed.
                    for (tag, swap_node) in [
                        ("re-e8c-hubonly-ctrl", false),
                        ("re-e8c-hubonly-swap", true),
                    ] {
                        let mut env_ho = new_env(tag, false)?;
                        env_ho.state.phase = Phase::Reopening {
                            attempt_id: LocalId::new(),
                        };
                        {
                            let guard = env_ho.instance.dir.lock()?;
                            guard.write(&env_ho.state.encode()?)?;
                        }
                        let hub_lock_ho = env_ho.location.root.join("hub/hub.lock");
                        let _orig_hub_ho =
                            efferian_platform::FileLock::acquire_existing(&hub_lock_ho)?;
                        let node_lock_ho = env_ho.location.root.join("node/node.lock");
                        let retained_node_ho = env_ho.location.root.join("node/node.lock.old");
                        let hub_sock_ho = env_ho.location.root.join("hub.sock");
                        let hub_listener_ho = tokio::net::UnixListener::bind(&hub_sock_ho)?;
                        std::fs::set_permissions(
                            &hub_sock_ho,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        let dir_ho = env_ho.instance.dir.clone();
                        let mut open_ho = env_ho.state.clone();
                        open_ho.phase = Phase::Open;
                        let ho_reply = serde_json::to_vec(&ControlReply {
                            identity: env_ho.state.identity(Service::Hub)?,
                            endpoint: env_ho.state.endpoint.clone(),
                            phase: Phase::Open,
                            admission: Admission::Open,
                            reopen_required: false,
                            ready: true,
                            epoch: None,
                            error: None,
                        })?;
                        let swap_node_lock = node_lock_ho.clone();
                        let swap_node_ret = retained_node_ho.clone();
                        let ho_srv = tokio::spawn(async move {
                            let (mut stream, _) = hub_listener_ho
                                .accept()
                                .await
                                .map_err(|e| format!("accept: {e}"))?;
                            let mut buf = [0u8; 4096];
                            let _ = stream.read(&mut buf).await;
                            let guard = dir_ho.lock().map_err(|e| format!("state.lock: {e}"))?;
                            let encoded = open_ho.encode().map_err(|e| format!("encode: {e}"))?;
                            guard.write(&encoded).map_err(|e| format!("write: {e}"))?;
                            if swap_node {
                                std::fs::rename(&swap_node_lock, &swap_node_ret)
                                    .map_err(|e| format!("rename: {e}"))?;
                                std::fs::write(&swap_node_lock, b"")
                                    .map_err(|e| format!("write lock: {e}"))?;
                                std::fs::set_permissions(
                                    &swap_node_lock,
                                    std::fs::Permissions::from_mode(0o600),
                                )
                                .map_err(|e| format!("chmod: {e}"))?;
                            }
                            let response = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                ho_reply.len()
                            );
                            stream
                                .write_all(response.as_bytes())
                                .await
                                .map_err(|e| format!("write headers: {e}"))?;
                            stream
                                .write_all(&ho_reply)
                                .await
                                .map_err(|e| format!("write body: {e}"))?;
                            Ok::<(), String>(())
                        });
                        let got = env_ho
                            .instance
                            .send_hub_mutation(
                                &env_ho.state,
                                Control::CompleteReopen {
                                    node_launch: None,
                                    node_pins: None,
                                    expected: env_ho.state.phase,
                                    epoch: None,
                                },
                            )
                            .await;
                        if swap_node {
                            assert_eq!(got, Err(Reason::IdentityConflict));
                        } else {
                            let (latest, reply_res) = got.map_err(|r| format!("{r:?}"))?;
                            assert_eq!(latest.phase, Phase::Open);
                            assert!(reply_res.is_ok());
                        }
                        tokio::time::timeout(Duration::from_secs(2), ho_srv).await???;
                        let _ = std::fs::remove_file(&retained_node_ho);
                    }

                    // (e8d) ensure_node rejects swapped pinned hub.lock
                    //       (H1 -> unlocked H2) before rotating node.launch_id
                    //       or spawning efferian-node serve.
                    let env_en_hub = new_env("re-e8d", true)?;
                    let hub_lock_enh = env_en_hub.location.root.join("hub/hub.lock");
                    let retained_enh = env_en_hub.location.root.join("hub/hub.lock.old");
                    let _orig_enh = efferian_platform::FileLock::acquire_existing(&hub_lock_enh)?;
                    env_en_hub
                        .instance
                        .pin_live_lock(Service::Hub)
                        .map_err(|r| format!("{r:?}"))?;
                    let orig_launch_enh = env_en_hub.state.node.as_ref().ok_or("node")?.launch_id;
                    std::fs::rename(&hub_lock_enh, &retained_enh)?;
                    std::fs::write(&hub_lock_enh, b"")?;
                    std::fs::set_permissions(
                        &hub_lock_enh,
                        std::fs::Permissions::from_mode(0o600),
                    )?;
                    assert_eq!(
                        env_en_hub.instance.ensure_node(&env_en_hub.state).await,
                        Err(Reason::IdentityConflict)
                    );
                    assert_eq!(
                        env_en_hub
                            .instance
                            .state()
                            .map_err(|r| format!("{r:?}"))?
                            .node
                            .as_ref()
                            .map(|n| n.launch_id),
                        Some(orig_launch_enh)
                    );
                    let _ = std::fs::remove_file(&retained_enh);

                    // (e8e) Instance::change verifies pinned locks strictly
                    //       inside state.lock before writing local.json:
                    //       deterministic hook confirms state.lock is held,
                    //       control succeeds, and swapping H1 -> unlocked H2
                    //       fails closed with IdentityConflict leaving
                    //       node.launch_id unmutated.
                    for (tag, swap_lock) in [("re-e8e-ctrl", false), ("re-e8e-swap", true)] {
                        let env_ch = new_env(tag, true)?;
                        let hub_lock_ch = env_ch.location.root.join("hub/hub.lock");
                        let retained_ch = env_ch.location.root.join("hub/hub.lock.old");
                        let _orig_ch = efferian_platform::FileLock::acquire_existing(&hub_lock_ch)?;
                        env_ch
                            .instance
                            .pin_live_lock(Service::Hub)
                            .map_err(|r| format!("{r:?}"))?;
                        let orig_launch_ch = env_ch.state.node.as_ref().ok_or("node")?.launch_id;
                        let state_lock_ch = env_ch.location.root.join("state.lock");
                        let mut hook_err: Option<std::io::Error> = None;
                        let change_res = env_ch.instance.change_with_hook(
                            &env_ch.state,
                            || {
                                assert!(matches!(
                                    efferian_platform::FileLock::acquire_existing_if_unowned(
                                        &state_lock_ch,
                                        Duration::ZERO,
                                    ),
                                    Err(efferian_platform::PlatformError::LockContended { .. })
                                ));
                                if swap_lock {
                                    hook_err = std::fs::rename(&hub_lock_ch, &retained_ch)
                                        .and_then(|()| std::fs::write(&hub_lock_ch, b""))
                                        .and_then(|()| {
                                            std::fs::set_permissions(
                                                &hub_lock_ch,
                                                std::fs::Permissions::from_mode(0o600),
                                            )
                                        })
                                        .err();
                                }
                            },
                            |s| {
                                if let Some(n) = s.node.as_mut() {
                                    n.launch_id = LocalId::new();
                                }
                            },
                        );
                        if let Some(err) = hook_err {
                            return Err(err.into());
                        }
                        let after_launch = env_ch
                            .instance
                            .state()
                            .map_err(|r| format!("{r:?}"))?
                            .node
                            .as_ref()
                            .map(|n| n.launch_id);
                        if swap_lock {
                            assert_eq!(change_res, Err(Reason::IdentityConflict));
                            assert_eq!(after_launch, Some(orig_launch_ch));
                        } else {
                            let updated = change_res.map_err(|r| format!("{r:?}"))?;
                            assert_eq!(after_launch, updated.node.as_ref().map(|n| n.launch_id));
                            assert_ne!(after_launch, Some(orig_launch_ch));
                        }
                        let _ = std::fs::remove_file(&retained_ch);
                    }

                    // (e8f) abort_within bounds check_node_ownership within the
                    //       single step deadline (and escalates swapped pinned
                    //       hub.lock on timeout); finish_add_node_error
                    //       escalates hub.lock swap even after Exchanging ->
                    //       None rollback returns Err(error).
                    for (tag, swap_hub) in
                        [("re-e8f-abort-ctrl", false), ("re-e8f-abort-swap", true)]
                    {
                        let mut env_ab = new_env(tag, true)?;
                        let attempt_ab = LocalId::new();
                        env_ab.state.phase = Phase::Frozen {
                            attempt_id: attempt_ab,
                            expires_ns: u64::MAX,
                            session: Some(SessionProof {
                                epoch: 3,
                                enqueued: 0,
                            }),
                        };
                        {
                            let guard = env_ab.instance.dir.lock()?;
                            guard.write(&env_ab.state.encode()?)?;
                        }
                        let hub_lock_ab = env_ab.location.root.join("hub/hub.lock");
                        let retained_hub_ab = env_ab.location.root.join("hub/hub.lock.old");
                        let _orig_hub_ab =
                            efferian_platform::FileLock::acquire_existing(&hub_lock_ab)?;
                        let node_lock_ab = env_ab.location.root.join("node/node.lock");
                        let _orig_node_ab =
                            efferian_platform::FileLock::acquire_existing(&node_lock_ab)?;
                        let node_sock_ab = env_ab.location.root.join("node.sock");
                        let node_listener_ab = tokio::net::UnixListener::bind(&node_sock_ab)?;
                        std::fs::set_permissions(
                            &node_sock_ab,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
                        let (swapped_tx, mut swapped_rx) = tokio::sync::oneshot::channel::<()>();
                        let swap_hub_lock = hub_lock_ab.clone();
                        let swap_hub_ret = retained_hub_ab.clone();
                        let stall_srv = tokio::spawn(async move {
                            let (_stream, _) = node_listener_ab
                                .accept()
                                .await
                                .map_err(|e| format!("accept: {e}"))?;
                            if swap_hub {
                                std::fs::rename(&swap_hub_lock, &swap_hub_ret)
                                    .map_err(|e| format!("rename: {e}"))?;
                                std::fs::write(&swap_hub_lock, b"")
                                    .map_err(|e| format!("write lock: {e}"))?;
                                std::fs::set_permissions(
                                    &swap_hub_lock,
                                    std::fs::Permissions::from_mode(0o600),
                                )
                                .map_err(|e| format!("chmod: {e}"))?;
                            }
                            let _ = swapped_tx.send(());
                            let _ = done_rx.await;
                            Ok::<(), String>(())
                        });
                        let started = std::time::Instant::now();
                        let got = env_ab
                            .instance
                            .abort_within(
                                &env_ab.state,
                                attempt_ab,
                                Reason::Interrupted,
                                Deadline::with_timeout(Duration::from_millis(150)),
                            )
                            .await;
                        assert!(
                            started.elapsed() < Duration::from_secs(1),
                            "abort_within exceeded step deadline: {:?}",
                            started.elapsed()
                        );
                        swapped_rx.try_recv()?;
                        assert_eq!(
                            got,
                            Err(if swap_hub {
                                Reason::IdentityConflict
                            } else {
                                Reason::Interrupted
                            })
                        );
                        let _ = done_tx.send(());
                        tokio::time::timeout(Duration::from_secs(2), stall_srv).await???;
                        let _ = std::fs::remove_file(&retained_hub_ab);
                    }

                    for (tag, swap_hub) in
                        [("re-e8f-enroll-ctrl", false), ("re-e8f-enroll-swap", true)]
                    {
                        let mut env_er = new_env(tag, false)?;
                        let work_root = env_er.location.config.parent().ok_or("parent")?.join("w");
                        std::fs::create_dir_all(&work_root)?;
                        env_er.state.node = Some(efferian_protocol::local::LocalNode {
                            work_root,
                            launch_id: LocalId::new(),
                            registration: Registration::Exchanging,
                        });
                        {
                            let guard = env_er.instance.dir.lock()?;
                            guard.write(&env_er.state.encode()?)?;
                        }
                        let hub_lock_er = env_er.location.root.join("hub/hub.lock");
                        let retained_hub_er = env_er.location.root.join("hub/hub.lock.old");
                        let _orig_hub_er =
                            efferian_platform::FileLock::acquire_existing(&hub_lock_er)?;
                        env_er
                            .instance
                            .pin_live_lock(Service::Hub)
                            .map_err(|r| format!("{r:?}"))?;
                        // Simulate helper rollback Exchanging -> Enrolling
                        // before releasing node.lock, while hub.lock swaps in
                        // flight.
                        let mut rolled_back = env_er.state.clone();
                        if let Some(node) = rolled_back.node.as_mut() {
                            node.registration = Registration::Enrolling;
                        }
                        {
                            let guard = env_er.instance.dir.lock()?;
                            guard.write(&rolled_back.encode()?)?;
                        }
                        if swap_hub {
                            std::fs::rename(&hub_lock_er, &retained_hub_er)?;
                            std::fs::write(&hub_lock_er, b"")?;
                            std::fs::set_permissions(
                                &hub_lock_er,
                                std::fs::Permissions::from_mode(0o600),
                            )?;
                        }
                        let got = env_er
                            .instance
                            .finish_add_node_error(
                                &env_er.state,
                                Reason::Unavailable,
                                Deadline::new(),
                            )
                            .await;
                        assert_eq!(
                            got,
                            Err(if swap_hub {
                                Reason::IdentityConflict
                            } else {
                                Reason::Unavailable
                            })
                        );
                        let _ = std::fs::remove_file(&retained_hub_er);
                    }

                    // (e8f-open) abort_within in Phase::Open forwards the
                    //            caller's shared Deadline to
                    //            wait_hub_open_within instead of allocating a
                    //            fresh 45s budget (and escalates swapped
                    //            hub.lock on timeout).
                    for (tag, swap_hub) in [("re-e8f-open-ctrl", false), ("re-e8f-open-swap", true)]
                    {
                        let env_ao = new_env(tag, false)?;
                        let hub_lock_ao = env_ao.location.root.join("hub/hub.lock");
                        let retained_hub_ao = env_ao.location.root.join("hub/hub.lock.old");
                        let _orig_hub_ao =
                            efferian_platform::FileLock::acquire_existing(&hub_lock_ao)?;
                        let hub_sock_ao = env_ao.location.root.join("hub.sock");
                        let hub_listener_ao = tokio::net::UnixListener::bind(&hub_sock_ao)?;
                        std::fs::set_permissions(
                            &hub_sock_ao,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        let closed_body = serde_json::to_vec(&ControlReply {
                            identity: env_ao.state.identity(Service::Hub)?,
                            endpoint: env_ao.state.endpoint.clone(),
                            phase: Phase::Open,
                            admission: Admission::Closed,
                            reopen_required: false,
                            ready: true,
                            epoch: None,
                            error: None,
                        })?;
                        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
                        let inspect_count =
                            std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
                        let srv_inspect_count = inspect_count.clone();
                        let swap_hub_lock = hub_lock_ao.clone();
                        let swap_hub_ret = retained_hub_ao.clone();
                        let ao_srv = tokio::spawn(async move {
                            let mut swapped = false;
                            loop {
                                tokio::select! {
                                    _ = &mut stop_rx => break,
                                    accepted = hub_listener_ao.accept() => {
                                        let (mut stream, _) =
                                            accepted.map_err(|e| format!("accept: {e}"))?;
                                        let mut buf = [0u8; 4096];
                                        let _ = stream.read(&mut buf).await;
                                        srv_inspect_count.fetch_add(1, Ordering::SeqCst);
                                        if swap_hub && !swapped {
                                            swapped = true;
                                            std::fs::rename(&swap_hub_lock, &swap_hub_ret)
                                                .map_err(|e| format!("rename: {e}"))?;
                                            std::fs::write(&swap_hub_lock, b"")
                                                .map_err(|e| format!("write lock: {e}"))?;
                                            std::fs::set_permissions(
                                                &swap_hub_lock,
                                                std::fs::Permissions::from_mode(0o600),
                                            )
                                            .map_err(|e| format!("chmod: {e}"))?;
                                        }
                                        let response = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                            closed_body.len()
                                        );
                                        let _ = stream.write_all(response.as_bytes()).await;
                                        let _ = stream.write_all(&closed_body).await;
                                    }
                                }
                            }
                            Ok::<(), String>(())
                        });
                        let started = std::time::Instant::now();
                        let got = env_ao
                            .instance
                            .abort_within(
                                &env_ao.state,
                                LocalId::new(),
                                Reason::Interrupted,
                                Deadline::with_timeout(Duration::from_millis(120)),
                            )
                            .await;
                        let elapsed = started.elapsed();
                        assert!(
                            elapsed < Duration::from_secs(1),
                            "abort_within(Phase::Open) exceeded shared deadline: {elapsed:?}"
                        );
                        if !swap_hub {
                            assert!(
                                elapsed >= Duration::from_millis(100),
                                "abort_within(Phase::Open) exited before shared deadline: {elapsed:?}"
                            );
                            assert!(
                                inspect_count.load(Ordering::SeqCst) >= 2,
                                "abort_within(Phase::Open) must keep polling Admission::Closed until deadline"
                            );
                        } else {
                            assert!(inspect_count.load(Ordering::SeqCst) >= 1);
                        }
                        assert_eq!(
                            got,
                            Err(if swap_hub {
                                Reason::IdentityConflict
                            } else {
                                Reason::Interrupted
                            })
                        );
                        let _ = stop_tx.send(());
                        tokio::time::timeout(Duration::from_secs(2), ao_srv).await???;
                        let _ = std::fs::remove_file(&retained_hub_ao);
                    }

                    // (e8g) Instance::released verifies pinned locks strictly
                    //       inside state.lock before returning Ok: swapping
                    //       hub.lock H1 -> unlocked H2 after acquiring
                    //       _sidecar while holding state.lock fails closed
                    //       with IdentityConflict on local down.
                    for (tag, swap_hub) in [("re-e8g-rel-ctrl", false), ("re-e8g-rel-swap", true)] {
                        let mut env_rel = new_env(tag, false)?;
                        env_rel.state.phase = Phase::Stopped {
                            attempt_id: LocalId::new(),
                        };
                        {
                            let guard = env_rel.instance.dir.lock()?;
                            guard.write(&env_rel.state.encode()?)?;
                        }
                        let hub_lock_rel = env_rel.location.root.join("hub/hub.lock");
                        let retained_hub_rel = env_rel.location.root.join("hub/hub.lock.old");
                        let state_lock_rel = env_rel.location.root.join("state.lock");
                        let mut hook_err: Option<std::io::Error> = None;
                        let mut deadline_rel = Deadline::new();
                        let got = env_rel
                            .instance
                            .released_with_hook(
                                &env_rel.state,
                                Service::Hub,
                                &mut deadline_rel,
                                || {
                                    assert!(matches!(
                                        efferian_platform::FileLock::acquire_existing_if_unowned(
                                            &state_lock_rel,
                                            Duration::ZERO,
                                        ),
                                        Err(efferian_platform::PlatformError::LockContended { .. })
                                    ));
                                    if swap_hub {
                                        hook_err =
                                            std::fs::rename(&hub_lock_rel, &retained_hub_rel)
                                                .and_then(|()| std::fs::write(&hub_lock_rel, b""))
                                                .and_then(|()| {
                                                    std::fs::set_permissions(
                                                        &hub_lock_rel,
                                                        std::fs::Permissions::from_mode(0o600),
                                                    )
                                                })
                                                .err();
                                    }
                                },
                            )
                            .await;
                        if let Some(err) = hook_err {
                            return Err(err.into());
                        }
                        if swap_hub {
                            assert_eq!(got, Err(Reason::IdentityConflict));
                        } else {
                            assert_eq!(got, Ok(env_rel.state.clone()));
                        }
                        let _ = std::fs::remove_file(&retained_hub_rel);
                    }

                    // (e8h) Ok-exit boundaries verify all pinned locks via
                    //       finalize_pinned_locks:
                    //       1) Hub-only wait_hub_open_within catches in-flight
                    //          pinned node.lock K1 -> unlocked K2.
                    //       2) Paired confirm_ready catches in-flight pinned
                    //          hub.lock H1 -> locked foreign H2 during
                    //          inspect_once(Node).
                    //       3) Paired Instance::runtime catches pinned
                    //          node.lock K1 -> unlocked K2 before returning
                    //          Runtime to stage / mint_enrollment.
                    for (tag, swap_node) in
                        [("re-e8h-open-ctrl", false), ("re-e8h-open-swap", true)]
                    {
                        let env_wo = new_env(tag, false)?;
                        let hub_lock_wo = env_wo.location.root.join("hub/hub.lock");
                        let _orig_hub_wo =
                            efferian_platform::FileLock::acquire_existing(&hub_lock_wo)?;
                        let node_lock_wo = env_wo.location.root.join("node/node.lock");
                        let retained_node_wo = env_wo.location.root.join("node/node.lock.old");
                        assert!(
                            env_wo
                                .instance
                                .sidecar_free(Service::Node)
                                .map_err(|r| format!("{r:?}"))?
                        );
                        let hub_sock_wo = env_wo.location.root.join("hub.sock");
                        let hub_listener_wo = tokio::net::UnixListener::bind(&hub_sock_wo)?;
                        std::fs::set_permissions(
                            &hub_sock_wo,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        let open_body = serde_json::to_vec(&ControlReply {
                            identity: env_wo.state.identity(Service::Hub)?,
                            endpoint: env_wo.state.endpoint.clone(),
                            phase: Phase::Open,
                            admission: Admission::Open,
                            reopen_required: false,
                            ready: true,
                            epoch: None,
                            error: None,
                        })?;
                        let swap_node_lock = node_lock_wo.clone();
                        let swap_node_ret = retained_node_wo.clone();
                        let wo_srv = tokio::spawn(async move {
                            let (mut stream, _) = hub_listener_wo
                                .accept()
                                .await
                                .map_err(|e| format!("accept: {e}"))?;
                            let mut buf = [0u8; 4096];
                            let _ = stream.read(&mut buf).await;
                            if swap_node {
                                std::fs::rename(&swap_node_lock, &swap_node_ret)
                                    .map_err(|e| format!("rename: {e}"))?;
                                std::fs::write(&swap_node_lock, b"")
                                    .map_err(|e| format!("write lock: {e}"))?;
                                std::fs::set_permissions(
                                    &swap_node_lock,
                                    std::fs::Permissions::from_mode(0o600),
                                )
                                .map_err(|e| format!("chmod: {e}"))?;
                            }
                            let response = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                open_body.len()
                            );
                            stream
                                .write_all(response.as_bytes())
                                .await
                                .map_err(|e| format!("write headers: {e}"))?;
                            stream
                                .write_all(&open_body)
                                .await
                                .map_err(|e| format!("write body: {e}"))?;
                            Ok::<(), String>(())
                        });
                        let got = env_wo
                            .instance
                            .wait_hub_open_within(&env_wo.state, Deadline::new())
                            .await;
                        if swap_node {
                            assert_eq!(got, Err(Reason::IdentityConflict));
                        } else {
                            assert_eq!(got, Ok(env_wo.state.clone()));
                        }
                        tokio::time::timeout(Duration::from_secs(2), wo_srv).await???;
                        let _ = std::fs::remove_file(&retained_node_wo);
                    }

                    for (tag, swap_hub) in
                        [("re-e8h-ready-ctrl", false), ("re-e8h-ready-swap", true)]
                    {
                        let env_cr = new_env(tag, true)?;
                        let hub_lock_cr = env_cr.location.root.join("hub/hub.lock");
                        let retained_hub_cr = env_cr.location.root.join("hub/hub.lock.old");
                        let _orig_hub_cr =
                            efferian_platform::FileLock::acquire_existing(&hub_lock_cr)?;
                        let node_lock_cr = env_cr.location.root.join("node/node.lock");
                        let _orig_node_cr =
                            efferian_platform::FileLock::acquire_existing(&node_lock_cr)?;
                        let hub_sock_cr = env_cr.location.root.join("hub.sock");
                        let hub_listener_cr = tokio::net::UnixListener::bind(&hub_sock_cr)?;
                        std::fs::set_permissions(
                            &hub_sock_cr,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        let node_sock_cr = env_cr.location.root.join("node.sock");
                        let node_listener_cr = tokio::net::UnixListener::bind(&node_sock_cr)?;
                        std::fs::set_permissions(
                            &node_sock_cr,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        let hub_body = serde_json::to_vec(&ControlReply {
                            identity: env_cr.state.identity(Service::Hub)?,
                            endpoint: env_cr.state.endpoint.clone(),
                            phase: Phase::Open,
                            admission: Admission::Open,
                            reopen_required: false,
                            ready: true,
                            epoch: Some(7),
                            error: None,
                        })?;
                        let node_body = serde_json::to_vec(&ControlReply {
                            identity: env_cr.state.identity(Service::Node)?,
                            endpoint: env_cr.state.endpoint.clone(),
                            phase: Phase::Open,
                            admission: Admission::Unknown,
                            reopen_required: false,
                            ready: true,
                            epoch: Some(7),
                            error: None,
                        })?;
                        let hub_srv = tokio::spawn(async move {
                            let (mut stream, _) = hub_listener_cr
                                .accept()
                                .await
                                .map_err(|e| format!("hub accept: {e}"))?;
                            let mut buf = [0u8; 4096];
                            let _ = stream.read(&mut buf).await;
                            let response = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                hub_body.len()
                            );
                            stream
                                .write_all(response.as_bytes())
                                .await
                                .map_err(|e| format!("hub headers: {e}"))?;
                            stream
                                .write_all(&hub_body)
                                .await
                                .map_err(|e| format!("hub body: {e}"))?;
                            Ok::<(), String>(())
                        });
                        let (foreign_tx, mut foreign_rx) = tokio::sync::oneshot::channel();
                        let swap_hub_lock = hub_lock_cr.clone();
                        let swap_hub_ret = retained_hub_cr.clone();
                        let node_srv = tokio::spawn(async move {
                            let (mut stream, _) = node_listener_cr
                                .accept()
                                .await
                                .map_err(|e| format!("node accept: {e}"))?;
                            let mut buf = [0u8; 4096];
                            let _ = stream.read(&mut buf).await;
                            if swap_hub {
                                std::fs::rename(&swap_hub_lock, &swap_hub_ret)
                                    .map_err(|e| format!("rename: {e}"))?;
                                let foreign =
                                    efferian_platform::FileLock::acquire_exclusive(&swap_hub_lock)
                                        .map_err(|e| format!("acquire foreign: {e}"))?;
                                foreign_tx
                                    .send(foreign)
                                    .map_err(|_| "foreign_tx dropped".to_owned())?;
                            }
                            stream
                                .write_all(&node_body)
                                .await
                                .map_err(|e| format!("node body: {e}"))?;
                            stream
                                .write_all(b"\n")
                                .await
                                .map_err(|e| format!("node nl: {e}"))?;
                            Ok::<(), String>(())
                        });
                        let got = env_cr.instance.confirm_ready(&env_cr.state).await;
                        if swap_hub {
                            assert_eq!(got, Err(Reason::IdentityConflict));
                            let _foreign_guard = foreign_rx.try_recv()?;
                        } else {
                            assert_eq!(got, Ok(env_cr.state.clone()));
                        }
                        tokio::time::timeout(Duration::from_secs(2), hub_srv).await???;
                        tokio::time::timeout(Duration::from_secs(2), node_srv).await???;
                        let _ = std::fs::remove_file(&retained_hub_cr);
                    }

                    for (tag, swap_node) in [("re-e8h-rt-ctrl", false), ("re-e8h-rt-swap", true)] {
                        let env_rt = new_env(tag, true)?;
                        let owner_path = env_rt.location.root.join("owner.token");
                        std::fs::write(&owner_path, b"eff_local_owner_token_1234567890\n")?;
                        std::fs::set_permissions(
                            &owner_path,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        let hub_lock_rt = env_rt.location.root.join("hub/hub.lock");
                        let _orig_hub_rt =
                            efferian_platform::FileLock::acquire_existing(&hub_lock_rt)?;
                        let node_lock_rt = env_rt.location.root.join("node/node.lock");
                        let retained_node_rt = env_rt.location.root.join("node/node.lock.old");
                        let _orig_node_rt =
                            efferian_platform::FileLock::acquire_existing(&node_lock_rt)?;
                        env_rt
                            .instance
                            .pin_live_lock(Service::Node)
                            .map_err(|r| format!("{r:?}"))?;
                        let hub_sock_rt = env_rt.location.root.join("hub.sock");
                        let hub_listener_rt = tokio::net::UnixListener::bind(&hub_sock_rt)?;
                        std::fs::set_permissions(
                            &hub_sock_rt,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        let hub_body = serde_json::to_vec(&ControlReply {
                            identity: env_rt.state.identity(Service::Hub)?,
                            endpoint: env_rt.state.endpoint.clone(),
                            phase: Phase::Open,
                            admission: Admission::Open,
                            reopen_required: false,
                            ready: true,
                            epoch: Some(7),
                            error: None,
                        })?;
                        let swap_node_lock = node_lock_rt.clone();
                        let swap_node_ret = retained_node_rt.clone();
                        let rt_srv = tokio::spawn(async move {
                            let (mut stream, _) = hub_listener_rt
                                .accept()
                                .await
                                .map_err(|e| format!("hub accept: {e}"))?;
                            let mut buf = [0u8; 4096];
                            let _ = stream.read(&mut buf).await;
                            if swap_node {
                                std::fs::rename(&swap_node_lock, &swap_node_ret)
                                    .map_err(|e| format!("rename: {e}"))?;
                                std::fs::write(&swap_node_lock, b"")
                                    .map_err(|e| format!("write lock: {e}"))?;
                                std::fs::set_permissions(
                                    &swap_node_lock,
                                    std::fs::Permissions::from_mode(0o600),
                                )
                                .map_err(|e| format!("chmod: {e}"))?;
                            }
                            let response = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                hub_body.len()
                            );
                            stream
                                .write_all(response.as_bytes())
                                .await
                                .map_err(|e| format!("hub headers: {e}"))?;
                            stream
                                .write_all(&hub_body)
                                .await
                                .map_err(|e| format!("hub body: {e}"))?;
                            Ok::<(), String>(())
                        });
                        let got = env_rt
                            .instance
                            .runtime(&env_rt.state, crate::support::Output::Json)
                            .await;
                        if swap_node {
                            assert_eq!(got.err(), Some(Reason::IdentityConflict));
                        } else {
                            assert!(got.is_ok(), "unexpected runtime error: {:?}", got.err());
                        }
                        tokio::time::timeout(Duration::from_secs(2), rt_srv).await???;
                        let _ = std::fs::remove_file(&retained_node_rt);
                    }

                    // (e8h-cr) confirm_ready itself escalates a swapped pinned
                    //          hub.lock even when it exits before calling
                    //          ready_epoch (phase is Reopening != Open).
                    for (tag, swap_hub) in [
                        ("re-e8h-cr-phase-ctrl", false),
                        ("re-e8h-cr-phase-swap", true),
                    ] {
                        let mut env_crp = new_env(tag, true)?;
                        env_crp.state.phase = Phase::Reopening {
                            attempt_id: LocalId::new(),
                        };
                        {
                            let guard = env_crp.instance.dir.lock()?;
                            guard.write(&env_crp.state.encode()?)?;
                        }
                        let hub_lock_crp = env_crp.location.root.join("hub/hub.lock");
                        let retained_hub_crp = env_crp.location.root.join("hub/hub.lock.old");
                        let _orig_hub_crp =
                            efferian_platform::FileLock::acquire_existing(&hub_lock_crp)?;
                        env_crp
                            .instance
                            .pin_live_lock(Service::Hub)
                            .map_err(|r| format!("{r:?}"))?;
                        if swap_hub {
                            std::fs::rename(&hub_lock_crp, &retained_hub_crp)?;
                            std::fs::write(&hub_lock_crp, b"")?;
                            std::fs::set_permissions(
                                &hub_lock_crp,
                                std::fs::Permissions::from_mode(0o600),
                            )?;
                        }
                        let got = env_crp.instance.confirm_ready(&env_crp.state).await;
                        assert_eq!(
                            got,
                            Err(if swap_hub {
                                Reason::IdentityConflict
                            } else {
                                Reason::Interrupted
                            })
                        );
                        let _ = std::fs::remove_file(&retained_hub_crp);
                    }

                    // (e8i) Location::status_within / observe:
                    //       1) Hub-only status catches in-flight node.lock
                    //          replacement (locked K2, unlocked K2, or foreign
                    //          LOCK_EX on K1) during Hub Inspect.
                    //       2) Paired status catches in-flight hub.lock swap
                    //          (H1 -> locked foreign H2) during Node Inspect
                    //          after Hub Inspect finishes.
                    //       3) status_within bounds repeated Settling
                    //          observations under one shared Deadline (and
                    //          escalates hub.lock swap during settling).
                    for (tag, mode) in [
                        ("re-e8i-ho-ctrl", 0u8),
                        ("re-e8i-ho-locked", 1u8),
                        ("re-e8i-ho-unlocked", 2u8),
                        ("re-e8i-ho-ex", 3u8),
                        ("re-e8i-ho-session", 4u8),
                    ] {
                        let env_st = new_env(tag, false)?;
                        let hub_lock_st = env_st.location.root.join("hub/hub.lock");
                        let _orig_hub_st =
                            efferian_platform::FileLock::acquire_existing(&hub_lock_st)?;
                        let node_lock_st = env_st.location.root.join("node/node.lock");
                        let retained_node_st = env_st.location.root.join("node/node.lock.old");
                        if mode == 4 {
                            // Pin K1 on the command's Instance, then replace it
                            // before real finish_report(..., true, Some(&instance), ...).
                            assert!(
                                env_st
                                    .instance
                                    .sidecar_free(Service::Node)
                                    .map_err(|r| format!("{r:?}"))?
                            );
                            std::fs::rename(&node_lock_st, &retained_node_st)?;
                            std::fs::write(&node_lock_st, b"")?;
                            std::fs::set_permissions(
                                &node_lock_st,
                                std::fs::Permissions::from_mode(0o600),
                            )?;
                            let (report, err) = crate::local::finish_report(
                                &env_st.location,
                                Ok(()),
                                true,
                                Some(&env_st.instance),
                                false,
                                false,
                            )
                            .await;
                            assert_eq!(err, None);
                            assert_eq!(report.state, crate::local::State::Conflict);
                            assert_eq!(report.reason, Some(Reason::IdentityConflict));
                            let _ = std::fs::remove_file(&retained_node_st);
                            continue;
                        }
                        drop(env_st._coordinator);
                        let hub_sock_st = env_st.location.root.join("hub.sock");
                        let hub_listener_st = tokio::net::UnixListener::bind(&hub_sock_st)?;
                        std::fs::set_permissions(
                            &hub_sock_st,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        let ok_body = serde_json::to_vec(&ControlReply {
                            identity: env_st.state.identity(Service::Hub)?,
                            endpoint: env_st.state.endpoint.clone(),
                            phase: Phase::Open,
                            admission: Admission::Open,
                            reopen_required: false,
                            ready: true,
                            epoch: None,
                            error: None,
                        })?;
                        let (foreign_tx, mut foreign_rx) = tokio::sync::oneshot::channel();
                        let swap_node_lock = node_lock_st.clone();
                        let swap_node_ret = retained_node_st.clone();
                        let st_srv = tokio::spawn(async move {
                            let (mut stream, _) = hub_listener_st
                                .accept()
                                .await
                                .map_err(|e| format!("accept: {e}"))?;
                            let mut buf = [0u8; 4096];
                            let _ = stream.read(&mut buf).await;
                            match mode {
                                1 => {
                                    std::fs::rename(&swap_node_lock, &swap_node_ret)
                                        .map_err(|e| format!("rename: {e}"))?;
                                    let foreign = efferian_platform::FileLock::acquire_exclusive(
                                        &swap_node_lock,
                                    )
                                    .map_err(|e| format!("acquire foreign: {e}"))?;
                                    foreign_tx
                                        .send(foreign)
                                        .map_err(|_| "foreign_tx dropped".to_owned())?;
                                }
                                2 => {
                                    std::fs::rename(&swap_node_lock, &swap_node_ret)
                                        .map_err(|e| format!("rename: {e}"))?;
                                    std::fs::write(&swap_node_lock, b"")
                                        .map_err(|e| format!("write lock: {e}"))?;
                                    std::fs::set_permissions(
                                        &swap_node_lock,
                                        std::fs::Permissions::from_mode(0o600),
                                    )
                                    .map_err(|e| format!("chmod: {e}"))?;
                                }
                                3 => {
                                    let foreign = efferian_platform::FileLock::acquire_existing(
                                        &swap_node_lock,
                                    )
                                    .map_err(|e| format!("acquire existing: {e}"))?;
                                    foreign_tx
                                        .send(foreign)
                                        .map_err(|_| "foreign_tx dropped".to_owned())?;
                                }
                                _ => {}
                            }
                            let response = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                ok_body.len()
                            );
                            stream
                                .write_all(response.as_bytes())
                                .await
                                .map_err(|e| format!("headers: {e}"))?;
                            stream
                                .write_all(&ok_body)
                                .await
                                .map_err(|e| format!("body: {e}"))?;
                            Ok::<(), String>(())
                        });
                        let report = env_st
                            .location
                            .status_within(false, None, Deadline::new())
                            .await;
                        if mode == 0 {
                            assert_eq!(report.state, crate::local::State::Ready);
                            assert_eq!(report.reason, None);
                        } else {
                            assert_eq!(report.state, crate::local::State::Conflict);
                            assert_eq!(report.reason, Some(Reason::IdentityConflict));
                            if mode == 1 || mode == 3 {
                                let _foreign_guard = foreign_rx.try_recv()?;
                            }
                        }
                        tokio::time::timeout(Duration::from_secs(2), st_srv).await???;
                        let _ = std::fs::remove_file(&retained_node_st);
                    }

                    for (tag, swap_hub) in [("re-e8i-pair-ctrl", false), ("re-e8i-pair-swap", true)]
                    {
                        let env_sp = new_env(tag, true)?;
                        drop(env_sp._coordinator);
                        let hub_lock_sp = env_sp.location.root.join("hub/hub.lock");
                        let retained_hub_sp = env_sp.location.root.join("hub/hub.lock.old");
                        let _orig_hub_sp =
                            efferian_platform::FileLock::acquire_existing(&hub_lock_sp)?;
                        let node_lock_sp = env_sp.location.root.join("node/node.lock");
                        let _orig_node_sp =
                            efferian_platform::FileLock::acquire_existing(&node_lock_sp)?;
                        let hub_sock_sp = env_sp.location.root.join("hub.sock");
                        let hub_listener_sp = tokio::net::UnixListener::bind(&hub_sock_sp)?;
                        std::fs::set_permissions(
                            &hub_sock_sp,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        let node_sock_sp = env_sp.location.root.join("node.sock");
                        let node_listener_sp = tokio::net::UnixListener::bind(&node_sock_sp)?;
                        std::fs::set_permissions(
                            &node_sock_sp,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        let hub_body = serde_json::to_vec(&ControlReply {
                            identity: env_sp.state.identity(Service::Hub)?,
                            endpoint: env_sp.state.endpoint.clone(),
                            phase: Phase::Open,
                            admission: Admission::Open,
                            reopen_required: false,
                            ready: true,
                            epoch: Some(7),
                            error: None,
                        })?;
                        let node_body = serde_json::to_vec(&ControlReply {
                            identity: env_sp.state.identity(Service::Node)?,
                            endpoint: env_sp.state.endpoint.clone(),
                            phase: Phase::Open,
                            admission: Admission::Unknown,
                            reopen_required: false,
                            ready: true,
                            epoch: Some(7),
                            error: None,
                        })?;
                        let (hub_closed_tx, hub_closed_rx) = tokio::sync::oneshot::channel::<()>();
                        let hub_srv = tokio::spawn(async move {
                            let (mut stream, _) = hub_listener_sp
                                .accept()
                                .await
                                .map_err(|e| format!("hub accept: {e}"))?;
                            let mut buf = [0u8; 4096];
                            let _ = stream.read(&mut buf).await;
                            let response = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                hub_body.len()
                            );
                            stream
                                .write_all(response.as_bytes())
                                .await
                                .map_err(|e| format!("hub headers: {e}"))?;
                            stream
                                .write_all(&hub_body)
                                .await
                                .map_err(|e| format!("hub body: {e}"))?;
                            let _ = stream.read(&mut buf).await;
                            let _ = hub_closed_tx.send(());
                            Ok::<(), String>(())
                        });
                        let (foreign_tx, mut foreign_rx) = tokio::sync::oneshot::channel();
                        let swap_hub_lock = hub_lock_sp.clone();
                        let swap_hub_ret = retained_hub_sp.clone();
                        let node_srv = tokio::spawn(async move {
                            let (mut stream, _) = node_listener_sp
                                .accept()
                                .await
                                .map_err(|e| format!("node accept: {e}"))?;
                            let mut buf = [0u8; 4096];
                            let _ = stream.read(&mut buf).await;
                            let _ = hub_closed_rx.await;
                            for _ in 0..4 {
                                tokio::task::yield_now().await;
                            }
                            if swap_hub {
                                std::fs::rename(&swap_hub_lock, &swap_hub_ret)
                                    .map_err(|e| format!("rename: {e}"))?;
                                let foreign =
                                    efferian_platform::FileLock::acquire_exclusive(&swap_hub_lock)
                                        .map_err(|e| format!("acquire foreign: {e}"))?;
                                foreign_tx
                                    .send(foreign)
                                    .map_err(|_| "foreign_tx dropped".to_owned())?;
                            }
                            stream
                                .write_all(&node_body)
                                .await
                                .map_err(|e| format!("node body: {e}"))?;
                            stream
                                .write_all(b"\n")
                                .await
                                .map_err(|e| format!("node nl: {e}"))?;
                            Ok::<(), String>(())
                        });
                        let report = env_sp
                            .location
                            .status_within(false, None, Deadline::new())
                            .await;
                        if swap_hub {
                            assert_eq!(report.state, crate::local::State::Conflict);
                            assert_eq!(report.reason, Some(Reason::IdentityConflict));
                            let _foreign_guard = foreign_rx.try_recv()?;
                        } else {
                            assert_eq!(report.state, crate::local::State::Ready);
                            assert_eq!(report.reason, None);
                        }
                        tokio::time::timeout(Duration::from_secs(2), hub_srv).await???;
                        tokio::time::timeout(Duration::from_secs(2), node_srv).await???;
                        let _ = std::fs::remove_file(&retained_hub_sp);
                    }

                    for (tag, swap_hub) in [("re-e8i-dl-ctrl", false), ("re-e8i-dl-swap", true)] {
                        let env_dl = new_env(tag, false)?;
                        drop(env_dl._coordinator);
                        let hub_lock_dl = env_dl.location.root.join("hub/hub.lock");
                        let retained_hub_dl = env_dl.location.root.join("hub/hub.lock.old");
                        let _orig_hub_dl =
                            efferian_platform::FileLock::acquire_existing(&hub_lock_dl)?;
                        let hub_sock_dl = env_dl.location.root.join("hub.sock");
                        let hub_listener_dl = tokio::net::UnixListener::bind(&hub_sock_dl)?;
                        std::fs::set_permissions(
                            &hub_sock_dl,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        let closed_body = serde_json::to_vec(&ControlReply {
                            identity: env_dl.state.identity(Service::Hub)?,
                            endpoint: env_dl.state.endpoint.clone(),
                            phase: Phase::Open,
                            admission: Admission::Closed,
                            reopen_required: false,
                            ready: true,
                            epoch: None,
                            error: None,
                        })?;
                        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
                        let inspect_count =
                            std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
                        let srv_inspect_count = inspect_count.clone();
                        let swap_hub_lock = hub_lock_dl.clone();
                        let swap_hub_ret = retained_hub_dl.clone();
                        let dl_srv = tokio::spawn(async move {
                            loop {
                                tokio::select! {
                                    _ = &mut stop_rx => break,
                                    accepted = hub_listener_dl.accept() => {
                                        let (mut stream, _) =
                                            accepted.map_err(|e| format!("accept: {e}"))?;
                                        let mut buf = [0u8; 4096];
                                        let _ = stream.read(&mut buf).await;
                                        let count = srv_inspect_count.fetch_add(1, Ordering::SeqCst) + 1;
                                        if swap_hub && count == 2 {
                                            std::fs::rename(&swap_hub_lock, &swap_hub_ret)
                                                .map_err(|e| format!("rename: {e}"))?;
                                            std::fs::write(&swap_hub_lock, b"")
                                                .map_err(|e| format!("write lock: {e}"))?;
                                            std::fs::set_permissions(
                                                &swap_hub_lock,
                                                std::fs::Permissions::from_mode(0o600),
                                            )
                                            .map_err(|e| format!("chmod: {e}"))?;
                                        }
                                        let response = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                            closed_body.len()
                                        );
                                        let _ = stream.write_all(response.as_bytes()).await;
                                        let _ = stream.write_all(&closed_body).await;
                                    }
                                }
                            }
                            Ok::<(), String>(())
                        });
                        let started = std::time::Instant::now();
                        let report = env_dl
                            .location
                            .status_within(
                                false,
                                None,
                                Deadline::with_timeout(Duration::from_millis(120)),
                            )
                            .await;
                        let elapsed = started.elapsed();
                        assert!(
                            elapsed < Duration::from_secs(1),
                            "status_within exceeded shared deadline: {elapsed:?}"
                        );
                        if swap_hub {
                            assert!(inspect_count.load(Ordering::SeqCst) >= 2);
                            assert_eq!(report.state, crate::local::State::Conflict);
                            assert_eq!(report.reason, Some(Reason::IdentityConflict));
                        } else {
                            assert!(
                                elapsed >= Duration::from_millis(100),
                                "status_within exited before shared deadline: {elapsed:?}"
                            );
                            assert!(
                                inspect_count.load(Ordering::SeqCst) >= 2,
                                "status_within must retry Settling observations until deadline"
                            );
                            assert_eq!(report.state, crate::local::State::Degraded);
                            assert_eq!(report.reason, Some(Reason::Timeout));
                        }
                        let _ = stop_tx.send(());
                        tokio::time::timeout(Duration::from_secs(2), dl_srv).await???;
                        let _ = std::fs::remove_file(&retained_hub_dl);
                    }

                    // (e8j) Additional status/finish_report boundary regressions:
                    //   1) finish_report with reused session still runs
                    //      LocalDir::open (catching chmod 0644 on local.lock).
                    //   2) Paired status re-observes (never returns Ready) if
                    //      Hub releases the same hub.lock inode during Node
                    //      Inspect.
                    //   3) Paired status preserves proved IdentityConflict
                    //      (HTTP 409) from Hub even when Node Inspect hits the
                    //      shared Deadline.
                    //   4) Hub-only status does not report a false Conflict
                    //      when a concurrent `up --node` acquires local.lock
                    //      and node.lock during Hub Inspect.
                    for (tag, tamper_local_lock) in
                        [("re-e8j-open-ctrl", false), ("re-e8j-open-chmod", true)]
                    {
                        let mut env_op = new_env(tag, false)?;
                        env_op.state.phase = Phase::Stopped {
                            attempt_id: LocalId::new(),
                        };
                        {
                            let guard = env_op.instance.dir.lock()?;
                            guard.write(&env_op.state.encode()?)?;
                        }
                        if tamper_local_lock {
                            std::fs::set_permissions(
                                env_op.location.root.join("local.lock"),
                                std::fs::Permissions::from_mode(0o644),
                            )?;
                        }
                        let (report, err) = crate::local::finish_report(
                            &env_op.location,
                            Ok(()),
                            true,
                            Some(&env_op.instance),
                            false,
                            true,
                        )
                        .await;
                        assert_eq!(err, None);
                        if tamper_local_lock {
                            assert_eq!(report.state, crate::local::State::Conflict);
                            assert_eq!(report.reason, Some(Reason::IdentityConflict));
                        } else {
                            assert_eq!(report.state, crate::local::State::Stopped);
                            assert_eq!(report.reason, None);
                        }
                    }

                    {
                        // Hub answers Ready/Open, then cleanly releases its
                        // same-inode hub.lock + closes hub.sock while Node
                        // Inspect is in-flight -> must re-observe Degraded
                        // (Unavailable), never Ready.
                        let env_rel = new_env("re-e8j-pair-rel", true)?;
                        drop(env_rel._coordinator);
                        let hub_lock_rel = env_rel.location.root.join("hub/hub.lock");
                        let orig_hub_rel =
                            efferian_platform::FileLock::acquire_existing(&hub_lock_rel)?;
                        let node_lock_rel = env_rel.location.root.join("node/node.lock");
                        let _orig_node_rel =
                            efferian_platform::FileLock::acquire_existing(&node_lock_rel)?;
                        let hub_sock_rel = env_rel.location.root.join("hub.sock");
                        let hub_listener_rel = tokio::net::UnixListener::bind(&hub_sock_rel)?;
                        std::fs::set_permissions(
                            &hub_sock_rel,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        let node_sock_rel = env_rel.location.root.join("node.sock");
                        let node_listener_rel = tokio::net::UnixListener::bind(&node_sock_rel)?;
                        std::fs::set_permissions(
                            &node_sock_rel,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        let hub_body = serde_json::to_vec(&ControlReply {
                            identity: env_rel.state.identity(Service::Hub)?,
                            endpoint: env_rel.state.endpoint.clone(),
                            phase: Phase::Open,
                            admission: Admission::Open,
                            reopen_required: false,
                            ready: true,
                            epoch: Some(7),
                            error: None,
                        })?;
                        let node_body = serde_json::to_vec(&ControlReply {
                            identity: env_rel.state.identity(Service::Node)?,
                            endpoint: env_rel.state.endpoint.clone(),
                            phase: Phase::Open,
                            admission: Admission::Unknown,
                            reopen_required: false,
                            ready: true,
                            epoch: Some(7),
                            error: None,
                        })?;
                        let (hub_closed_tx, hub_closed_rx) = tokio::sync::oneshot::channel::<()>();
                        let hub_inspects =
                            std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
                        let hub_inspects_srv = std::sync::Arc::clone(&hub_inspects);
                        let hub_srv = tokio::spawn(async move {
                            let (mut stream, _) = hub_listener_rel
                                .accept()
                                .await
                                .map_err(|e| format!("hub accept: {e}"))?;
                            hub_inspects_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            let mut buf = [0u8; 4096];
                            let _ = stream.read(&mut buf).await;
                            let response = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                hub_body.len()
                            );
                            stream
                                .write_all(response.as_bytes())
                                .await
                                .map_err(|e| format!("hub headers: {e}"))?;
                            stream
                                .write_all(&hub_body)
                                .await
                                .map_err(|e| format!("hub body: {e}"))?;
                            let _ = stream.read(&mut buf).await;
                            drop(hub_listener_rel);
                            let _ = hub_closed_tx.send(());
                            Ok::<(), String>(())
                        });
                        let (stop_node_tx, mut stop_node_rx) =
                            tokio::sync::oneshot::channel::<()>();
                        let node_inspects =
                            std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
                        let node_inspects_srv = std::sync::Arc::clone(&node_inspects);
                        let node_srv = tokio::spawn(async move {
                            let mut hub_lock_opt = Some(orig_hub_rel);
                            let mut hub_closed = Some(hub_closed_rx);
                            loop {
                                tokio::select! {
                                    _ = &mut stop_node_rx => break,
                                    accepted = node_listener_rel.accept() => {
                                        let (mut stream, _) =
                                            accepted.map_err(|e| format!("node accept: {e}"))?;
                                        node_inspects_srv
                                            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                        let mut buf = [0u8; 4096];
                                        let _ = stream.read(&mut buf).await;
                                        if let Some(rx) = hub_closed.take() {
                                            let _ = rx.await;
                                            // Wait for client's post-response sidecar_free(Hub)
                                            // so observation #1 returns Ready for Hub and the
                                            // Ready -> Unlocked branch must trigger observation #2.
                                            tokio::time::sleep(Duration::from_millis(25)).await;
                                            // Release same-inode hub.lock cleanly.
                                            drop(hub_lock_opt.take());
                                        }
                                        let _ = stream.write_all(&node_body).await;
                                        let _ = stream.write_all(b"\n").await;
                                    }
                                }
                            }
                            Ok::<(), String>(())
                        });
                        let report = env_rel
                            .location
                            .status_within(false, None, Deadline::new())
                            .await;
                        assert_eq!(report.state, crate::local::State::Degraded);
                        assert_eq!(report.reason, Some(Reason::Unavailable));
                        assert_eq!(
                            hub_inspects.load(std::sync::atomic::Ordering::SeqCst),
                            1,
                            "Hub Inspect must have run once and succeeded before release"
                        );
                        assert!(
                            node_inspects.load(std::sync::atomic::Ordering::SeqCst) >= 2,
                            "Ready -> Unlocked must force a second observation (re-inspecting Node)"
                        );
                        let _ = stop_node_tx.send(());
                        tokio::time::timeout(Duration::from_secs(2), hub_srv).await???;
                        tokio::time::timeout(Duration::from_secs(2), node_srv).await???;
                    }

                    for (tag, hold_local_lock) in
                        [("re-e8j-409-vs-to", false), ("re-e8j-409-local-lock", true)]
                    {
                        // Hub replies HTTP 409 Conflict immediately while Node
                        // stalls past the 120ms shared Deadline (inodes and
                        // local.json unchanged) -> IdentityConflict must win
                        // over Timeout even when another CLI grabs local.lock.
                        let env_ct = new_env(tag, true)?;
                        drop(env_ct._coordinator);
                        let hub_lock_ct = env_ct.location.root.join("hub/hub.lock");
                        let _orig_hub_ct =
                            efferian_platform::FileLock::acquire_existing(&hub_lock_ct)?;
                        let node_lock_ct = env_ct.location.root.join("node/node.lock");
                        let _orig_node_ct =
                            efferian_platform::FileLock::acquire_existing(&node_lock_ct)?;
                        let local_lock_ct = env_ct.location.root.join("local.lock");
                        let hub_sock_ct = env_ct.location.root.join("hub.sock");
                        let hub_listener_ct = tokio::net::UnixListener::bind(&hub_sock_ct)?;
                        std::fs::set_permissions(
                            &hub_sock_ct,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        let node_sock_ct = env_ct.location.root.join("node.sock");
                        let node_listener_ct = tokio::net::UnixListener::bind(&node_sock_ct)?;
                        std::fs::set_permissions(
                            &node_sock_ct,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        let (coord_tx, mut coord_rx) = tokio::sync::oneshot::channel();
                        let hub_srv = tokio::spawn(async move {
                            let (mut stream, _) = hub_listener_ct
                                .accept()
                                .await
                                .map_err(|e| format!("hub accept: {e}"))?;
                            let mut buf = [0u8; 4096];
                            let _ = stream.read(&mut buf).await;
                            if hold_local_lock {
                                let coord =
                                    efferian_platform::FileLock::acquire_existing(&local_lock_ct)
                                        .map_err(|e| format!("local.lock: {e}"))?;
                                coord_tx
                                    .send(coord)
                                    .map_err(|_| "coord_tx dropped".to_owned())?;
                            }
                            stream
                                .write_all(
                                    b"HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await
                                .map_err(|e| format!("hub 409: {e}"))?;
                            Ok::<(), String>(())
                        });
                        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
                        let node_srv = tokio::spawn(async move {
                            let (_stream, _) = node_listener_ct
                                .accept()
                                .await
                                .map_err(|e| format!("node accept: {e}"))?;
                            let _ = done_rx.await;
                            Ok::<(), String>(())
                        });
                        let started = std::time::Instant::now();
                        let report = env_ct
                            .location
                            .status_within(
                                false,
                                None,
                                Deadline::with_timeout(Duration::from_millis(120)),
                            )
                            .await;
                        assert!(
                            started.elapsed() < Duration::from_secs(1),
                            "status_within {tag} exceeded deadline: {:?}",
                            started.elapsed()
                        );
                        assert_eq!(report.state, crate::local::State::Conflict, "{tag}");
                        assert_eq!(report.reason, Some(Reason::IdentityConflict), "{tag}");
                        let _held_coord = coord_rx.try_recv().ok();
                        let _ = done_tx.send(());
                        tokio::time::timeout(Duration::from_secs(2), hub_srv).await???;
                        tokio::time::timeout(Duration::from_secs(2), node_srv).await???;
                    }

                    {
                        // Window 1 & Window 2 deterministic proofs for Hub-only
                        // unexpected node.lock confirmation + end-to-end
                        // `re-e8j-conc-up` with release before re-observation.
                        let env_cu = new_env("re-e8j-conc-up", false)?;
                        drop(env_cu._coordinator);
                        let hub_lock_cu = env_cu.location.root.join("hub/hub.lock");
                        let _orig_hub_cu =
                            efferian_platform::FileLock::acquire_existing(&hub_lock_cu)?;
                        let local_lock_cu = env_cu.location.root.join("local.lock");
                        let node_lock_cu = env_cu.location.root.join("node/node.lock");
                        let hub_sock_cu = env_cu.location.root.join("hub.sock");
                        let hub_listener_cu = tokio::net::UnixListener::bind(&hub_sock_cu)?;
                        std::fs::set_permissions(
                            &hub_sock_cu,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        let ok_body = serde_json::to_vec(&ControlReply {
                            identity: env_cu.state.identity(Service::Hub)?,
                            endpoint: env_cu.state.endpoint.clone(),
                            phase: Phase::Open,
                            admission: Admission::Open,
                            reopen_required: false,
                            ready: true,
                            epoch: None,
                            error: None,
                        })?;

                        // (1) Pre-report local.lock + node.lock acquired before
                        // Instance::report(active=false) and released during Hub
                        // Inspect (aborted `up --node`): report() must NOT emit
                        // Conflict, and confirm_unexpected_node_lock must return
                        // Observe::Changed once locks release.
                        let pre_coord =
                            efferian_platform::FileLock::acquire_existing(&local_lock_cu)?;
                        let pre_nlock =
                            efferian_platform::FileLock::acquire_existing(&node_lock_cu)?;
                        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
                        let cu_srv = tokio::spawn(async move {
                            let mut release_locks = Some((pre_coord, pre_nlock));
                            loop {
                                tokio::select! {
                                    _ = &mut stop_rx => break,
                                    accepted = hub_listener_cu.accept() => {
                                        let (mut stream, _) =
                                            accepted.map_err(|e| format!("accept: {e}"))?;
                                        let mut buf = [0u8; 4096];
                                        let _ = stream.read(&mut buf).await;
                                        // Release both locks mid-inspect (aborted up --node).
                                        let _ = release_locks.take();
                                        let response = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                            ok_body.len()
                                        );
                                        let _ = stream.write_all(response.as_bytes()).await;
                                        let _ = stream.write_all(&ok_body).await;
                                    }
                                }
                            }
                            Ok::<(), String>(())
                        });
                        let probe = env_cu
                            .instance
                            .report(&env_cu.state, false, &Deadline::new())
                            .await
                            .map_err(|r| format!("{r:?}"))?
                            .ok_or("expected ReportProbe")?;
                        assert_eq!(probe.report.state, crate::local::State::Ready);
                        assert!(probe.unexpected_node_lock);
                        assert!(matches!(
                            env_cu
                                .location
                                .confirm_unexpected_node_lock(
                                    &env_cu.instance,
                                    &env_cu.state,
                                    false,
                                    probe.report,
                                )
                                .map_err(|r| format!("{r:?}"))?,
                            crate::local::status::Observe::Changed
                        ));

                        // (2) While a coordinator holds local.lock + node.lock,
                        // confirm_unexpected_node_lock returns Observe::Changed.
                        let held_coord =
                            efferian_platform::FileLock::acquire_existing(&local_lock_cu)?;
                        let held_nlock =
                            efferian_platform::FileLock::acquire_existing(&node_lock_cu)?;
                        let probe_b = env_cu
                            .instance
                            .report(&env_cu.state, false, &Deadline::new())
                            .await
                            .map_err(|r| format!("{r:?}"))?
                            .ok_or("expected ReportProbe")?;
                        assert!(matches!(
                            env_cu
                                .location
                                .confirm_unexpected_node_lock(
                                    &env_cu.instance,
                                    &env_cu.state,
                                    false,
                                    probe_b.report,
                                )
                                .map_err(|r| format!("{r:?}"))?,
                            crate::local::status::Observe::Changed
                        ));
                        drop(held_coord);

                        // (3) True rogue node.lock with free local.lock and
                        // unchanged Hub-only state produces Conflict preserving
                        // installation metadata.
                        let probe_rogue = env_cu
                            .instance
                            .report(&env_cu.state, false, &Deadline::new())
                            .await
                            .map_err(|r| format!("{r:?}"))?
                            .ok_or("expected ReportProbe")?;
                        match env_cu
                            .location
                            .confirm_unexpected_node_lock(
                                &env_cu.instance,
                                &env_cu.state,
                                false,
                                probe_rogue.report,
                            )
                            .map_err(|r| format!("{r:?}"))?
                        {
                            crate::local::status::Observe::Ready(conflict_report) => {
                                assert_eq!(conflict_report.state, crate::local::State::Conflict);
                                assert_eq!(conflict_report.reason, Some(Reason::IdentityConflict));
                                let json = serde_json::to_value(&conflict_report)?;
                                assert_eq!(
                                    json["installation_id"],
                                    env_cu.state.installation_id.to_string()
                                );
                                assert_eq!(json["hub"], "ready");
                            }
                            _ => {
                                return Err(
                                    "expected confirmed Conflict for rogue node.lock".into()
                                );
                            }
                        }

                        // (4) Concurrent `up --node` finished enrollment (wrote
                        // Enrolled to local.json and released local.lock while
                        // legitimate Node holds node.lock): confirm re-reads
                        // local.json under LOCK_SH and returns Observe::Changed.
                        let probe_enr = env_cu
                            .instance
                            .report(&env_cu.state, false, &Deadline::new())
                            .await
                            .map_err(|r| format!("{r:?}"))?
                            .ok_or("expected ReportProbe")?;
                        let mut enrolled_state = env_cu.state.clone();
                        enrolled_state.node = Some(LocalNode {
                            launch_id: LocalId::new(),
                            work_root: env_cu._cleanup.0.join("work"),
                            registration: Registration::Enrolled {
                                node_id: NodeId::new(),
                            },
                        });
                        env_cu
                            .instance
                            .dir
                            .lock()?
                            .write(&enrolled_state.encode()?)?;
                        assert!(matches!(
                            env_cu
                                .location
                                .confirm_unexpected_node_lock(
                                    &env_cu.instance,
                                    &env_cu.state,
                                    false,
                                    probe_enr.report,
                                )
                                .map_err(|r| format!("{r:?}"))?,
                            crate::local::status::Observe::Changed
                        ));
                        // Restore Hub-only state and verify full status_within
                        // returns Ready cleanly once node.lock is released.
                        env_cu.instance.dir.lock()?.write(&env_cu.state.encode()?)?;
                        drop(held_nlock);
                        let clean_report = env_cu
                            .location
                            .status_within(false, None, Deadline::new())
                            .await;
                        assert_eq!(clean_report.state, crate::local::State::Ready);
                        assert_eq!(clean_report.reason, None);
                        let _ = stop_tx.send(());
                        tokio::time::timeout(Duration::from_secs(2), cu_srv).await???;
                    }

                    {
                        // Exhausting CHANGE_DELAYS_MS on the 5th Changed right
                        // as Deadline expires (Hub returns phase mismatch ->
                        // Interrupted while Node stalls past Deadline ->
                        // Ok(None) -> Observe::Changed -> break) must report
                        // Degraded/Timeout, not VerificationFailed.
                        let env_ch = new_env("re-e8j-changed-to", true)?;
                        drop(env_ch._coordinator);
                        let hub_lock_ch = env_ch.location.root.join("hub/hub.lock");
                        let _orig_hub_ch =
                            efferian_platform::FileLock::acquire_existing(&hub_lock_ch)?;
                        let node_lock_ch = env_ch.location.root.join("node/node.lock");
                        let _orig_node_ch =
                            efferian_platform::FileLock::acquire_existing(&node_lock_ch)?;
                        let hub_sock_ch = env_ch.location.root.join("hub.sock");
                        let hub_listener_ch = tokio::net::UnixListener::bind(&hub_sock_ch)?;
                        std::fs::set_permissions(
                            &hub_sock_ch,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        let node_sock_ch = env_ch.location.root.join("node.sock");
                        let node_listener_ch = tokio::net::UnixListener::bind(&node_sock_ch)?;
                        std::fs::set_permissions(
                            &node_sock_ch,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                        let mismatch_body = serde_json::to_vec(&ControlReply {
                            identity: env_ch.state.identity(Service::Hub)?,
                            endpoint: env_ch.state.endpoint.clone(),
                            phase: Phase::Checking {
                                attempt_id: LocalId::new(),
                            },
                            admission: Admission::Closed,
                            reopen_required: false,
                            ready: true,
                            epoch: None,
                            error: None,
                        })?;
                        let node_ok_body = serde_json::to_vec(&ControlReply {
                            identity: env_ch.state.identity(Service::Node)?,
                            endpoint: env_ch.state.endpoint.clone(),
                            phase: Phase::Open,
                            admission: Admission::Unknown,
                            reopen_required: false,
                            ready: true,
                            epoch: Some(7),
                            error: None,
                        })?;
                        let hub_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
                        let hub_hits_srv = std::sync::Arc::clone(&hub_hits);
                        let ch_hub_srv = tokio::spawn(async move {
                            for _ in 0..5usize {
                                let Ok((mut stream, _)) = hub_listener_ch.accept().await else {
                                    break;
                                };
                                hub_hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                let mut buf = [0u8; 4096];
                                let _ = stream.read(&mut buf).await;
                                let response = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    mismatch_body.len()
                                );
                                let _ = stream.write_all(response.as_bytes()).await;
                                let _ = stream.write_all(&mismatch_body).await;
                            }
                            Ok::<(), String>(())
                        });
                        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
                        let ch_node_srv = tokio::spawn(async move {
                            let mut done_rx = Some(done_rx);
                            for idx in 0..5usize {
                                let Ok((mut stream, _)) = node_listener_ch.accept().await else {
                                    break;
                                };
                                let mut buf = [0u8; 4096];
                                let _ = stream.read(&mut buf).await;
                                if idx == 4 {
                                    // Stall the 5th Node Inspect past Deadline
                                    // while Hub already returned Interrupted.
                                    if let Some(rx) = done_rx.take() {
                                        let _ = rx.await;
                                    }
                                    break;
                                }
                                let _ = stream.write_all(&node_ok_body).await;
                                let _ = stream.write_all(b"\n").await;
                            }
                            Ok::<(), String>(())
                        });
                        let report = env_ch
                            .location
                            .status_within(
                                false,
                                None,
                                Deadline::with_timeout(Duration::from_millis(350)),
                            )
                            .await;
                        assert_eq!(report.state, crate::local::State::Degraded);
                        assert_eq!(report.reason, Some(Reason::Timeout));
                        assert_eq!(
                            hub_hits.load(std::sync::atomic::Ordering::SeqCst),
                            5,
                            "must exhaust all 4 Changed retries and hit 5th observation at Deadline"
                        );
                        let _ = done_tx.send(());
                        tokio::time::timeout(Duration::from_secs(2), ch_hub_srv).await???;
                        tokio::time::timeout(Duration::from_secs(2), ch_node_srv).await???;
                    }

                    {
                        // released_with_hook must bound its state.lock wait by
                        // remaining Deadline instead of waiting an extra 250ms.
                        let env_rd = new_env("re-e8j-rel-dl", true)?;
                        let state_lock_path = env_rd.location.root.join("state.lock");
                        let state_lock =
                            efferian_platform::FileLock::acquire_existing(&state_lock_path)?;
                        let release_thread = std::thread::spawn(move || {
                            std::thread::sleep(Duration::from_millis(200));
                            drop(state_lock);
                        });
                        let started = std::time::Instant::now();
                        let mut dl = Deadline::with_timeout(Duration::from_millis(50));
                        let got = env_rd
                            .instance
                            .released(&env_rd.state, Service::Node, &mut dl)
                            .await;
                        let elapsed = started.elapsed();
                        assert_eq!(got, Err(Reason::Interrupted));
                        assert!(
                            elapsed < Duration::from_millis(150),
                            "released waited past remaining deadline for state.lock: {elapsed:?}"
                        );
                        release_thread
                            .join()
                            .map_err(|_| "release thread panicked")?;
                    }
                }
            }
        }

        // 6b) finish_add_node_error preserves a proved IdentityConflict across
        //     state.lock contention (VerificationFailed) and expired enrollment
        //     deadlines while still cleaning up Enrolling when possible.
        {
            let mut env = new_env("add-c", false)?;
            let work_root = env.location.config.parent().ok_or("parent")?.join("work");
            std::fs::create_dir_all(&work_root)?;
            env.state.node = Some(efferian_protocol::local::LocalNode {
                work_root,
                launch_id: LocalId::new(),
                registration: Registration::Enrolling,
            });
            env.instance.dir.lock()?.write(&env.state.encode()?)?;

            // Holding state.lock forces settle_enrollment to fail with
            // VerificationFailed (>250 ms lock contention).
            let held_state_lock = efferian_platform::FileLock::acquire_existing(
                &env.location.root.join("state.lock"),
            )?;
            assert_eq!(
                env.instance
                    .finish_add_node_error(&env.state, Reason::IdentityConflict, Deadline::new(),)
                    .await,
                Err(Reason::IdentityConflict)
            );
            assert_eq!(
                env.instance
                    .finish_add_node_error(&env.state, Reason::Unavailable, Deadline::new())
                    .await,
                Err(Reason::VerificationFailed)
            );
            drop(held_state_lock);

            // With an expired enrollment budget, IdentityConflict still wins
            // over Timeout and Enrolling is cleaned up once state.lock is free.
            assert_eq!(
                env.instance
                    .finish_add_node_error(
                        &env.state,
                        Reason::IdentityConflict,
                        Deadline::with_timeout(Duration::ZERO),
                    )
                    .await,
                Err(Reason::IdentityConflict)
            );
            assert!(
                env.instance
                    .state()
                    .map_err(|reason| format!("{reason:?}"))?
                    .node
                    .is_none()
            );
        }

        // 6c) Proven enrollment refusal rolls back Exchanging -> Enrolling
        //     while the exiting helper still holds node.lock: concurrent
        //     `local status` and timed-out `finish_report` must NEVER raise a
        //     false IdentityConflict, and once node.lock drops
        //     `settle_enrollment` clears Enrolling -> None cleanly.
        {
            let mut env = new_env("enroll-rollback", false)?;
            let work_root = env.location.config.parent().ok_or("parent")?.join("work");
            std::fs::create_dir_all(&work_root)?;
            env.state.node = Some(efferian_protocol::local::LocalNode {
                work_root,
                launch_id: LocalId::new(),
                registration: Registration::Exchanging,
            });
            env.instance.dir.lock()?.write(&env.state.encode()?)?;

            let held_node_lock = efferian_platform::FileLock::acquire_existing(
                &env.location.root.join("node/node.lock"),
            )?;

            // Helper rolls back Exchanging -> Enrolling while still holding node.lock.
            let mut rolled_back = env.state.clone();
            if let Some(node) = rolled_back.node.as_mut() {
                node.registration = Registration::Enrolling;
            }
            env.instance.dir.lock()?.write(&rolled_back.encode()?)?;

            // Concurrent non-coordinating `local status` while parent still
            // holds `local.lock` sees Starting (never Conflict), and after
            // parent releases `local.lock` (simulating parent SIGKILL) sees
            // Degraded/Interrupted (never Conflict).
            let status_active = env.location.status_for(false, None).await;
            assert_eq!(status_active.state, super::super::status::State::Starting);
            assert_ne!(status_active.reason, Some(Reason::IdentityConflict));
            drop(env._coordinator);
            let status_lost_parent = env.location.status_for(false, None).await;
            assert_ne!(
                status_lost_parent.state,
                super::super::status::State::Conflict
            );
            assert_ne!(status_lost_parent.reason, Some(Reason::IdentityConflict));
            assert_eq!(status_lost_parent.reason, Some(Reason::Interrupted));
            let _recoordinated = env
                .location
                .coordinate()
                .map_err(|reason| format!("re-coordinate failed: {reason:?}"))?;

            // Parent `settle_enrollment` timing out while node.lock is still held
            // must preserve Timeout (never downgraded/overwritten by Conflict in
            // status_for(true, ...)).
            assert_eq!(
                env.instance
                    .settle_enrollment(
                        &env.state,
                        Deadline::with_timeout(Duration::from_millis(20))
                    )
                    .await,
                Err(Reason::Timeout)
            );
            let mut report = env.location.status_for(true, Some(&env.instance)).await;
            assert_ne!(report.state, super::super::status::State::Conflict);
            report.failed_command(Reason::Timeout, false);
            assert_eq!(report.reason, Some(Reason::Timeout));

            // Once the exiting enroll helper drops node.lock, settle_enrollment
            // acquires node.lock under local.lock and clears Enrolling -> None.
            drop(held_node_lock);
            let settled = env
                .instance
                .settle_enrollment(&env.state, Deadline::new())
                .await
                .map_err(|reason| format!("settle_enrollment failed: {reason:?}"))?;
            assert!(settled.node.is_none(), "{settled:?}");
        }

        Ok(())
    }
}
