use efferian_protocol::{HistoryId, HubId, NodeId, local::*};
use serde::Serialize;
use std::path::PathBuf;

use super::{Instance, LocalStage, Location, Result, exists, process::Deadline};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum State {
    Absent,
    Starting,
    Ready,
    Degraded,
    Stopping,
    Interrupted,
    Stopped,
    Conflict,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Availability {
    NotConfigured,
    Unavailable,
    Ready,
    Stopped,
    Unknown,
}

#[derive(Serialize)]
pub(super) struct Report {
    pub state: State,
    endpoint: Option<String>,
    installation_id: Option<LocalId>,
    hub_id: Option<HubId>,
    history_id: Option<HistoryId>,
    node_id: Option<NodeId>,
    hub: Availability,
    node: Availability,
    work_root: Option<PathBuf>,
    session_epoch: Option<u64>,
    admission: Admission,
    phase: Option<Phase>,
    pub(super) reason: Option<Reason>,
    last_failure: Option<Reason>,
    next: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stage: Option<LocalStage>,
}

impl Report {
    pub(super) fn absent() -> Self {
        Self {
            state: State::Absent,
            endpoint: None,
            installation_id: None,
            hub_id: None,
            history_id: None,
            node_id: None,
            hub: Availability::NotConfigured,
            node: Availability::NotConfigured,
            work_root: None,
            session_epoch: None,
            admission: Admission::Unknown,
            phase: None,
            reason: None,
            last_failure: None,
            next: Some("local up --init"),
            stage: None,
        }
    }

    pub(super) fn error(reason: Reason) -> Self {
        let state = if matches!(reason, Reason::VerificationFailed | Reason::Timeout) {
            State::Degraded
        } else {
            State::Conflict
        };
        Self {
            state,
            reason: Some(reason),
            next: Some(hint(reason)),
            hub: Availability::Unknown,
            node: Availability::Unknown,
            ..Self::absent()
        }
    }

    pub(super) fn failed(&mut self, reason: Reason) {
        self.failed_command(reason, false);
    }

    pub(super) fn failed_command(&mut self, reason: Reason, is_down: bool) {
        let was_absent = self.state == State::Absent;
        if self.state == State::Conflict && reason != Reason::IdentityConflict {
            return;
        }
        if self.state == State::Interrupted && reason == Reason::Interrupted {
            // Observation knows whether the decision still allows down or
            // requires an explicit up. Keep that actionable recovery hint.
            return;
        }
        if matches!(reason, Reason::IdentityConflict | Reason::AddressInUse) {
            self.state = State::Conflict;
        }
        if reason == Reason::Interrupted && self.state != State::Conflict {
            self.state = State::Interrupted;
        }
        self.reason = Some(reason);
        self.next = Some(if reason == Reason::AddressInUse && was_absent {
            "choose a free port, then run local up --init"
        } else if reason == Reason::Unavailable && was_absent {
            "check the local binaries and permissions, then run local up --init"
        } else if is_down && reason == Reason::NodeUnavailable && self.state == State::Ready {
            "check connected nodes with 'efferian --local node list --all' (with the same --config-dir if set), disconnect extra sessions, then retry local down"
        } else {
            hint(reason)
        });
    }
}

fn hint(reason: Reason) -> &'static str {
    match reason {
        Reason::SocketPathTooLong => "choose a shorter --config-dir",
        Reason::InvalidRoot => "check --config-dir and use a separate absolute --work-root",
        Reason::InitRequired => "local up --init",
        Reason::AddressInUse => "free the configured loopback address, then run local up",
        Reason::IdentityConflict => "verify ownership, permissions and installation identity",
        Reason::EnrollmentUncertain => {
            "verify the registration and local Node files before local up"
        }
        Reason::IncompleteInit => "inspect the incomplete installation before local up",
        Reason::OwnerUnavailable => "verify the original owner credential",
        Reason::Busy | Reason::DispatchPending | Reason::ReceiptsPending => {
            "wait for pending operations, then retry"
        }
        Reason::PreparationFailed => "check the deployment, local target and unused --out path",
        Reason::Interrupted | Reason::Timeout | Reason::VerificationFailed => "local status",
        _ => "local up",
    }
}

pub(super) enum Observe {
    Ready(Box<Report>),
    Changed,
    Settling(Box<Report>),
}

pub(super) struct ReportProbe {
    pub(super) report: Report,
    pub(super) unexpected_node_lock: bool,
}

impl Location {
    pub(super) async fn status_for(
        &self,
        coordinating: bool,
        session: Option<&Instance>,
    ) -> Report {
        self.status_within(coordinating, session, Deadline::new())
            .await
    }

    pub(super) async fn status_within(
        &self,
        coordinating: bool,
        session: Option<&Instance>,
        deadline: Deadline,
    ) -> Report {
        const CHANGE_DELAYS_MS: [u64; 4] = [10, 20, 40, 80];
        const SETTLE_DELAYS_MS: [u64; 5] = [15, 30, 60, 120, 120];
        let mut owned: Option<Instance> = None;
        let mut changes = 0usize;
        let mut settles = 0usize;
        let check_fallback =
            |reason: Reason, session: Option<&Instance>, owned: Option<&Instance>| {
                if let Some(instance) = session.or(owned)
                    && instance.recheck_pinned_locks().is_err()
                {
                    return Report::error(Reason::IdentityConflict);
                }
                Report::error(reason)
            };
        loop {
            match self
                .observe(coordinating, session, &mut owned, &deadline)
                .await
            {
                Ok(Observe::Ready(report)) => return *report,
                Err(reason) => return Report::error(reason),
                Ok(Observe::Changed) => {
                    let Some(&delay_ms) = CHANGE_DELAYS_MS.get(changes) else {
                        break;
                    };
                    changes += 1;
                    if deadline
                        .run(tokio::time::sleep(std::time::Duration::from_millis(
                            delay_ms,
                        )))
                        .await
                        .is_err()
                    {
                        return check_fallback(Reason::Timeout, session, owned.as_ref());
                    }
                }
                Ok(Observe::Settling(_)) => {
                    let Some(&delay_ms) = SETTLE_DELAYS_MS.get(settles) else {
                        if deadline.remaining().is_none() {
                            return check_fallback(Reason::Timeout, session, owned.as_ref());
                        }
                        // All 6 stable observations over 345ms saw Open + Ready + Closed.
                        // If state.lock is free, confirm once more so an on_durable()
                        // that finished right after the 6th inspect reports Ready instead
                        // of stale Interrupted, while a stuck Hub keeps its full report.
                        match super::probe_lock_free(&self.root.join("state.lock")) {
                            Ok(true) => match self
                                .observe(coordinating, session, &mut owned, &deadline)
                                .await
                            {
                                Ok(Observe::Ready(report)) | Ok(Observe::Settling(report)) => {
                                    return *report;
                                }
                                Err(reason) => return Report::error(reason),
                                Ok(Observe::Changed) => break,
                            },
                            Ok(false) => break,
                            Err(reason) => return check_fallback(reason, session, owned.as_ref()),
                        }
                    };
                    settles += 1;
                    if deadline
                        .run(tokio::time::sleep(std::time::Duration::from_millis(
                            delay_ms,
                        )))
                        .await
                        .is_err()
                    {
                        return check_fallback(Reason::Timeout, session, owned.as_ref());
                    }
                }
            }
        }
        let reason = if deadline.remaining().is_none() {
            Reason::Timeout
        } else {
            Reason::VerificationFailed
        };
        check_fallback(reason, session, owned.as_ref())
    }

    async fn observe(
        &self,
        coordinating: bool,
        session: Option<&Instance>,
        owned: &mut Option<Instance>,
        deadline: &Deadline,
    ) -> Result<Observe> {
        if !exists(&self.root)? {
            return if coordinating || session.is_some() || owned.is_some() {
                Err(Reason::IdentityConflict)
            } else {
                Ok(Observe::Ready(Box::new(Report::absent())))
            };
        }
        let (instance, state) = if let Some(inst) = session {
            let state = inst.escalate_lock_conflict(inst.state())?;
            (inst, state)
        } else if let Some(inst) = owned.as_ref() {
            let state = inst.escalate_lock_conflict(inst.state())?;
            (inst, state)
        } else {
            let (inst, state) = self.open()?;
            (owned.insert(inst) as &Instance, state)
        };
        let result = self
            .observe_instance(instance, &state, coordinating, deadline)
            .await;
        instance.escalate_lock_conflict(result)
    }

    async fn observe_instance(
        &self,
        instance: &Instance,
        state: &Installation,
        coordinating: bool,
        deadline: &Deadline,
    ) -> Result<Observe> {
        let active = || -> Result<_> {
            Ok(!coordinating && !super::probe_lock_free(&self.root.join("local.lock"))?)
        };
        let in_progress = active()?;
        let Some(probe) = instance.report(state, in_progress, deadline).await? else {
            instance.recheck_pinned_locks()?;
            return Ok(Observe::Changed);
        };
        let report = probe.report;
        let mut hub_live = None;
        let mut node_live = None;
        if report.state != State::Conflict {
            if instance.has_lock_pin(Service::Hub) {
                hub_live = Some(instance.pin_live_lock(Service::Hub)?.is_some());
            }
            if instance.has_lock_pin(Service::Node) || (!in_progress && state.node.is_none()) {
                node_live = Some(instance.pin_live_lock(Service::Node)?.is_some());
            }
        }
        let post_state = match instance.state() {
            Ok(latest) => latest,
            Err(_) if report.state == State::Conflict => {
                return Ok(Observe::Ready(Box::new(report)));
            }
            Err(err) => return Err(err),
        };
        if post_state != *state {
            instance.recheck_pinned_locks()?;
            return Ok(Observe::Changed);
        }
        if report.state == State::Conflict {
            return Ok(Observe::Ready(Box::new(report)));
        }
        if active()? != in_progress {
            instance.recheck_pinned_locks()?;
            return Ok(Observe::Changed);
        }
        if probe.unexpected_node_lock
            || (!in_progress && state.node.is_none() && node_live == Some(true))
        {
            return self.confirm_unexpected_node_lock(instance, state, coordinating, report);
        }
        if (report.hub == Availability::Ready && hub_live == Some(false))
            || (report.node == Availability::Ready && node_live == Some(false))
        {
            return Ok(Observe::Changed);
        }
        if deadline.remaining().is_none() {
            return Err(Reason::Timeout);
        }
        // Between rename(Phase::Open) and on_durable() (including ABA cycles
        // inside instance.report), a Ready Hub momentarily reports Closed.
        if state.phase == Phase::Open
            && report.hub == Availability::Ready
            && report.admission == Admission::Closed
        {
            return Ok(Observe::Settling(Box::new(report)));
        }
        Ok(Observe::Ready(Box::new(report)))
    }

    pub(super) fn confirm_unexpected_node_lock(
        &self,
        instance: &Instance,
        state: &Installation,
        coordinating: bool,
        mut report: Report,
    ) -> Result<Observe> {
        // Hold LOCK_SH on local.lock (when not already coordinating) while
        // re-reading local.json and probing node.lock so a concurrent
        // `up --node` acquiring, enrolling, or aborting cannot trigger a false
        // identity conflict.
        let _shared = if coordinating {
            None
        } else {
            match efferian_platform::FileLock::probe_shared_existing(&self.root.join("local.lock"))
            {
                Ok(guard) => Some(guard),
                Err(efferian_platform::PlatformError::LockContended { .. }) => {
                    instance.recheck_pinned_locks()?;
                    return Ok(Observe::Changed);
                }
                Err(err) => return Err(super::classify_platform(&err)),
            }
        };
        if instance.state()? != *state {
            instance.recheck_pinned_locks()?;
            return Ok(Observe::Changed);
        }
        if !instance.sidecar_free(Service::Node)? {
            report.failed(Reason::IdentityConflict);
            return Ok(Observe::Ready(Box::new(report)));
        }
        instance.recheck_pinned_locks()?;
        Ok(Observe::Changed)
    }
}

impl Instance {
    pub(super) async fn report(
        &self,
        state: &Installation,
        active: bool,
        deadline: &Deadline,
    ) -> Result<Option<ReportProbe>> {
        let hub_free = !active && self.sidecar_free(Service::Hub)?;
        let node_free = !active && self.sidecar_free(Service::Node)?;
        let probe = async |service, skip| {
            if skip {
                None
            } else {
                Some(
                    deadline
                        .run(self.inspect(state, service))
                        .await
                        .unwrap_or(Err(Reason::Timeout)),
                )
            }
        };
        let (hub, node) = tokio::join!(
            probe(Service::Hub, hub_free || state.hub.is_none()),
            probe(Service::Node, node_free || state.node_id().is_none())
        );
        let conflict = matches!(hub, Some(Err(Reason::IdentityConflict)))
            || matches!(node, Some(Err(Reason::IdentityConflict)));
        if !conflict
            && (matches!(hub, Some(Err(Reason::Interrupted)))
                || matches!(node, Some(Err(Reason::Interrupted))))
        {
            return Ok(None);
        }
        let verification_failed = (!hub_free
            && matches!(hub, Some(Err(Reason::VerificationFailed))))
            || (!node_free && matches!(node, Some(Err(Reason::VerificationFailed))));
        let timed_out = (!hub_free && matches!(hub, Some(Err(Reason::Timeout))))
            || (!node_free && matches!(node, Some(Err(Reason::Timeout))));
        let hub = hub.and_then(Result::ok);
        let node = node.and_then(Result::ok);
        let epoch = hub.as_ref().and_then(|h| h.epoch);
        let hub_ready = hub.as_ref().is_some_and(|h| h.ready);
        let node_ready =
            epoch.is_some() && node.as_ref().is_some_and(|n| n.ready && n.epoch == epoch);
        let pending_enroll = state
            .node
            .as_ref()
            .is_some_and(|n| n.registration == Registration::Enrolling);
        let configured_node = state
            .node
            .as_ref()
            .filter(|n| n.registration != Registration::Enrolling);
        let mut report = Report {
            endpoint: Some(state.endpoint.clone()),
            installation_id: Some(state.installation_id),
            hub_id: state.hub.map(|p| p.hub_id),
            history_id: state.hub.map(|p| p.history_id),
            node_id: state.node_id(),
            hub: if hub_ready {
                Availability::Ready
            } else {
                Availability::Unavailable
            },
            node: if configured_node.is_none() {
                Availability::NotConfigured
            } else if node_ready {
                Availability::Ready
            } else {
                Availability::Unavailable
            },
            work_root: configured_node.map(|n| n.work_root.clone()),
            session_epoch: epoch.filter(|_| node_ready),
            admission: hub.as_ref().map_or(Admission::Unknown, |h| h.admission),
            phase: Some(state.phase),
            last_failure: state.last_failure,
            state: State::Degraded,
            reason: None,
            next: None,
            stage: None,
        };
        if conflict {
            report.failed(Reason::IdentityConflict);
            return Ok(Some(ReportProbe {
                report,
                unexpected_node_lock: false,
            }));
        }
        let unexpected_node_lock = !active && state.node.is_none() && !node_free;
        match state.phase {
            Phase::Stopped { .. } if hub_free && node_free => {
                report.state = State::Stopped;
                report.admission = Admission::Closed;
                report.hub = Availability::Stopped;
                if configured_node.is_some() {
                    report.node = Availability::Stopped
                }
                report.next = Some("local up");
            }
            Phase::Open | Phase::Initializing => {
                if hub_ready
                    && report.admission == Admission::Open
                    && !pending_enroll
                    && (configured_node.is_none() || node_ready)
                {
                    report.state = State::Ready;
                } else if active {
                    report.state = State::Starting;
                    report.next = Some("local status");
                } else if state.phase == Phase::Initializing {
                    report.failed(Reason::IncompleteInit);
                } else if state
                    .node
                    .as_ref()
                    .is_some_and(|n| n.registration == Registration::Exchanging)
                {
                    report.failed(Reason::EnrollmentUncertain);
                } else if pending_enroll {
                    report.reason = Some(Reason::Interrupted);
                    report.next = Some("local up");
                } else if verification_failed {
                    report.failed(Reason::VerificationFailed);
                } else if timed_out {
                    report.failed(Reason::Timeout);
                } else if !hub_ready {
                    report.failed(Reason::Unavailable);
                } else if report.admission != Admission::Open {
                    report.failed(Reason::Interrupted);
                } else {
                    report.failed(Reason::NodeUnavailable);
                }
            }
            phase => {
                let exiting = matches!(phase, Phase::StoppingNode { .. }) && !node_free
                    || matches!(phase, Phase::StoppingHub { .. }) && !hub_free;
                if active || exiting {
                    report.state =
                        if matches!(phase, Phase::Reopening { .. } | Phase::Stopped { .. }) {
                            State::Starting
                        } else {
                            State::Stopping
                        };
                    report.next = Some("local status");
                } else if matches!(phase, Phase::NodeStopped { .. })
                    && hub.as_ref().is_some_and(|h| h.reopen_required)
                {
                    report.state = State::Interrupted;
                    report.reason = Some(Reason::VerificationFailed);
                    report.next = Some("local up");
                } else {
                    report.state = State::Interrupted;
                    report.reason = Some(Reason::Interrupted);
                    report.next = Some(
                        if hub_ready
                            && matches!(
                                phase,
                                Phase::Checking { .. }
                                    | Phase::Frozen { .. }
                                    | Phase::NodeStopped { .. }
                            )
                        {
                            "local down or local up"
                        } else {
                            "local up"
                        },
                    );
                }
                if node_free
                    && matches!(phase, Phase::NodeStopped { .. } | Phase::StoppingHub { .. })
                    && configured_node.is_some()
                {
                    report.node = Availability::Stopped;
                }
            }
        }
        Ok(Some(ReportProbe {
            report,
            unexpected_node_lock,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ready_node_unavailable_suggests_checking_extra_nodes() {
        let mut down_ready = Report::absent();
        down_ready.state = State::Ready;
        down_ready.failed_command(Reason::NodeUnavailable, true);
        assert_eq!(down_ready.reason, Some(Reason::NodeUnavailable));
        assert!(
            down_ready.next.is_some_and(|hint| {
                hint.contains("efferian --local node list --all")
                    && hint.contains("--config-dir")
                    && hint.contains("local down")
            }),
            "{:?}",
            down_ready.next
        );

        let mut up_ready = Report::absent();
        up_ready.state = State::Ready;
        up_ready.failed_command(Reason::NodeUnavailable, false);
        assert_eq!(up_ready.next, Some("local up"));

        let mut degraded = Report::absent();
        degraded.state = State::Degraded;
        degraded.failed_command(Reason::NodeUnavailable, true);
        assert_eq!(degraded.next, Some("local up"));
    }
}
