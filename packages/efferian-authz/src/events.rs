use efferian_protocol::{EditionId, EventKind, NodeId, PrincipalId, ProfileId, UpstreamId};

use crate::{AuthContext, NodeReadScope, policy::guard};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventAuthTarget {
    pub kind: EventKind,
    /// Node manager at publication or the subject of an auth revocation.
    pub owner_principal_id: Option<PrincipalId>,
    pub caller_principal_id: Option<PrincipalId>,
    pub owner_at_accept: Option<PrincipalId>,
    pub profile_id: Option<ProfileId>,
    pub edition_id: Option<EditionId>,
    pub node_id: Option<NodeId>,
    pub upstream_id: Option<UpstreamId>,
}

pub fn can_observe_event(ctx: &AuthContext, event: &EventAuthTarget) -> bool {
    let Ok(active) = guard(ctx) else { return false };
    if active.unrestricted_admin() {
        return true;
    }

    match event.kind {
        EventKind::AuthRevoked => event.owner_principal_id == Some(ctx.caller.principal_id),
        EventKind::NodeConnected | EventKind::NodeDisconnected | EventKind::NodeRevoked => {
            event.node_id.is_some()
                && NodeReadScope::for_caller(active)
                    .and_then(|scope| scope.check_manager(event.owner_principal_id))
                    .is_ok()
        }
        EventKind::ExecutionStarted
        | EventKind::ExecutionFinished
        | EventKind::ExecutionCancelled
        | EventKind::ExecutionLateReceipt
        | EventKind::ProfilePublished => false,
    }
}
