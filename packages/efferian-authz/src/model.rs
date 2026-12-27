use std::collections::BTreeSet;

use efferian_protocol::{
    Capability, GrantEntry, Limit, NodeId, PrincipalId, PrincipalKind, TokenId,
};

use crate::AuthzError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrincipalView {
    pub principal_id: PrincipalId,
    pub kind: PrincipalKind,
    pub owner_principal_id: Option<PrincipalId>,
    pub managed_by_principal_id: Option<PrincipalId>,
    pub inherit_owner_bindings: bool,
    pub is_orchestrator: bool,
    pub allowed_node_tags: BTreeSet<String>,
    pub observe_executions: bool,
    pub disabled_at_ms: Option<i64>,
}

impl PrincipalView {
    pub fn validate(&self) -> Result<(), AuthzError> {
        use PrincipalKind::{Agent, Service};

        if !self.principal_id.matches_kind(self.kind)
            || (self.owner_principal_id.is_some() && self.kind != Agent)
            || (self.managed_by_principal_id.is_some() && self.kind != Agent)
            || (self.inherit_owner_bindings && self.owner_principal_id.is_none())
            || (self.is_orchestrator && self.kind != Service)
            || (!self.allowed_node_tags.is_empty() && !self.is_orchestrator)
            || self
                .allowed_node_tags
                .iter()
                .any(|tag| efferian_protocol::validate_node_tag(tag).is_err())
            || (self.observe_executions && self.kind != Service)
        {
            return Err(AuthzError::InvalidAuthContext);
        }
        Ok(())
    }

    pub(crate) fn orchestrator(&self) -> bool {
        self.kind == PrincipalKind::Service && self.is_orchestrator
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenScope {
    pub token_id: TokenId,
    pub principal_id: PrincipalId,
    pub max_capability: Option<Capability>,
    /// An absent filter leaves targets unrestricted. An empty list excludes all targets.
    pub limits: Option<Vec<Limit>>,
    pub withhold_sensitive: bool,
    pub expires_at_ms: Option<i64>,
    pub revoked_at_ms: Option<i64>,
}

impl TokenScope {
    pub const fn is_unrestricted(&self) -> bool {
        self.max_capability.is_none() && self.limits.is_none() && !self.withhold_sensitive
    }

    pub fn is_active(&self, now_ms: i64) -> bool {
        self.revoked_at_ms.is_none() && self.expires_at_ms.is_none_or(|expiry| expiry > now_ms)
    }
}

/// Trusted projections from the same authorization snapshot. Grants belong to
/// the corresponding principal and exclude grants that are no longer active.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthContext {
    pub caller: PrincipalView,
    pub token: TokenScope,
    pub caller_grants: Vec<GrantEntry>,
    /// Required exactly when the caller has an owner.
    pub owner: Option<PrincipalView>,
    pub owner_grants: Vec<GrantEntry>,
    /// Required exactly when the caller has a manager.
    pub managed_by: Option<PrincipalView>,
    pub managed_by_grants: Vec<GrantEntry>,
    pub now_ms: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeAuthTarget {
    pub node_id: NodeId,
    pub managed_by_principal_id: Option<PrincipalId>,
}
