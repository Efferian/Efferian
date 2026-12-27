use efferian_protocol::{Capability, Limit, PrincipalKind};

use crate::{
    AuthContext, AuthzError, PrincipalView,
    policy::{ActiveContext, guard},
};

pub const MAX_ORCHESTRATOR_AGENT_TOKEN_TTL_MS: i64 = 24 * 60 * 60 * 1000;
pub const MAX_ORCHESTRATOR_ENROLLMENT_TTL_MS: i64 = 15 * 60 * 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrchestratorLimits {
    pub agent_token_ttl_ms: i64,
    pub enrollment_ttl_ms: i64,
}

impl Default for OrchestratorLimits {
    fn default() -> Self {
        Self {
            agent_token_ttl_ms: MAX_ORCHESTRATOR_AGENT_TOKEN_TTL_MS,
            enrollment_ttl_ms: MAX_ORCHESTRATOR_ENROLLMENT_TTL_MS,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TokenMintRequest {
    pub max_capability: Option<Capability>,
    pub limits: Option<Vec<Limit>>,
    pub withhold_sensitive: bool,
    pub expires_at_ms: Option<i64>,
}

pub fn authorize_token_mint(
    ctx: &AuthContext,
    target: &PrincipalView,
    request: &TokenMintRequest,
    policy: &OrchestratorLimits,
) -> Result<(), AuthzError> {
    let active = guard(ctx)?;
    target.validate()?;
    if request
        .limits
        .as_ref()
        .is_some_and(|limits| !limits.is_empty())
    {
        return Err(AuthzError::InvalidTokenLimits);
    }
    let orchestrator_mint = ctx.caller.orchestrator() && active.manages(target);
    if !orchestrator_mint {
        authorize_token_operator(active, target)?;
        active.require_unrestricted()?;
    }
    if request
        .expires_at_ms
        .is_some_and(|expires| expires <= ctx.now_ms)
    {
        return Err(AuthzError::InvalidTtl);
    }
    if request.max_capability == Some(Capability::Admin) && target.kind != PrincipalKind::Admin {
        return Err(AuthzError::AdminHumanRequired);
    }
    if orchestrator_mint {
        check_orchestrator_attenuation(ctx, request, policy)?;
    }
    Ok(())
}

pub fn authorize_token_revoke(ctx: &AuthContext, target: &PrincipalView) -> Result<(), AuthzError> {
    let active = guard(ctx)?;
    target.validate()?;
    authorize_token_operator(active, target)?;
    active.require_unrestricted()
}

pub fn authorize_token_metadata_read(
    ctx: &AuthContext,
    target: &PrincipalView,
) -> Result<(), AuthzError> {
    let active = guard(ctx)?;
    target.validate()?;
    if ctx.caller.kind == PrincipalKind::Admin && !ctx.token.is_unrestricted() {
        return Err(AuthzError::Forbidden);
    }
    authorize_token_operator(active, target)
}

fn authorize_token_operator(
    active: ActiveContext<'_>,
    target: &PrincipalView,
) -> Result<(), AuthzError> {
    let caller = &active.context().caller;
    let member = caller.kind == PrincipalKind::Member
        && (caller.principal_id == target.principal_id || active.owns(target));
    if active.global_admin() || member || (caller.orchestrator() && active.manages(target)) {
        return Ok(());
    }
    Err(AuthzError::Forbidden)
}

fn check_orchestrator_attenuation(
    ctx: &AuthContext,
    child: &TokenMintRequest,
    policy: &OrchestratorLimits,
) -> Result<(), AuthzError> {
    let parent = &ctx.token;
    let expiry = child
        .expires_at_ms
        .ok_or(AuthzError::TokenAmplification("expires_at_ms"))?;
    let ttl = i128::from(expiry) - i128::from(ctx.now_ms);
    let cap = policy
        .agent_token_ttl_ms
        .min(MAX_ORCHESTRATOR_AGENT_TOKEN_TTL_MS);
    if ttl > i128::from(cap) {
        return Err(AuthzError::InvalidTtl);
    }
    if parent
        .expires_at_ms
        .is_some_and(|parent_exp| expiry > parent_exp)
    {
        return Err(AuthzError::TokenAmplification("expires_at_ms"));
    }
    if parent
        .max_capability
        .is_some_and(|parent_cap| child.max_capability.is_none_or(|cap| cap > parent_cap))
    {
        return Err(AuthzError::TokenAmplification("max_capability"));
    }
    if parent.limits.is_some() && child.limits.is_none() {
        return Err(AuthzError::TokenAmplification("limits"));
    }
    if parent.withhold_sensitive && !child.withhold_sensitive {
        return Err(AuthzError::TokenAmplification("withhold_sensitive"));
    }
    Ok(())
}
