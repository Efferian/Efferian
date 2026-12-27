use efferian_protocol::PrincipalKind;

use crate::{
    AuthContext, AuthzError, PrincipalView,
    policy::{ActiveContext, guard, validate_parents},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrincipalAccess {
    Read,
    Disable,
    Enable,
    Delete,
}

pub fn authorize_principal_upsert(
    ctx: &AuthContext,
    requested: &PrincipalView,
    existing: Option<&PrincipalView>,
    requested_owner: Option<&PrincipalView>,
    requested_manager: Option<&PrincipalView>,
) -> Result<(), AuthzError> {
    let active = guard(ctx)?;
    requested.validate()?;
    if let Some(existing) = existing {
        existing.validate()?;
        if existing.principal_id != requested.principal_id
            || existing.kind != requested.kind
            || (existing.kind == PrincipalKind::Agent
                && (existing.owner_principal_id != requested.owner_principal_id
                    || existing.managed_by_principal_id != requested.managed_by_principal_id))
        {
            return Err(AuthzError::Forbidden);
        }
    }
    validate_parents(requested, requested_owner, requested_manager)?;
    allow_subject_mutation(active, requested)
}

pub fn authorize_principal_manage(
    ctx: &AuthContext,
    target: &PrincipalView,
    access: PrincipalAccess,
) -> Result<(), AuthzError> {
    let active = guard(ctx)?;
    target.validate()?;
    if access == PrincipalAccess::Read {
        return if can_read_principal(active, target) {
            Ok(())
        } else {
            Err(AuthzError::Forbidden)
        };
    }
    allow_subject_mutation(active, target)
}

fn can_read_principal(active: ActiveContext<'_>, target: &PrincipalView) -> bool {
    active.unrestricted_admin()
        || active.context().caller.principal_id == target.principal_id
        || active.owns(target)
        || active.manages(target)
}

fn allow_subject_mutation(
    active: ActiveContext<'_>,
    target: &PrincipalView,
) -> Result<(), AuthzError> {
    if active.global_admin() || active.manages(target) {
        return active.require_unrestricted();
    }
    Err(AuthzError::Forbidden)
}
