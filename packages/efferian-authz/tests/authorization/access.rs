use super::*;

#[test]
fn parent_integrity_and_disable_cascades_also_gate_streams() {
    let mut owner = context(principal(PrincipalKind::Member), vec![]);
    owner.caller.disabled_at_ms = Some(owner.now_ms);
    let owner_child = child_context(Some(&owner), Some(&owner), vec![]);
    let mut manager = context(orchestrator(), vec![]);
    manager.caller.disabled_at_ms = Some(manager.now_ms);
    let manager_child = child_context(None, Some(&manager), vec![]);
    for (ctx, error, code) in [
        (&owner_child, AuthzError::OwnerDisabled, "owner_disabled"),
        (
            &manager_child,
            AuthzError::ManagedByDisabled,
            "managed_by_disabled",
        ),
    ] {
        denied(check_active(ctx), error, 403, code);
        assert!(!can_observe_event(
            ctx,
            &revocation(ctx.caller.principal_id)
        ));
    }
    let wrong = AuthContext {
        owner: Some(principal(PrincipalKind::Member)),
        ..owner_child.clone()
    };
    let missing = AuthContext {
        managed_by: None,
        ..manager_child
    };
    for corrupt in [&wrong, &missing] {
        denied(
            check_active(corrupt),
            AuthzError::InvalidAuthContext,
            403,
            "forbidden",
        );
        assert!(!can_observe_event(
            corrupt,
            &revocation(corrupt.caller.principal_id)
        ));
    }
    let wrong_token = AuthContext {
        token: TokenScope {
            token_id: TokenId::new_service(),
            ..owner_child.token.clone()
        },
        ..owner_child
    };
    denied(
        check_active(&wrong_token),
        AuthzError::Unauthenticated,
        401,
        "unauthenticated",
    );

    let mut disabled = context(principal(PrincipalKind::Member), vec![]);
    disabled.caller.disabled_at_ms = Some(disabled.now_ms);
    denied(
        check_active(&disabled),
        AuthzError::PrincipalDisabled,
        403,
        "principal_disabled",
    );
}

#[test]
fn principal_view_validation_rejects_non_agent_manager_and_invalid_node_tags() {
    let manager_id = PrincipalId::new_service();
    for kind in [
        PrincipalKind::Admin,
        PrincipalKind::Member,
        PrincipalKind::Service,
    ] {
        let invalid = PrincipalView {
            managed_by_principal_id: Some(manager_id),
            ..principal(kind)
        };
        assert_eq!(invalid.validate(), Err(AuthzError::InvalidAuthContext));
    }

    for bad_tag in ["", "INVALID TAG", "UPPER", "*", "has/slash"] {
        let invalid = PrincipalView {
            allowed_node_tags: BTreeSet::from([bad_tag.to_owned()]),
            ..orchestrator()
        };
        assert_eq!(
            invalid.validate(),
            Err(AuthzError::InvalidAuthContext),
            "{bad_tag:?}"
        );
    }

    assert_eq!(orchestrator().validate(), Ok(()));
}

fn revocation(owner: PrincipalId) -> EventAuthTarget {
    EventAuthTarget {
        kind: EventKind::AuthRevoked,
        owner_principal_id: Some(owner),
        caller_principal_id: None,
        owner_at_accept: None,
        profile_id: None,
        edition_id: None,
        node_id: None,
        upstream_id: None,
    }
}

#[test]
fn authz_v2_core_invariants() {
    let mut operator = context(orchestrator(), vec![]);
    let own = operator.caller.principal_id;
    let foreign = PrincipalId::new_service();
    let mut administrator = admin();
    assert!(administrator.token.is_unrestricted());
    assert_eq!(authorize_node_list(&administrator), Ok(NodeReadScope::All));
    administrator.token.limits = Some(Vec::new());
    assert!(!administrator.token.is_unrestricted());
    assert_eq!(
        authorize_admin(&administrator),
        Err(AuthzError::UnrestrictedTokenRequired)
    );
    for kind in [
        EventKind::NodeConnected,
        EventKind::NodeDisconnected,
        EventKind::NodeRevoked,
    ] {
        let event = EventAuthTarget {
            kind,
            node_id: Some(NodeId::new()),
            ..revocation(own)
        };
        assert!(can_observe_event(&admin(), &event));
        assert!(!can_observe_event(&administrator, &event));
        for limits in [None, Some(Vec::new())] {
            operator.token.limits = limits;
            assert_eq!(
                can_observe_event(&operator, &event),
                operator.token.limits.is_none()
            );
            assert!(!can_observe_event(
                &operator,
                &EventAuthTarget {
                    owner_principal_id: Some(foreign),
                    ..event
                }
            ));
            assert!(!can_observe_event(
                &operator,
                &EventAuthTarget {
                    node_id: None,
                    ..event
                }
            ));
            assert!(can_observe_event(&operator, &revocation(own)));
            assert!(!can_observe_event(&operator, &revocation(foreign)));
        }
    }
    operator.token.limits = Some(vec![limit()]);
    assert_eq!(check_active(&operator), Err(AuthzError::InvalidAuthContext));
    assert!(!can_observe_event(&operator, &revocation(own)));
}

#[test]
fn no_execution_or_profile_visibility_from_staged_grants() {
    let access = limit();
    let mut caller = context(orchestrator(), vec![GrantEntry::Limit { limit: access }]);
    caller.caller.observe_executions = true;
    let mut administrator = admin();
    administrator.token.withhold_sensitive = true;
    let id = caller.caller.principal_id;
    for kind in [
        EventKind::ExecutionStarted,
        EventKind::ExecutionFinished,
        EventKind::ExecutionCancelled,
        EventKind::ExecutionLateReceipt,
        EventKind::ProfilePublished,
    ] {
        let event = EventAuthTarget {
            kind,
            caller_principal_id: Some(id),
            owner_at_accept: Some(id),
            profile_id: Some(access.profile_id),
            edition_id: match access.edition {
                EditionSelector::Edition { edition_id } => Some(edition_id),
                EditionSelector::Follow {} => None,
            },
            node_id: match access.target {
                Target::Node { node_id } => Some(node_id),
                Target::Upstream { .. } => None,
            },
            ..revocation(id)
        };
        assert!(!can_observe_event(&caller, &event));
        assert!(!can_observe_event(&administrator, &event));
        assert!(can_observe_event(&admin(), &event));
    }
}

#[test]
fn even_an_unrestricted_admin_must_remain_active() {
    let mut ctx = admin();
    let event = revocation(ctx.caller.principal_id);
    ctx.token.expires_at_ms = Some(ctx.now_ms + 1);
    assert!(can_observe_event(&ctx, &event));
    ctx.now_ms += 1;
    assert!(!can_observe_event(&ctx, &event));
    assert_eq!(authorize_admin(&ctx), Err(AuthzError::Unauthenticated));
    ctx.token.expires_at_ms = None;
    ctx.token.revoked_at_ms = Some(ctx.now_ms);
    assert!(!can_observe_event(&ctx, &event));
    assert_eq!(authorize_admin(&ctx), Err(AuthzError::Unauthenticated));
}
