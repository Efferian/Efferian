use super::*;

#[test]
fn admin_requires_a_human_global_grant_and_an_unrestricted_token() {
    let administrator = admin();
    for kind in [
        PrincipalKind::Member,
        PrincipalKind::Agent,
        PrincipalKind::Service,
    ] {
        let caller = context(principal(kind), vec![GrantEntry::Admin {}]);
        denied(
            authorize_admin(&caller),
            AuthzError::AdminHumanRequired,
            403,
            "admin_human_required",
        );
    }
    let mut caller = administrator.clone();
    caller.caller_grants.clear();
    denied(
        authorize_admin(&caller),
        AuthzError::InsufficientCapability,
        403,
        "forbidden",
    );
    assert_eq!(authorize_admin(&administrator), Ok(()));

    let newcomer = principal(PrincipalKind::Member);
    let req = TokenMintRequest::default();
    let limits = OrchestratorLimits::default();
    let enrollment = EnrollmentRequest {
        is_reenroll: false,
        requested_tags: BTreeSet::new(),
        managed_by_principal_id: None,
        ttl_ms: 1,
    };
    for token in narrowed_tokens(&administrator.token) {
        let caller = AuthContext {
            token,
            ..administrator.clone()
        };
        assert_eq!(
            authorize_token_metadata_read(&caller, &newcomer),
            Err(AuthzError::Forbidden)
        );
        for decision in [
            authorize_admin(&caller),
            authorize_token_mint(&caller, &newcomer, &req, &limits),
            authorize_token_revoke(&caller, &newcomer),
            authorize_node_enrollment(&caller, &enrollment, &limits),
            authorize_node_enrollment(
                &caller,
                &EnrollmentRequest {
                    is_reenroll: true,
                    ..enrollment.clone()
                },
                &limits,
            ),
        ] {
            denied(
                decision,
                AuthzError::UnrestrictedTokenRequired,
                403,
                "token_narrowed",
            );
        }
    }
    denied(
        authorize_token_mint(
            &administrator,
            &newcomer,
            &TokenMintRequest {
                max_capability: Some(Capability::Admin),
                ..req
            },
            &limits,
        ),
        AuthzError::AdminHumanRequired,
        403,
        "admin_human_required",
    );
}

#[test]
fn owned_and_managed_relations_bound_principal_mutations() {
    for principal in [principal(PrincipalKind::Member), orchestrator()] {
        let parent = context(principal, vec![]);
        let owner = (parent.caller.kind == PrincipalKind::Member).then_some(&parent);
        let child = child(owner.map(|ctx| &ctx.caller), Some(&parent.caller));
        let unrelated = super::child(None, None);
        assert_eq!(
            authorize_principal_upsert(
                &parent,
                &child,
                None,
                owner.map(|ctx| &ctx.caller),
                Some(&parent.caller)
            ),
            Ok(())
        );
        let mut narrow = parent.clone();
        narrow.token.max_capability = Some(Capability::Invoke);
        assert_eq!(
            authorize_principal_manage(&narrow, &child, PrincipalAccess::Read),
            Ok(())
        );
        denied(
            authorize_principal_manage(&narrow, &child, PrincipalAccess::Disable),
            AuthzError::UnrestrictedTokenRequired,
            403,
            "token_narrowed",
        );
        denied(
            authorize_principal_manage(&narrow, &unrelated, PrincipalAccess::Disable),
            AuthzError::Forbidden,
            403,
            "forbidden",
        );
    }
}

#[test]
fn principal_relationships_are_immutable_and_metadata_roles_stay_distinct() {
    let member = context(principal(PrincipalKind::Member), vec![]);
    let manager = context(orchestrator(), vec![]);
    let owned = child(Some(&member.caller), None);
    let managed = child(None, Some(&manager.caller));
    for target in [&member.caller, &owned] {
        assert_eq!(authorize_token_metadata_read(&member, target), Ok(()));
    }
    assert_eq!(authorize_token_metadata_read(&manager, &managed), Ok(()));
    for (ctx, target) in [
        (&member, &managed),
        (&manager, &manager.caller),
        (&manager, &owned),
    ] {
        denied(
            authorize_token_metadata_read(ctx, target),
            AuthzError::Forbidden,
            403,
            "forbidden",
        );
    }
    assert_eq!(
        authorize_principal_manage(&member, &owned, PrincipalAccess::Read),
        Ok(())
    );
    denied(
        authorize_principal_manage(&member, &owned, PrincipalAccess::Delete),
        AuthzError::Forbidden,
        403,
        "forbidden",
    );
    let next = PrincipalView {
        managed_by_principal_id: None,
        ..managed.clone()
    };
    denied(
        authorize_principal_upsert(&admin(), &next, Some(&managed), None, None),
        AuthzError::Forbidden,
        403,
        "forbidden",
    );
    let next = PrincipalView {
        owner_principal_id: None,
        ..owned.clone()
    };
    denied(
        authorize_principal_upsert(&admin(), &next, Some(&owned), None, None),
        AuthzError::Forbidden,
        403,
        "forbidden",
    );
    let next = PrincipalView {
        managed_by_principal_id: Some(member.caller.principal_id),
        ..managed.clone()
    };
    denied(
        authorize_principal_upsert(&admin(), &next, Some(&managed), None, Some(&member.caller)),
        AuthzError::Forbidden,
        403,
        "forbidden",
    );
    let non_orchestrator = PrincipalView {
        is_orchestrator: false,
        allowed_node_tags: BTreeSet::new(),
        ..manager.caller
    };
    denied(
        authorize_principal_upsert(&admin(), &managed, None, None, Some(&non_orchestrator)),
        AuthzError::InvalidAuthContext,
        403,
        "forbidden",
    );
}

#[test]
fn orchestrator_mint_is_monotonic_in_each_dimension() {
    let mut ctx = context(orchestrator(), vec![]);
    let target = child(None, Some(&ctx.caller));
    ctx.token.expires_at_ms = Some(ctx.now_ms + 50);
    ctx.token.limits = Some(Vec::new());
    ctx.token.max_capability = Some(Capability::Invoke);
    ctx.token.withhold_sensitive = true;
    let valid = TokenMintRequest {
        limits: ctx.token.limits.clone(),
        max_capability: Some(Capability::Discover),
        expires_at_ms: ctx.token.expires_at_ms,
        withhold_sensitive: true,
    };
    let policy = OrchestratorLimits::default();
    let check = |request: &TokenMintRequest| authorize_token_mint(&ctx, &target, request, &policy);
    assert_eq!(check(&valid), Ok(()));
    let mut narrower_parent = ctx.clone();
    narrower_parent.token.max_capability = Some(Capability::Discover);
    let wider_child = TokenMintRequest {
        max_capability: Some(Capability::Invoke),
        ..valid.clone()
    };
    assert_eq!(
        authorize_token_mint(&narrower_parent, &target, &wider_child, &policy),
        Err(AuthzError::TokenAmplification("max_capability"))
    );
    for (request, field) in [
        (
            TokenMintRequest {
                max_capability: None,
                ..valid.clone()
            },
            "max_capability",
        ),
        (
            TokenMintRequest {
                limits: None,
                ..valid.clone()
            },
            "limits",
        ),
        (
            TokenMintRequest {
                expires_at_ms: None,
                ..valid.clone()
            },
            "expires_at_ms",
        ),
        (
            TokenMintRequest {
                expires_at_ms: Some(ctx.now_ms + 51),
                ..valid.clone()
            },
            "expires_at_ms",
        ),
        (
            TokenMintRequest {
                withhold_sensitive: false,
                ..valid.clone()
            },
            "withhold_sensitive",
        ),
    ] {
        denied(
            check(&request),
            AuthzError::TokenAmplification(field),
            403,
            "token_amplification",
        );
    }
    let mut open = ctx.clone();
    open.token.limits = None;
    let none = TokenMintRequest {
        limits: None,
        ..valid.clone()
    };
    assert_eq!(authorize_token_mint(&open, &target, &none, &policy), Ok(()));
    assert_eq!(
        authorize_token_mint(&open, &target, &valid, &policy),
        Ok(())
    );
    for parent in [&open, &ctx, &admin()] {
        for count in [1, MAX_TOKEN_LIMITS + 1] {
            let request = TokenMintRequest {
                limits: Some(vec![limit(); count]),
                ..valid.clone()
            };
            denied(
                authorize_token_mint(parent, &target, &request, &policy),
                AuthzError::InvalidTokenLimits,
                400,
                "invalid_input",
            );
        }
    }
    let own = &open.caller;
    denied(
        authorize_token_mint(&open, own, &none, &policy),
        AuthzError::Forbidden,
        403,
        "forbidden",
    );

    let original = context(own.clone(), vec![]);
    assert_eq!(authorize_token_revoke(&original, &target), Ok(()));
    for token in narrowed_tokens(&original.token) {
        let ctx = AuthContext {
            token,
            ..original.clone()
        };
        denied(
            authorize_token_revoke(&ctx, &target),
            AuthzError::UnrestrictedTokenRequired,
            403,
            "token_narrowed",
        );
    }
}

#[test]
fn min_of_configured_and_hard_ttl_caps_is_inclusive_and_overflow_safe() {
    let ctx = context(orchestrator(), vec![]);
    let child = child(None, Some(&ctx.caller));
    let max = MAX_ORCHESTRATOR_AGENT_TOKEN_TTL_MS;
    for (config, accepted) in [(max + 99, max), (99, 99)] {
        let policy = OrchestratorLimits {
            agent_token_ttl_ms: config,
            ..Default::default()
        };
        let mint = |ttl| {
            let req = TokenMintRequest {
                expires_at_ms: Some(ctx.now_ms + ttl),
                ..Default::default()
            };
            authorize_token_mint(&ctx, &child, &req, &policy)
        };
        assert_eq!(mint(accepted), Ok(()));
        for invalid in [accepted + 1, 0, -1] {
            denied(mint(invalid), AuthzError::InvalidTtl, 400, "invalid_input");
        }
    }
    for (now, expires, accepted) in [
        (i64::MIN, i64::MAX, false),
        (i64::MIN, i64::MIN + 10, true),
        (i64::MAX - 1, i64::MAX, true),
        (i64::MAX, i64::MIN, false),
    ] {
        let ctx = AuthContext {
            now_ms: now,
            ..ctx.clone()
        };
        let req = TokenMintRequest {
            expires_at_ms: Some(expires),
            ..Default::default()
        };
        let result = authorize_token_mint(&ctx, &child, &req, &OrchestratorLimits::default());
        if accepted {
            assert_eq!(result, Ok(()));
        } else {
            denied(result, AuthzError::InvalidTtl, 400, "invalid_input");
        }
    }
}

#[test]
fn enrollment_checks_manager_tags_reenroll_and_ttl() {
    let mut ctx = context(orchestrator(), vec![]);
    let manager = Some(ctx.caller.principal_id);
    let mut request = EnrollmentRequest {
        is_reenroll: false,
        requested_tags: BTreeSet::from(["sandbox".into()]),
        managed_by_principal_id: manager,
        ttl_ms: MAX_ORCHESTRATOR_ENROLLMENT_TTL_MS,
    };
    let high = OrchestratorLimits {
        enrollment_ttl_ms: MAX_ORCHESTRATOR_ENROLLMENT_TTL_MS + 100,
        ..Default::default()
    };
    assert_eq!(authorize_node_enrollment(&ctx, &request, &high), Ok(()));
    request.ttl_ms += 1;
    denied(
        authorize_node_enrollment(&ctx, &request, &high),
        AuthzError::InvalidTtl,
        400,
        "invalid_input",
    );
    request.ttl_ms = 5;
    for mut tags in [
        BTreeSet::from(["prod".to_owned()]),
        BTreeSet::from(["sandbox".into(), "prod".into()]),
    ] {
        request.requested_tags = std::mem::take(&mut tags);
        denied(
            authorize_node_enrollment(&ctx, &request, &high),
            AuthzError::NodeTagNotAllowed { tag: "prod".into() },
            403,
            "node_tag_not_allowed",
        );
    }
    ctx.caller.allowed_node_tags.clear();
    request.requested_tags = BTreeSet::from(["sandbox".into()]);
    denied(
        authorize_node_enrollment(&ctx, &request, &high),
        AuthzError::NodeTagNotAllowed {
            tag: "sandbox".into(),
        },
        403,
        "node_tag_not_allowed",
    );
    request.requested_tags.clear();
    assert_eq!(authorize_node_enrollment(&ctx, &request, &high), Ok(()));
    request.managed_by_principal_id = None;
    denied(
        authorize_node_enrollment(&ctx, &request, &high),
        AuthzError::Forbidden,
        403,
        "forbidden",
    );
    request.managed_by_principal_id = manager;
    let low = OrchestratorLimits {
        enrollment_ttl_ms: 4,
        ..Default::default()
    };
    denied(
        authorize_node_enrollment(&ctx, &request, &low),
        AuthzError::InvalidTtl,
        400,
        "invalid_input",
    );
    request.ttl_ms = 4;
    assert_eq!(authorize_node_enrollment(&ctx, &request, &low), Ok(()));

    request.is_reenroll = true;
    denied(
        authorize_node_enrollment(&ctx, &request, &high),
        AuthzError::AdminHumanRequired,
        403,
        "admin_human_required",
    );
    assert_eq!(authorize_node_enrollment(&admin(), &request, &high), Ok(()));
    for bad in [0, -1, i64::MAX] {
        request.ttl_ms = bad;
        denied(
            authorize_node_enrollment(&admin(), &request, &high),
            AuthzError::InvalidTtl,
            400,
            "invalid_input",
        );
        request.is_reenroll = false;
        denied(
            authorize_node_enrollment(&ctx, &request, &high),
            AuthzError::InvalidTtl,
            400,
            "invalid_input",
        );
        request.is_reenroll = true;
    }
}

#[test]
fn managed_nodes_have_distinct_read_and_mutation_scope() {
    let mut ctx = context(orchestrator(), vec![]);
    let first = node(Some(ctx.caller.principal_id));
    let foreign = node(Some(PrincipalId::new_service()));
    assert_eq!(
        authorize_node_list(&ctx),
        Ok(NodeReadScope::ManagedBy(ctx.caller.principal_id))
    );
    assert_eq!(authorize_node_read(&ctx, &first), Ok(()));
    assert_eq!(authorize_node_revoke_or_delete(&ctx, &first), Ok(()));
    denied(
        authorize_node_read(&ctx, &foreign),
        AuthzError::Forbidden,
        403,
        "forbidden",
    );
    ctx.token.max_capability = Some(Capability::Discover);
    ctx.token.withhold_sensitive = true;
    assert_eq!(authorize_node_read(&ctx, &first), Ok(()));
    assert_eq!(
        authorize_node_revoke_or_delete(&ctx, &first),
        Err(AuthzError::UnrestrictedTokenRequired)
    );
    ctx.token.max_capability = None;
    ctx.token.withhold_sensitive = false;
    ctx.token.limits = Some(Vec::new());
    assert_eq!(authorize_node_list(&ctx), Ok(NodeReadScope::None));
    denied(
        authorize_node_read(&ctx, &first),
        AuthzError::ScopeNarrowedOut,
        403,
        "forbidden",
    );
    denied(
        authorize_node_revoke_or_delete(&ctx, &first),
        AuthzError::UnrestrictedTokenRequired,
        403,
        "token_narrowed",
    );
    denied(
        authorize_node_revoke_or_delete(&ctx, &foreign),
        AuthzError::Forbidden,
        403,
        "forbidden",
    );
    assert_eq!(authorize_node_revoke_or_delete(&admin(), &foreign), Ok(()));
}

#[test]
fn member_token_operations_require_ownership_and_an_unrestricted_token() {
    let member = context(principal(PrincipalKind::Member), vec![]);
    let other = principal(PrincipalKind::Member);
    let owned = child(Some(&member.caller), Some(&other));
    let foreign = child(Some(&other), Some(&member.caller));
    let mint = |ctx: &AuthContext, subject: &PrincipalView| {
        authorize_token_mint(
            ctx,
            subject,
            &TokenMintRequest::default(),
            &OrchestratorLimits::default(),
        )
    };
    for subject in [&member.caller, &owned] {
        assert_eq!(mint(&member, subject), Ok(()));
        assert_eq!(authorize_token_revoke(&member, subject), Ok(()));
        for token in narrowed_tokens(&member.token) {
            let ctx = AuthContext {
                token,
                ..member.clone()
            };
            assert_eq!(
                mint(&ctx, subject),
                Err(AuthzError::UnrestrictedTokenRequired)
            );
            assert_eq!(
                authorize_token_revoke(&ctx, subject),
                Err(AuthzError::UnrestrictedTokenRequired)
            );
        }
    }
    assert_eq!(mint(&member, &foreign), Err(AuthzError::Forbidden));
    assert_eq!(
        authorize_token_revoke(&member, &foreign),
        Err(AuthzError::Forbidden)
    );
}
