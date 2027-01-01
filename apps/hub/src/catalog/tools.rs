use std::{collections::BTreeSet, num::NonZeroU64, sync::Arc};

use efferian_protocol::{
    AccountId, AccountKind, AccountPin, AccountTarget, DEFAULT_UPSTREAM_HARD_TIMEOUT_MS,
    EgressPolicy, MAX_FIXED_TARGET_NODES, MAX_TOOL_DEFINITION_BYTES, ManagedAccount, NodeId,
    Outcome, PrincipalId, TargetSelector, ToolCandidate, ToolDefinition, ToolExpected, ToolId,
    ToolKind, ToolPins, ToolPlan, ToolPlanRequest, ToolPutRequest, ToolPutResponse, ToolSpec,
    ToolSummary, ToolValidationError, UpstreamAccountMode, UpstreamId, ValidationError,
    canonical_json_bytes, compute_input_schema_sha256, error_codes, is_sha256_hex, sha256_hex,
    validate_upstream_tool_name,
};
use http::StatusCode;
use rusqlite::{Connection, OptionalExtension, params};

use super::{
    Credential, check_account, conflict, decrypt_account, invalid_input, next_version,
    read_sealed_account,
    schema::CandidateCompilePermit,
    targets::{Selection, validate_pinned_node_ids},
    upstreams::{DiscoveryProof, DiscoverySnapshot},
};
use crate::{
    http::{ApiError, ApiResult, AppState, CandidateRawJson, decode_raw_api_json, refresh_admin},
    storage::{CatalogWrite, WriteTx, WriteTxError, id, opt_id, scalar, scalar_text},
};

const STAGE_TTL_MS: i64 = 86_400_000;
const MAX_SNAPSHOT_RECHECKS: usize = 2;

/// Owns a decoded candidate value alongside its `CandidateCompilePermit` so
/// Rust's top-to-bottom struct field drop order always scrubs raw bytes or
/// frees large candidate ASTs strictly before releasing the permit — including
/// on `.await` cancellation and dropped closures.
struct HeldCandidate<T = ToolCandidate> {
    value: T,
    _permit: CandidateCompilePermit,
}

async fn decode_candidate_json<T>(
    state: &AppState,
    raw: CandidateRawJson,
) -> ApiResult<(HeldCandidate<T>, usize)>
where
    T: serde::de::DeserializeOwned + Send + 'static,
{
    // Wait for an active candidate-compile slot while holding the pre-body
    // pending permit alongside compact raw bytes (`<= 256 KiB`), waking
    // immediately on shutdown so queued callers do not burn HTTP drain time
    // and cancellation scrubs `bytes` strictly before releasing `_pending`.
    let mut shutdown = state.shutdown_receiver();
    let compile_slot = tokio::select! {
        biased;
        _ = shutdown.wait_for(|stopped| *stopped) => return Err(ApiError::overloaded()),
        slot = state.schemas.acquire_candidate_compile_slot() => slot?,
    };
    let body_bytes = raw.len();
    let (bytes, pending) = raw.into_parts();
    let held_raw = HeldCandidate {
        value: bytes,
        _permit: CandidateCompilePermit::new(compile_slot, pending),
    };
    if body_bytes < crate::http::JSON_OFFLOAD_BYTES {
        let value = decode_raw_api_json(held_raw.value)?;
        Ok((
            HeldCandidate {
                value,
                _permit: held_raw._permit,
            },
            body_bytes,
        ))
    } else {
        // Capture `held_raw` as a single struct so client disconnects or
        // dropped closures always scrub raw bytes before releasing permits.
        let held = state
            .run_cpu(move || {
                let held_raw = held_raw;
                let value = decode_raw_api_json(held_raw.value)?;
                Ok::<_, ApiError>(HeldCandidate {
                    value,
                    _permit: held_raw._permit,
                })
            })
            .await??;
        Ok((held, body_bytes))
    }
}

pub(crate) async fn plan_tool(
    state: &AppState,
    credential: &Credential,
    slug: String,
    raw: CandidateRawJson,
) -> ApiResult<ToolPlan> {
    let (held_req, _): (HeldCandidate<ToolPlanRequest>, usize) =
        decode_candidate_json(state, raw).await?;
    let held = HeldCandidate {
        value: held_req.value.candidate,
        _permit: held_req._permit,
    };
    let (tool, _, current) = prepare_tool(state, credential, slug, held, true).await?;
    let decision = tool.decide(current, None)?;
    Ok(ToolPlan {
        slug: tool.slug,
        expected: decision.base,
        pins: tool.pins,
        proposed_version: decision.version,
        change: decision.outcome,
        definition_digest: tool.digest,
        runtime_ms: tool.runtime_ms,
        summary: tool.summary,
    })
}

/// A stage may retry a stale snapshot proof, never the mutation itself.
pub(crate) async fn put_tool(
    state: &AppState,
    credential: &Credential,
    slug: String,
    raw: CandidateRawJson,
) -> ApiResult<ToolPutResponse> {
    let (held_req, body_bytes): (HeldCandidate<ToolPutRequest>, usize) =
        decode_candidate_json(state, raw).await?;
    let HeldCandidate {
        value:
            ToolPutRequest {
                candidate,
                expected,
                pins,
                proposed_version,
            },
        _permit,
    } = held_req;
    let held = HeldCandidate {
        value: candidate,
        _permit,
    };
    let check = match (&held.value, &pins) {
        (ToolCandidate::Managed { .. }, ToolPins::Managed { node_ids, .. }) => {
            check_node_ids(node_ids, "/pins/node_ids")
        }
        (
            ToolCandidate::Upstream { .. },
            ToolPins::Upstream {
                contract_digest,
                account,
                ..
            },
        ) => {
            if !is_sha256_hex(contract_digest) {
                Err(invalid_input("/pins/contract_digest"))
            } else if account.is_some_and(|pin| pin.kind != AccountKind::HttpAuth) {
                Err(invalid_input("/pins/account/kind")
                    .with_validation_error(ValidationError::InvalidAccount))
            } else {
                Ok(())
            }
        }
        _ => Err(invalid_input("/pins/kind")),
    };
    if let Err(error) = check {
        state.drop_cpu(held, body_bytes).await;
        return Err(error);
    }
    let (tool, mut selection, _) = prepare_tool(state, credential, slug, held, false).await?;
    if tool.pins != pins {
        return Err(conflict());
    }
    let tool = Arc::new(tool);
    for attempt in 0..=MAX_SNAPSHOT_RECHECKS {
        if attempt != 0 {
            selection = refresh_target_proof(state, credential, selection, &tool).await?;
        }
        let proof = credential.clone();
        let tool = tool.clone();
        let selected = selection.clone();
        let bytes = tool.work_bytes()
            + selected.work_bytes()
            + size_of::<Credential>()
            + proof.verifier().len()
            + size_of::<ToolExpected>()
            + size_of::<NonZeroU64>();
        let result = state
            .storage
            .execute_work(bytes, move |tx| -> Result<_, WriteTxError<ApiError>> {
                let ctx = refresh_admin(tx.conn(), &proof, tx.now_ms())?;
                if !selected.current(tx.conn(), &tool.pins)? {
                    return Ok(None);
                }
                tool.stage(tx, ctx.caller.principal_id, expected, proposed_version)
                    .map(Some)
            })
            .await?;
        if let Some(staged) = result {
            return Ok(staged);
        }
    }
    Err(ApiError::overloaded())
}

struct Decision {
    base: ToolExpected,
    outcome: Outcome,
    version: NonZeroU64,
}

struct PreparedTool {
    slug: String,
    kind: ToolKind,
    definition_json: String,
    digest: String,
    schema_digest: String,
    pins: ToolPins,
    runtime_ms: u64,
    summary: ToolSummary,
}

fn definition_issue(issue: ToolValidationError) -> ApiError {
    invalid_input(format!("/candidate/definition{}", issue.path)).with_validation_error(issue.error)
}

fn check_node_ids(node_ids: &[NodeId], path: &'static str) -> ApiResult<()> {
    if !(1..=MAX_FIXED_TARGET_NODES).contains(&node_ids.len())
        || node_ids.iter().collect::<BTreeSet<_>>().len() != node_ids.len()
    {
        return Err(
            invalid_input(path).with_validation_error(ValidationError::InvalidField("node_ids"))
        );
    }
    Ok(())
}

struct CurrentRevision {
    tool_id: ToolId,
    last_version: NonZeroU64,
    kind: ToolKind,
    active: bool,
    digest: Option<String>,
    schema_digest: Option<String>,
    account_id: Option<AccountId>,
    upstream_id: Option<UpstreamId>,
    contract_digest: Option<String>,
    definition_json: Option<String>,
}

/// Facts that must be reconfirmed on the writer. A refresh never follows a
/// new tag expansion or contract. The original pins remain the comparison.
#[derive(Clone)]
enum TargetProof {
    Nodes(Selection),
    Upstream(DiscoveryProof),
}

impl TargetProof {
    fn current(&self, conn: &Connection, pins: &ToolPins) -> Result<bool, WriteTxError<ApiError>> {
        match (self, pins) {
            (Self::Nodes(selected), ToolPins::Managed { node_ids, account }) => {
                if let Some(pin) = account {
                    check_account(conn, AccountTarget::Managed, pin)?;
                }
                selected.current(conn, node_ids)
            }
            (
                Self::Upstream(proof),
                ToolPins::Upstream {
                    upstream_id,
                    account,
                    ..
                },
            ) => {
                if let Some(pin) = account {
                    check_account(
                        conn,
                        AccountTarget::Upstream {
                            upstream_id: *upstream_id,
                        },
                        pin,
                    )?;
                }
                proof.confirm(conn)
            }
            _ => Err(WriteTxError::Domain(ApiError::internal())),
        }
    }

    fn work_bytes(&self) -> usize {
        size_of::<Self>()
            + match self {
                Self::Nodes(selection) => selection.heap_bytes(),
                Self::Upstream(_) => 0,
            }
    }
}

/// Re-read targets/discovery snapshots inside `read_snapshot` and offload up
/// to 1 MiB upstream catalog decoding to `run_cpu`, preserving `config_version`
/// and `context_approved` fencing across retry attempts.
async fn refresh_target_proof(
    state: &AppState,
    credential: &Credential,
    previous: TargetProof,
    tool: &PreparedTool,
) -> ApiResult<TargetProof> {
    let proof = credential.clone();
    let clock = state.clock.clone();
    let policy = state.config.egress_policy();
    match (previous, &tool.pins, &tool.summary) {
        (TargetProof::Nodes(selection), ToolPins::Managed { node_ids, .. }, _) => {
            let node_ids = node_ids.clone();
            state
                .storage
                .read_snapshot(move |conn| {
                    refresh_admin(conn, &proof, clock.wall_now_ms())?;
                    selection.refresh(conn, &node_ids).map(TargetProof::Nodes)
                })
                .await
        }
        (
            TargetProof::Upstream(prior_proof),
            ToolPins::Upstream {
                upstream_id,
                contract_digest,
                ..
            },
            ToolSummary::Upstream { tool_name, .. },
        ) => {
            struct HeldUpstreamRefresh {
                snapshot: DiscoverySnapshot,
                _permit: tokio::sync::OwnedSemaphorePermit,
            }
            let permit = state.acquire_permit(&state.catalog_reads).await?;
            let upstream_id = *upstream_id;
            let held = state
                .storage
                .read_snapshot(move |conn| {
                    refresh_admin(conn, &proof, clock.wall_now_ms())?;
                    let snapshot = DiscoverySnapshot::read(conn, upstream_id, &policy)?
                        .ok_or_else(conflict)?;
                    Ok::<_, ApiError>(HeldUpstreamRefresh {
                        snapshot,
                        _permit: permit,
                    })
                })
                .await?;
            let tool_name = tool_name.clone();
            let contract_digest = contract_digest.clone();
            let next_proof = state
                .run_cpu(move || {
                    let held = held;
                    let verified = held.snapshot.decode_verified()?;
                    if !verified.proof().same_registration(prior_proof) {
                        return Err(conflict());
                    }
                    verified
                        .select(&tool_name, &contract_digest)
                        .map(|(_, next_proof)| next_proof)
                })
                .await??;
            Ok(TargetProof::Upstream(next_proof))
        }
        _ => Err(ApiError::internal()),
    }
}

type ResolvedTargets = Result<(Vec<NodeId>, Selection), WriteTxError<ApiError>>;

enum Source {
    Managed {
        example: serde_json::Map<String, serde_json::Value>,
        pinned_valid: ApiResult<()>,
        targets: Option<ResolvedTargets>,
        sealed_account: Option<Result<Vec<u8>, WriteTxError<ApiError>>>,
    },
    Upstream {
        account_check: Option<Result<(), WriteTxError<ApiError>>>,
        discovery: ApiResult<Option<DiscoverySnapshot>>,
        contract_digest: String,
    },
}

struct ToolSnapshot {
    definition: ToolDefinition,
    account: Option<AccountPin>,
    source: Source,
}

impl ToolSnapshot {
    fn read(conn: &Connection, candidate: ToolCandidate, policy: &EgressPolicy) -> ApiResult<Self> {
        match candidate {
            ToolCandidate::Managed {
                definition,
                example,
                pinned_node_ids,
                account,
            } => {
                let spec = &definition.spec;
                let (pinned_valid, resolved_pinned) = match pinned_node_ids.as_deref() {
                    None => (Ok(()), Some(None)),
                    Some(ids) => match validate_pinned_node_ids(ids) {
                        Ok(valid) => (Ok(()), Some(Some(valid))),
                        Err(err) => (Err(err), None),
                    },
                };
                let targets = spec
                    .target_selector()
                    .filter(|selector| selector.validate().is_ok())
                    .zip(resolved_pinned)
                    .map(|(selector, pinned)| Selection::resolve(conn, selector, pinned));
                let sealed_account = account
                    .as_ref()
                    .filter(|pin| spec.account_id() == Some(pin.account_id))
                    .filter(|pin| spec.expected_account_kind() == Some(pin.kind))
                    .map(|pin| read_sealed_account(conn, AccountTarget::Managed, pin));
                Ok(Self {
                    definition,
                    account,
                    source: Source::Managed {
                        example,
                        pinned_valid,
                        targets,
                        sealed_account,
                    },
                })
            }
            ToolCandidate::Upstream {
                definition,
                contract_digest,
                account,
            } => {
                let ToolSpec::UpstreamRef {
                    upstream_id,
                    upstream_tool_name,
                    account_mode,
                    shared_account_id,
                    ..
                } = &definition.spec
                else {
                    return Err(invalid_input("/candidate/definition/spec/kind"));
                };
                if !is_sha256_hex(&contract_digest) {
                    return Err(invalid_input("/candidate/contract_digest"));
                }
                validate_upstream_tool_name(upstream_tool_name).map_err(|error| {
                    invalid_input("/candidate/definition/spec/upstream_tool_name")
                        .with_validation_error(error)
                })?;
                if (*account_mode == UpstreamAccountMode::SharedAccount)
                    != shared_account_id.is_some()
                {
                    return Err(
                        invalid_input("/candidate/definition/spec/shared_account_id")
                            .with_validation_error(ValidationError::InvalidAccount),
                    );
                }
                if *shared_account_id != account.map(|pin| pin.account_id)
                    || account.is_some_and(|pin| pin.kind != AccountKind::HttpAuth)
                {
                    return Err(invalid_input("/candidate/account")
                        .with_validation_error(ValidationError::InvalidAccount));
                }
                // Defer DB 500/409 checks until after authored-input 400 validation.
                let account_check = account.map(|pin| {
                    check_account(
                        conn,
                        AccountTarget::Upstream {
                            upstream_id: *upstream_id,
                        },
                        &pin,
                    )
                });
                let discovery = DiscoverySnapshot::read(conn, *upstream_id, policy);
                Ok(Self {
                    definition,
                    account,
                    source: Source::Upstream {
                        account_check,
                        discovery,
                        contract_digest,
                    },
                })
            }
        }
    }
}

async fn prepare_tool(
    state: &AppState,
    credential: &Credential,
    slug: String,
    held: HeldCandidate,
    load_current: bool,
) -> ApiResult<(PreparedTool, TargetProof, Option<CurrentRevision>)> {
    let clock = state.clock.clone();
    let proof = credential.clone();
    let policy = state.config.egress_policy();
    let (held, current, slug, policy) = state
        .storage
        .read_snapshot(move |conn| {
            let held = held;
            refresh_admin(conn, &proof, clock.wall_now_ms())?;
            let source = ToolSnapshot::read(conn, held.value, &policy)?;
            // Defer existing-row corruption until after 400 input validation.
            let current = load_current.then(|| load_current_revision(conn, &slug, None));
            Ok::<_, ApiError>((
                HeldCandidate {
                    value: source,
                    _permit: held._permit,
                },
                current,
                slug,
                policy,
            ))
        })
        .await?;

    // No DB connection is held during schema compilation, Vault opening or
    // canonicalization. Keep the candidate permit until the last AST drops.
    let vault = Arc::clone(&state.vault);
    let max_runtime_ms = state.config.max_runtime_ms;
    state
        .run_cpu(move || {
            let held = held;
            let _compile_permit = held._permit;
            PreparedTool::finish(&vault, max_runtime_ms, &policy, slug, held.value, current)
        })
        .await?
}

fn load_current_revision(
    conn: &Connection,
    slug: &str,
    matching_digest: Option<&str>,
) -> rusqlite::Result<Option<CurrentRevision>> {
    conn.prepare_cached(
        "SELECT t.tool_id, t.last_version, t.kind,
                t.deleted_at_ms IS NULL AND t.disabled_at_ms IS NULL,
                r.definition_digest, r.input_schema_sha256, r.account_id,
                r.upstream_id, r.contract_digest,
                CASE WHEN ?2 IS NULL OR r.definition_digest = ?2
                     THEN octet_length(r.definition_json) END,
                CASE WHEN (?2 IS NULL OR r.definition_digest = ?2)
                      AND octet_length(r.definition_json) <= ?3
                     THEN r.definition_json END
         FROM tools t LEFT JOIN tool_revisions r
           ON r.tool_id = t.tool_id AND r.version = t.last_version
         WHERE t.slug = ?1",
    )?
    .query_row(
        params![slug, matching_digest, MAX_TOOL_DEFINITION_BYTES],
        |row| {
            let def_len: Option<usize> = row.get(9)?;
            if let Some(len) = def_len
                && len > MAX_TOOL_DEFINITION_BYTES
            {
                return Err(rusqlite::Error::IntegralValueOutOfRange(
                    9,
                    i64::try_from(len).unwrap_or(i64::MAX),
                ));
            }
            Ok(CurrentRevision {
                tool_id: id(row, 0)?,
                last_version: NonZeroU64::new(row.get(1)?)
                    .ok_or(rusqlite::Error::IntegralValueOutOfRange(1, 0))?,
                kind: scalar(row, 2)?,
                active: row.get(3)?,
                digest: row.get(4)?,
                schema_digest: row.get(5)?,
                account_id: opt_id(row, 6)?,
                upstream_id: opt_id(row, 7)?,
                contract_digest: row.get(8)?,
                definition_json: row.get(10)?,
            })
        },
    )
    .optional()
}

impl PreparedTool {
    fn finish(
        vault: &crate::vault::Vault,
        max_runtime_ms: u64,
        egress_policy: &EgressPolicy,
        slug: String,
        snapshot: ToolSnapshot,
        current: Option<rusqlite::Result<Option<CurrentRevision>>>,
    ) -> ApiResult<(Self, TargetProof, Option<CurrentRevision>)> {
        let ToolSnapshot {
            mut definition,
            account,
            source,
        } = snapshot;
        let (example, pinned_valid, targets, sealed_account) = match source {
            Source::Upstream {
                account_check,
                discovery,
                contract_digest,
            } => {
                definition
                    .validate_upstream_authored(max_runtime_ms, DEFAULT_UPSTREAM_HARD_TIMEOUT_MS)
                    .map_err(definition_issue)?;
                // Check database corruption (500) before any live 409 conflict.
                let current = current.transpose()?.flatten();
                let account_conflict = match account_check {
                    None | Some(Ok(())) => false,
                    Some(Err(WriteTxError::Domain(_))) => true,
                    Some(Err(err)) => return Err(err.into()),
                };
                let verified = discovery?
                    .map(DiscoverySnapshot::decode_verified)
                    .transpose()?;
                if account_conflict {
                    return Err(conflict());
                }
                let verified = verified.ok_or_else(conflict)?;
                let ToolSpec::UpstreamRef {
                    upstream_id,
                    ref upstream_tool_name,
                    account_mode,
                    runtime_ms,
                    ..
                } = definition.spec
                else {
                    return Err(ApiError::internal());
                };
                let (tool, proof) = verified.select(upstream_tool_name, &contract_digest)?;
                let frozen = definition
                    .freeze_revision(
                        Some((upstream_id, &tool)),
                        max_runtime_ms,
                        DEFAULT_UPSTREAM_HARD_TIMEOUT_MS,
                        egress_policy,
                    )
                    .map_err(definition_issue)?;
                super::SchemaCache::check_upstream_schemas(&tool)?;
                let bytes = frozen.canonical_bytes().map_err(|error| {
                    invalid_input("/candidate/definition").with_validation_error(error)
                })?;
                return Ok((
                    Self {
                        slug,
                        kind: ToolKind::UpstreamRef,
                        digest: sha256_hex(&bytes),
                        definition_json: String::from_utf8(bytes)
                            .map_err(|_| ApiError::internal())?,
                        schema_digest: frozen.input_schema_sha256().to_owned(),
                        pins: ToolPins::Upstream {
                            upstream_id,
                            contract_digest,
                            account,
                        },
                        runtime_ms,
                        summary: ToolSummary::Upstream {
                            tool_name: tool.name,
                            account_mode,
                            context_approved: proof.context_approved,
                        },
                    },
                    TargetProof::Upstream(proof),
                    current,
                ));
            }
            Source::Managed {
                example,
                pinned_valid,
                targets,
                sealed_account,
            } => (example, pinned_valid, targets, sealed_account),
        };
        let validator = super::SchemaCache::check_candidate_sync(&definition)?;
        let example = serde_json::Value::Object(example);
        super::SchemaCache::validate_example(&validator, &example)?;
        drop(validator);
        let serde_json::Value::Object(example) = example else {
            return Err(ApiError::internal());
        };
        let schema = definition
            .input_schema
            .as_ref()
            .ok_or_else(ApiError::internal)?;
        let checked = definition.check_example(&example).map_err(|issue| {
            ApiError::new(StatusCode::BAD_REQUEST, error_codes::INVALID_ARGUMENTS)
                .with_validation_error(issue.error)
                .with_extension(
                    "path",
                    format!("/candidate/definition{}", issue.path).into(),
                )
        })?;
        let schema_digest =
            compute_input_schema_sha256(schema).map_err(|_| ApiError::internal())?;
        if definition.spec.account_id() != account.map(|p| p.account_id) {
            return Err(invalid_input("/candidate/account")
                .with_validation_error(ValidationError::InvalidAccount));
        }
        if let Some(pin) = account
            && definition.spec.expected_account_kind() != Some(pin.kind)
        {
            return Err(invalid_input("/candidate/definition/spec/account_id")
                .with_validation_error(ValidationError::InvalidAccount));
        }
        definition
            .validate_managed_policy(&checked, account.is_some(), max_runtime_ms, egress_policy)
            .map_err(definition_issue)?;
        pinned_valid?;

        // Check database/Vault corruption (500) before any live 409 conflict.
        let current = current.transpose()?.flatten();
        let resolved_targets = match targets.ok_or_else(ApiError::internal)? {
            Ok(resolved) => Some(resolved),
            Err(WriteTxError::Domain(_)) => None,
            Err(err) => return Err(err.into()),
        };
        let payload = match (account.as_ref(), sealed_account) {
            (None, None) => None,
            (Some(pin), Some(Ok(sealed))) => Some(decrypt_account(
                vault,
                AccountTarget::Managed,
                pin,
                &sealed,
            )?),
            (Some(_), Some(Err(WriteTxError::Domain(_)))) => return Err(conflict()),
            (Some(_), Some(Err(err))) => return Err(err.into()),
            _ => return Err(ApiError::internal()),
        };
        let Some((node_ids, selection)) = resolved_targets else {
            return Err(conflict());
        };
        definition
            .spec
            .set_target_selector(TargetSelector::Fixed {
                node_ids: node_ids.clone(),
            })
            .map_err(|_| ApiError::internal())?;
        let managed = account
            .zip(payload.as_ref())
            .map(|(pin, payload)| ManagedAccount {
                account_id: pin.account_id,
                upstream_id: None,
                payload,
            });
        // Apply selector, credential-budget and auth-header collision checks
        // using the budget captured above.
        definition
            .validate_managed_example_after_source(checked, managed)
            .map_err(|issue| match issue.error {
                ValidationError::ActionLimit => {
                    ApiError::new(StatusCode::BAD_REQUEST, error_codes::INVALID_ARGUMENTS)
                        .with_validation_error(issue.error)
                        .with_extension(
                            "path",
                            format!("/candidate/definition{}", issue.path).into(),
                        )
                }
                _ => definition_issue(issue),
            })?;
        let value = serde_json::to_value(&definition).map_err(|_| ApiError::internal())?;
        let bytes = canonical_json_bytes(&value).map_err(|_| ApiError::internal())?;
        if bytes.len() > MAX_TOOL_DEFINITION_BYTES {
            return Err(invalid_input("/candidate/definition")
                .with_validation_error(ValidationError::DefinitionLimit));
        }
        let digest = sha256_hex(&bytes);
        let definition_json = String::from_utf8(bytes).map_err(|_| ApiError::internal())?;
        Ok((
            Self {
                slug,
                kind: definition.kind(),
                definition_json,
                digest,
                schema_digest,
                pins: ToolPins::Managed { node_ids, account },
                runtime_ms: definition.spec.runtime_ms(),
                summary: ToolSummary::Managed {
                    max_output_bytes: definition
                        .spec
                        .max_output_bytes()
                        .ok_or_else(ApiError::internal)?,
                    output_budget: definition
                        .spec
                        .output_budget()
                        .ok_or_else(ApiError::internal)?,
                },
            },
            TargetProof::Nodes(selection),
            current,
        ))
    }

    fn upstream(&self) -> Option<(UpstreamId, &str)> {
        match &self.pins {
            ToolPins::Managed { .. } => None,
            ToolPins::Upstream {
                upstream_id,
                contract_digest,
                ..
            } => Some((*upstream_id, contract_digest)),
        }
    }

    fn work_bytes(&self) -> usize {
        size_of::<Self>()
            + self.slug.capacity()
            + self.definition_json.capacity()
            + self.digest.capacity()
            + self.schema_digest.capacity()
            + match &self.pins {
                ToolPins::Managed { node_ids, .. } => node_ids.capacity() * size_of::<NodeId>(),
                ToolPins::Upstream {
                    contract_digest, ..
                } => contract_digest.capacity(),
            }
            + match &self.summary {
                ToolSummary::Managed { .. } => 0,
                ToolSummary::Upstream { tool_name, .. } => tool_name.capacity(),
            }
    }

    fn decide(
        &self,
        current: Option<CurrentRevision>,
        expected: Option<ToolExpected>,
    ) -> ApiResult<Decision> {
        let Some(current) = current else {
            if matches!(expected, Some(ToolExpected::Existing { .. })) {
                return Err(conflict());
            }
            return Ok(Decision {
                base: ToolExpected::Absent,
                outcome: Outcome::Created,
                version: NonZeroU64::MIN,
            });
        };
        let active = current.active && current.kind == self.kind;
        let identical = current.digest.as_deref() == Some(self.digest.as_str())
            && current.schema_digest.as_deref() == Some(self.schema_digest.as_str())
            && current.account_id == self.pins.account().map(|pin| pin.account_id)
            && current.upstream_id.zip(current.contract_digest.as_deref()) == self.upstream()
            && current.definition_json.as_deref() == Some(self.definition_json.as_str());
        let base = ToolExpected::Existing {
            tool_id: current.tool_id,
            last_version: current.last_version,
        };
        if !active
            || matches!(expected, Some(ToolExpected::Existing { tool_id: id, .. }) if id != current.tool_id)
        {
            return Err(conflict());
        }
        if identical {
            let allowed = match expected {
                None => true,
                Some(ToolExpected::Absent) => current.last_version == NonZeroU64::MIN,
                Some(ToolExpected::Existing {
                    tool_id,
                    last_version,
                }) => {
                    tool_id == current.tool_id
                        && (last_version == current.last_version
                            || last_version.checked_add(1) == Some(current.last_version))
                }
            };
            if !allowed {
                return Err(conflict());
            }
            return Ok(Decision {
                base,
                outcome: Outcome::Unchanged,
                version: current.last_version,
            });
        }
        if expected.is_some_and(|expected| expected != base) {
            return Err(conflict());
        }
        Ok(Decision {
            base,
            outcome: Outcome::Updated,
            version: next_version(current.last_version)?,
        })
    }

    fn stage(
        &self,
        tx: &mut WriteTx<'_>,
        caller: PrincipalId,
        expected: ToolExpected,
        proposed_version: NonZeroU64,
    ) -> Result<ToolPutResponse, WriteTxError<ApiError>> {
        // Planning and writing use the same comparison. A missing last body
        // leaves its version reserved. Only the current body can be replayed.
        let current = load_current_revision(tx.conn(), &self.slug, Some(&self.digest))?;
        let Decision {
            base,
            outcome,
            version,
        } = self
            .decide(current, Some(expected))
            .map_err(WriteTxError::Domain)?;
        // GC can remove an unchanged revision between inspection and PUT.
        // Never silently change that reviewed version, even on a replay.
        if proposed_version != version {
            return Err(WriteTxError::Domain(conflict()));
        }
        let tool_id = match base {
            ToolExpected::Absent => ToolId::new(),
            ToolExpected::Existing { tool_id, .. } => tool_id,
        };
        if outcome != Outcome::Unchanged {
            let now = tx.now_ms();
            let expiry = now.saturating_add(STAGE_TTL_MS);
            let id = tool_id.to_string();
            let change = CatalogWrite::Revision {
                new_tool: outcome == Outcome::Created,
                definition_bytes: self.definition_json.len(),
            };
            tx.write_catalog(change, |tx| {
                let conn = tx.conn();
                if outcome == Outcome::Created {
                    conn.prepare_cached(
                        "INSERT INTO tools(tool_id, slug, kind, created_by, last_version,
                                           created_at_ms, updated_at_ms)
                         VALUES (?1, ?2, ?3, ?4, 1, ?5, ?5)",
                    )?.execute(params![id, self.slug, scalar_text(self.kind)?, caller.to_string(), now])?;
                } else {
                    conn.prepare_cached(
                        "UPDATE tools SET last_version = ?2, updated_at_ms = ?3 WHERE tool_id = ?1",
                    )?.execute(params![id, version.get(), now])?;
                }
                conn.prepare_cached(
                    "INSERT INTO tool_revisions(tool_id, version, definition_digest, input_schema_sha256,
                                                account_id, created_at_ms, stage_expires_at_ms, definition_json,
                                                upstream_id, contract_digest)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                )?.execute(params![
                    id, version.get(), self.digest, self.schema_digest,
                    self.pins.account().map(|pin| pin.account_id.to_string()),
                    now, expiry, self.definition_json,
                    self.upstream().map(|(id, _)| id.to_string()),
                    self.upstream().map(|(_, digest)| digest),
                ])?;
                Ok(())
            })?;
        }
        Ok(ToolPutResponse {
            outcome,
            slug: self.slug.clone(),
            tool_id,
            tool_version: version,
            definition_digest: self.digest.clone(),
            pins: self.pins.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use efferian_protocol::{DiscoveredUpstreamTool, TokenId};
    use http::{HeaderMap, HeaderValue, Method, header::AUTHORIZATION};
    use serde_json::json;

    use super::*;
    use crate::{
        config::Config,
        test_support::{TestHub, TestResult},
        vault::auth::{ParsedBearer, authenticate_api},
    };

    #[tokio::test]
    async fn refresh_target_proof_allows_discovery_only_and_rejects_registration_drift()
    -> TestResult {
        let hub = TestHub::start("refresh-proof", Config::default(), 1_000).await?;
        let (status, response) = hub
            .request_admin(
                Method::PUT,
                "/v1/upstreams/ci",
                Some(json!({
                    "expected": {"kind": "absent"},
                    "registration_mode": "streamable_http",
                    "url": "https://provider.invalid/mcp",
                    "context_approved": false,
                })),
            )
            .await?;
        assert_eq!(status, StatusCode::CREATED, "{response}");
        let upstream_id: UpstreamId =
            serde_json::from_value(response["upstream"]["upstream_id"].clone())?;

        let jobs = DiscoveredUpstreamTool {
            name: "jobs".into(),
            description: Some("List jobs".into()),
            input_schema: json!({"type": "object"}),
            output_schema: None,
            annotations: None,
        };
        let other = DiscoveredUpstreamTool {
            name: "other".into(),
            description: None,
            input_schema: json!({"type": "object"}),
            output_schema: None,
            annotations: None,
        };
        async fn install(hub: &TestHub, tools: &[DiscoveredUpstreamTool]) -> TestResult {
            let raw = String::from_utf8(canonical_json_bytes(&json!(tools))?)?;
            hub.state
                .storage
                .execute_work(raw.len(), move |tx| {
                    tx.conn().execute(
                        "UPDATE upstreams SET discovered_at_ms = ?1,
                         discovery_revision = discovery_revision + 1,
                         discovered_tools_json = ?2 WHERE slug = 'ci'",
                        params![tx.now_ms(), raw],
                    )?;
                    tx.reload_catalog_usage()?;
                    Ok::<_, WriteTxError<Infallible>>(())
                })
                .await?;
            Ok(())
        }
        install(&hub, std::slice::from_ref(&jobs)).await?;

        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", hub.admin_token))?,
        );
        let bearer = ParsedBearer::<TokenId>::from_headers(&headers)?;
        let vault = Arc::clone(&hub.state.vault);
        let credential = hub
            .state
            .storage
            .read_snapshot(move |conn| authenticate_api(&vault, conn, bearer, 1_000))
            .await?
            .credential;

        let candidate: ToolCandidate = serde_json::from_value(json!({
            "kind": "upstream",
            "contract_digest": jobs.contract_digest()?,
            "definition": {
                "spec": {
                    "kind": "upstream_ref",
                    "upstream_id": upstream_id,
                    "upstream_tool_name": "jobs",
                    "account_mode": "none",
                    "runtime_ms": 1_000,
                }
            }
        }))?;
        let held = HeldCandidate {
            value: candidate,
            _permit: CandidateCompilePermit::new(
                hub.state.schemas.acquire_candidate_compile_slot().await?,
                hub.state.schemas.try_reserve_candidate_pending()?,
            ),
        };
        let (prepared, initial_proof, _) =
            prepare_tool(&hub.state, &credential, "ci_jobs".into(), held, false).await?;

        // 1. Discovery-only refresh keeping the selected method's contract digest succeeds
        //    and advances the discovery_revision proof.
        install(&hub, &[jobs.clone(), other.clone()]).await?;
        let refreshed =
            refresh_target_proof(&hub.state, &credential, initial_proof.clone(), &prepared).await?;
        match (&initial_proof, &refreshed) {
            (TargetProof::Upstream(before), TargetProof::Upstream(after)) => {
                assert_ne!(before, after);
            }
            _ => return Err("expected TargetProof::Upstream".into()),
        }

        // 2. Config/approval drift alongside a discovery bump MUST fail closed with 409.
        let (status, resp) = hub
            .request_admin(
                Method::PUT,
                "/v1/upstreams/ci",
                Some(json!({
                    "expected": {"kind": "existing", "upstream_id": upstream_id, "config_version": 1},
                    "registration_mode": "streamable_http",
                    "url": "https://provider.invalid/mcp",
                    "context_approved": true,
                })),
            )
            .await?;
        assert_eq!(status, StatusCode::OK, "{resp}");
        install(&hub, &[jobs.clone(), other]).await?;
        let err = refresh_target_proof(&hub.state, &credential, refreshed, &prepared)
            .await
            .err()
            .ok_or("expected 409 on registration drift")?;
        let response = axum::response::IntoResponse::into_response(err);
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024).await?;
        let problem: serde_json::Value = serde_json::from_slice(&body)?;
        assert_eq!(problem["code"], error_codes::REVISION_CONFLICT);

        // 3. plan_tool keeps 400 authored validation ahead of 500 existing-row
        //    corruption, and 500 upstream catalog corruption ahead of 409
        //    missing account.
        let stage_candidate = json!({
            "kind": "upstream",
            "contract_digest": jobs.contract_digest()?,
            "definition": {
                "spec": {
                    "kind": "upstream_ref",
                    "upstream_id": upstream_id,
                    "upstream_tool_name": "jobs",
                    "account_mode": "none",
                    "runtime_ms": 1_000,
                }
            }
        });
        let (status, planned_tool) = hub
            .request_admin(
                Method::POST,
                "/v1/tools/ci_jobs/plan",
                Some(json!({
                    "candidate": stage_candidate,
                })),
            )
            .await?;
        assert_eq!(status, StatusCode::OK, "{planned_tool}");
        let (status, created_tool) = hub
            .request_admin(
                Method::PUT,
                "/v1/tools/ci_jobs",
                Some(json!({
                    "expected": {"kind": "absent"},
                    "candidate": stage_candidate,
                    "pins": planned_tool["pins"],
                    "proposed_version": planned_tool["proposed_version"],
                })),
            )
            .await?;
        assert_eq!(status, StatusCode::CREATED, "{created_tool}");
        hub.write(|conn| {
            conn.execute(
                "UPDATE upstreams SET discovered_tools_json = '{corrupt' WHERE slug = 'ci'",
                [],
            )?;
            conn.execute_batch(
                "PRAGMA ignore_check_constraints = ON;
                 UPDATE tools SET kind = 'corrupt' WHERE slug = 'ci_jobs';
                 PRAGMA ignore_check_constraints = OFF;",
            )?;
            Ok(())
        })
        .await?;
        let missing_account = AccountId::new();
        // Invalid authored runtime_ms=0 must still fail with 400 before 500.
        let (status, problem) = hub
            .request_admin(
                Method::POST,
                "/v1/tools/ci_jobs/plan",
                Some(json!({
                    "candidate": {
                        "kind": "upstream",
                        "contract_digest": jobs.contract_digest()?,
                        "account": {"account_id": missing_account, "kind": "http_auth", "secret_version": 1},
                        "definition": {
                            "spec": {
                                "kind": "upstream_ref",
                                "upstream_id": upstream_id,
                                "upstream_tool_name": "jobs",
                                "account_mode": "shared_account",
                                "shared_account_id": missing_account,
                                "runtime_ms": 0,
                            }
                        }
                    }
                })),
            )
            .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
        assert_eq!(problem["code"], error_codes::INVALID_INPUT);

        // Valid authored input with missing account (409) + corrupt discovery
        // catalog (500) must fail closed with 500 ahead of 409.
        let (status, problem) = hub
            .request_admin(
                Method::POST,
                "/v1/tools/other_ci_jobs/plan",
                Some(json!({
                    "candidate": {
                        "kind": "upstream",
                        "contract_digest": jobs.contract_digest()?,
                        "account": {"account_id": missing_account, "kind": "http_auth", "secret_version": 1},
                        "definition": {
                            "spec": {
                                "kind": "upstream_ref",
                                "upstream_id": upstream_id,
                                "upstream_tool_name": "jobs",
                                "account_mode": "shared_account",
                                "shared_account_id": missing_account,
                                "runtime_ms": 1_000,
                            }
                        }
                    }
                })),
            )
            .await?;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{problem}");
        assert_eq!(problem["code"], error_codes::INTERNAL_ERROR);

        // Restoring the upstream catalog while leaving `tools.kind` corrupt for
        // `ci_jobs` must STILL report 500 ahead of the missing-account 409.
        install(&hub, std::slice::from_ref(&jobs)).await?;
        let (status, problem) = hub
            .request_admin(
                Method::POST,
                "/v1/tools/ci_jobs/plan",
                Some(json!({
                    "candidate": {
                        "kind": "upstream",
                        "contract_digest": jobs.contract_digest()?,
                        "account": {"account_id": missing_account, "kind": "http_auth", "secret_version": 1},
                        "definition": {
                            "spec": {
                                "kind": "upstream_ref",
                                "upstream_id": upstream_id,
                                "upstream_tool_name": "jobs",
                                "account_mode": "shared_account",
                                "shared_account_id": missing_account,
                                "runtime_ms": 1_000,
                            }
                        }
                    }
                })),
            )
            .await?;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{problem}");
        assert_eq!(problem["code"], error_codes::INTERNAL_ERROR);

        // Managed plan/put with a missing node (409) + corrupt Vault secret blob
        // (500) must also fail closed with 500 ahead of 409.
        let (status, acc) = hub
            .request_admin(
                Method::PUT,
                "/v1/accounts/bad_kv?visibility=shared",
                Some(json!({
                    "expected": {"kind": "absent"},
                    "target": {"kind": "managed"},
                    "secret": {"kind": "secret_kv", "entries": {"token": "secret-val"}},
                })),
            )
            .await?;
        assert_eq!(status, StatusCode::CREATED, "{acc}");
        let acc_id = acc["account"]["account_id"].as_str().ok_or("account_id")?;
        hub.write(|conn| {
            conn.execute(
                "UPDATE accounts SET sealed_secret_blob = X'000102' WHERE slug = 'bad_kv'",
                [],
            )?;
            Ok(())
        })
        .await?;
        let (status, problem) = hub
            .request_admin(
                Method::POST,
                "/v1/tools/managed_corrupt_acc/plan",
                Some(json!({
                    "candidate": {
                        "kind": "managed",
                        "account": {"account_id": acc_id, "kind": "secret_kv", "secret_version": 1},
                        "example": {},
                        "definition": {
                            "description": "Echo with secret",
                            "input_schema": {"type": "object", "additionalProperties": false},
                            "spec": {
                                "kind": "command",
                                "io": "text",
                                "program": "/bin/echo",
                                "args": [],
                                "cwd": "/work",
                                "env": {"TOKEN": {"kind": "secret", "key": "token"}},
                                "account_id": acc_id,
                                "target_selector": {"kind": "fixed", "node_ids": [NodeId::new()]},
                                "runtime_ms": 1_000,
                                "max_output_bytes": 1024,
                            }
                        }
                    }
                })),
            )
            .await?;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{problem}");
        assert_eq!(problem["code"], error_codes::INTERNAL_ERROR);

        hub.shutdown().await;
        Ok(())
    }
}
