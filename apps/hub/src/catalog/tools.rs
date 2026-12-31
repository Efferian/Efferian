use std::{collections::BTreeSet, num::NonZeroU64, sync::Arc};

use efferian_protocol::{
    AccountId, MAX_FIXED_TARGET_NODES, MAX_TOOL_DEFINITION_BYTES, ManagedAccount, NodeId, Outcome,
    OutputBudget, PrincipalId, TargetSelector, ToolCandidate, ToolExpected, ToolId, ToolKind,
    ToolPins, ToolPlan, ToolPlanRequest, ToolPutRequest, ToolPutResponse, ToolValidationError,
    canonical_json_bytes, compute_input_schema_sha256, error_codes, sha256_hex,
};
use http::StatusCode;
use rusqlite::{Connection, OptionalExtension, params};

use super::{
    Credential, check_account, conflict, decrypt_account, invalid_input, next_version,
    read_sealed_account, schema::CandidateCompilePermit, targets::Selection,
};
use crate::{
    http::{ApiError, ApiResult, AppState, CandidateRawJson, decode_raw_api_json, refresh_admin},
    storage::{CatalogWrite, WriteTx, WriteTxError, id, opt_id, scalar, scalar_text},
};

const STAGE_TTL_MS: i64 = 86_400_000;
const MAX_TAG_RECHECKS: usize = 2;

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
    let (held_req, body_bytes): (HeldCandidate<ToolPlanRequest>, usize) =
        decode_candidate_json(state, raw).await?;
    let held = HeldCandidate {
        value: held_req.value.candidate,
        _permit: held_req._permit,
    };
    let (tool, _, current) = prepare_tool(state, credential, slug, held, body_bytes, true).await?;
    let decision = tool.decide(current, None)?;
    Ok(ToolPlan {
        slug: tool.slug,
        expected: decision.base,
        pins: tool.pins,
        proposed_version: decision.version,
        change: decision.outcome,
        definition_digest: tool.digest,
        runtime_ms: tool.runtime_ms,
        max_output_bytes: tool.max_output_bytes,
        output_budget: tool.output_budget,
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
            },
        _permit,
    } = held_req;
    let held = HeldCandidate {
        value: candidate,
        _permit,
    };
    if let Err(error) = check_node_ids(&pins.node_ids, "/pins/node_ids") {
        state.drop_cpu(held, body_bytes).await;
        return Err(error);
    }
    let (tool, mut selection, _) =
        prepare_tool(state, credential, slug, held, body_bytes, false).await?;
    if tool.pins != pins {
        return Err(conflict());
    }
    let tool = Arc::new(tool);
    for attempt in 0..=MAX_TAG_RECHECKS {
        if attempt != 0 {
            let proof = credential.clone();
            let clock = state.clock.clone();
            let tool = tool.clone();
            selection = state
                .storage
                .read_snapshot(move |conn| {
                    refresh_admin(conn, &proof, clock.wall_now_ms())?;
                    selection.refresh(conn, &tool.pins.node_ids)
                })
                .await?;
        }
        let proof = credential.clone();
        let tool = tool.clone();
        let selected = selection.clone();
        let bytes = tool.work_bytes()
            + selected.work_bytes()
            + size_of::<Credential>()
            + proof.verifier().len()
            + size_of::<ToolExpected>();
        let result = state
            .storage
            .execute_work(bytes, move |tx| -> Result<_, WriteTxError<ApiError>> {
                let ctx = refresh_admin(tx.conn(), &proof, tx.now_ms())?;
                if !selected.current(tx.conn(), &tool.pins.node_ids)? {
                    return Ok(None);
                }
                if let Some(pin) = &tool.pins.account {
                    check_account(tx.conn(), pin)?;
                }
                tool.stage(tx, ctx.caller.principal_id, expected).map(Some)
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
    max_output_bytes: u32,
    output_budget: OutputBudget,
}

fn definition_issue(issue: ToolValidationError) -> ApiError {
    invalid_input(format!("/candidate/definition{}", issue.path)).with_validation_error(issue.error)
}

fn check_node_ids(node_ids: &[NodeId], path: &'static str) -> ApiResult<()> {
    if !(1..=MAX_FIXED_TARGET_NODES).contains(&node_ids.len())
        || node_ids.iter().collect::<BTreeSet<_>>().len() != node_ids.len()
    {
        return Err(invalid_input(path)
            .with_validation_error(efferian_protocol::ValidationError::InvalidField("node_ids")));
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
    no_upstream: bool,
    definition_json: Option<String>,
}

struct ToolSnapshot {
    targets: Option<ApiResult<(Vec<NodeId>, Selection)>>,
    sealed_account: Option<ApiResult<Vec<u8>>>,
    current: Option<CurrentRevision>,
}

async fn prepare_tool(
    state: &AppState,
    credential: &Credential,
    slug: String,
    held: HeldCandidate<ToolCandidate>,
    body_bytes: usize,
    load_current: bool,
) -> ApiResult<(PreparedTool, Selection, Option<CurrentRevision>)> {
    let selector = held.value.definition.spec.target_selector().cloned();
    let pinned_node_ids = held.value.pinned_node_ids.clone();
    let read_account = held
        .value
        .account
        .filter(|pin| held.value.definition.spec.account_id() == Some(pin.account_id))
        .filter(|pin| held.value.definition.spec.expected_account_kind() == Some(pin.kind));
    let clock = state.clock.clone();
    let proof = credential.clone();
    let lookup_slug = slug.clone();
    // Hold the SQLite read connection only for indexed lookups. Schema
    // compilation, Vault decryption and JSON canonicalization run outside.
    let snapshot = match state
        .storage
        .read_snapshot(move |conn| {
            refresh_admin(conn, &proof, clock.wall_now_ms())?;
            let targets = selector
                .filter(|selector| selector.validate().is_ok())
                .map(|selector| Selection::resolve(conn, &selector, pinned_node_ids));
            let sealed_account = read_account
                .as_ref()
                .map(|pin| read_sealed_account(conn, pin));
            let current = if load_current {
                load_current_revision(conn, &lookup_slug, None)?
            } else {
                None
            };
            Ok::<_, ApiError>(ToolSnapshot {
                targets,
                sealed_account,
                current,
            })
        })
        .await
    {
        Ok(snapshot) => snapshot,
        Err(error) => {
            state.drop_cpu(held, body_bytes).await;
            return Err(error);
        }
    };

    // Compile ephemeral candidate schemas, validate examples, and finish
    // preparation inside the bounded CPU offload bulkhead under the dedicated
    // candidate-compile concurrency cap acquired before JSON decoding.
    let vault = std::sync::Arc::clone(&state.vault);
    let max_runtime_ms = state.config.max_runtime_ms;
    let egress_policy = state.config.egress_policy();
    state
        .run_cpu(move || {
            let held = held;
            let _compile_permit = held._permit;
            let (mut candidate, validator) = super::SchemaCache::check_candidate_sync(held.value)?;
            let example = serde_json::Value::Object(std::mem::take(&mut candidate.example));
            let validation = super::SchemaCache::validate_example(&validator, &example);
            drop(validator);
            validation?;
            let serde_json::Value::Object(example_map) = example else {
                return Err(ApiError::internal());
            };
            candidate.example = example_map;
            let (tool, selection) = PreparedTool::finish(
                &vault,
                max_runtime_ms,
                &egress_policy,
                slug,
                candidate,
                snapshot.targets,
                snapshot.sealed_account,
            )?;
            Ok((tool, selection, snapshot.current))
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
                r.upstream_id IS NULL,
                CASE WHEN ?2 IS NULL OR r.definition_digest = ?2 THEN r.definition_json END
         FROM tools t LEFT JOIN tool_revisions r
           ON r.tool_id = t.tool_id AND r.version = t.last_version
         WHERE t.slug = ?1",
    )?
    .query_row(params![slug, matching_digest], |row| {
        Ok(CurrentRevision {
            tool_id: id(row, 0)?,
            last_version: NonZeroU64::new(row.get(1)?)
                .ok_or(rusqlite::Error::IntegralValueOutOfRange(1, 0))?,
            kind: scalar(row, 2)?,
            active: row.get(3)?,
            digest: row.get(4)?,
            schema_digest: row.get(5)?,
            account_id: opt_id(row, 6)?,
            no_upstream: row.get::<_, Option<bool>>(7)?.unwrap_or(false),
            definition_json: row.get(8)?,
        })
    })
    .optional()
}

impl PreparedTool {
    fn finish(
        vault: &crate::vault::Vault,
        max_runtime_ms: u64,
        egress_policy: &efferian_protocol::EgressPolicy,
        slug: String,
        candidate: ToolCandidate,
        targets: Option<ApiResult<(Vec<NodeId>, Selection)>>,
        sealed_account: Option<ApiResult<Vec<u8>>>,
    ) -> ApiResult<(Self, Selection)> {
        let ToolCandidate {
            mut definition,
            example,
            account,
            ..
        } = candidate;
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
                .with_validation_error(efferian_protocol::ValidationError::InvalidAccount));
        }
        if let Some(pin) = account
            && definition.spec.expected_account_kind() != Some(pin.kind)
        {
            return Err(invalid_input("/candidate/definition/spec/account_id")
                .with_validation_error(efferian_protocol::ValidationError::InvalidAccount));
        }

        let (node_ids, selection) = targets.ok_or_else(ApiError::internal)??;
        definition
            .spec
            .set_target_selector(TargetSelector::Fixed {
                node_ids: node_ids.clone(),
            })
            .map_err(|_| ApiError::internal())?;
        let payload = account
            .as_ref()
            .zip(sealed_account)
            .map(|(pin, sealed)| decrypt_account(vault, pin, &sealed?))
            .transpose()?;
        let managed = account
            .zip(payload.as_ref())
            .map(|(pin, payload)| ManagedAccount {
                account_id: pin.account_id,
                upstream_id: None,
                payload,
            });
        // Apply selector, runtime, credential-budget, header-collision and
        // installation egress checks using the budget captured above.
        definition
            .validate_managed_example_after_source(checked, managed, max_runtime_ms, egress_policy)
            .map_err(|issue| match issue.error {
                efferian_protocol::ValidationError::ActionLimit => {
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
                .with_validation_error(efferian_protocol::ValidationError::DefinitionLimit));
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
                pins: ToolPins { node_ids, account },
                runtime_ms: definition.spec.runtime_ms(),
                max_output_bytes: definition
                    .spec
                    .max_output_bytes()
                    .ok_or_else(ApiError::internal)?,
                output_budget: definition
                    .spec
                    .output_budget()
                    .ok_or_else(ApiError::internal)?,
            },
            selection,
        ))
    }

    fn work_bytes(&self) -> usize {
        size_of::<Self>()
            + self.slug.capacity()
            + self.definition_json.capacity()
            + self.digest.capacity()
            + self.schema_digest.capacity()
            + self.pins.node_ids.capacity() * size_of::<NodeId>()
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
                base: ToolExpected::Absent {},
                outcome: Outcome::Created,
                version: NonZeroU64::MIN,
            });
        };
        let active = current.active && current.kind == self.kind;
        let identical = current.digest.as_deref() == Some(self.digest.as_str())
            && current.schema_digest.as_deref() == Some(self.schema_digest.as_str())
            && current.account_id == self.pins.account.map(|pin| pin.account_id)
            && current.no_upstream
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
                Some(ToolExpected::Absent {}) => current.last_version == NonZeroU64::MIN,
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
    ) -> Result<ToolPutResponse, WriteTxError<ApiError>> {
        // Planning and writing use the same comparison. A missing last body
        // leaves its version reserved. Only the current body can be replayed.
        let current = load_current_revision(tx.conn(), &self.slug, Some(&self.digest))?;
        let Decision {
            base,
            outcome,
            version,
        } = self.decide(current, Some(expected))?;
        let tool_id = match base {
            ToolExpected::Absent {} => ToolId::new(),
            ToolExpected::Existing { tool_id, .. } => tool_id,
        };
        if outcome != Outcome::Unchanged {
            let now = tx.now_ms();
            let expiry = now
                .checked_add(STAGE_TTL_MS)
                .ok_or_else(ApiError::internal)?;
            let id = tool_id.to_string();
            let change = CatalogWrite::Revision {
                new_tool: outcome == Outcome::Created,
                definition_bytes: self.definition_json.len(),
            };
            tx.write_catalog(change, |conn| {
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
                                                account_id, created_at_ms, stage_expires_at_ms, definition_json)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                )?.execute(params![
                    id, version.get(), self.digest, self.schema_digest,
                    self.pins.account.map(|pin| pin.account_id.to_string()),
                    now, expiry, self.definition_json,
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
