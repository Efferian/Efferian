use std::{num::NonZeroU64, sync::Arc};

use efferian_protocol::{
    ManagedAccount, NodeId, Outcome, OutputBudget, PrincipalId, TargetSelector, ToolCandidate,
    ToolExpected, ToolId, ToolKind, ToolPins, ToolPlan, ToolPlanRequest, ToolPutRequest,
    ToolPutResponse, ToolValidationError, canonical_json_bytes, canonical_json_sha256,
    compute_input_schema_sha256, error_codes,
};
use http::StatusCode;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;

use super::{
    Credential, check_account, check_slug, conflict, invalid_input, next_version, open_account,
    schema, targets::Selection,
};
use crate::{
    http::{ApiError, ApiResult, AppState, refresh_admin},
    storage::{CatalogWrite, WriteTx, WriteTxError, id, opt_id, scalar, scalar_text},
};

const STAGE_TTL_MS: i64 = 86_400_000;
const MAX_TAG_RECHECKS: usize = 2;

pub(crate) async fn plan_tool(
    state: &AppState,
    credential: &Credential,
    slug: String,
    request: ToolPlanRequest,
) -> ApiResult<ToolPlan> {
    check_slug(&slug)?;
    let credential = credential.clone();
    let snapshot = state.clone();
    state
        .storage
        .read_snapshot(move |conn| {
            refresh_admin(conn, &credential, snapshot.clock.wall_now_ms())?;
            let (tool, _) = PreparedTool::prepare(conn, &snapshot, slug, request.candidate)?;
            let decision = tool.assess(conn, None)?;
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
        })
        .await
}

/// A stage may retry a stale snapshot proof, never the mutation itself.
pub(crate) async fn put_tool(
    state: &AppState,
    credential: &Credential,
    slug: String,
    request: ToolPutRequest,
) -> ApiResult<ToolPutResponse> {
    check_slug(&slug)?;
    let ToolPutRequest {
        candidate,
        expected,
        pins,
    } = request;
    let snapshot = state.clone();
    let proof = credential.clone();
    let (tool, mut selection) = state
        .storage
        .read_snapshot(move |conn| {
            refresh_admin(conn, &proof, snapshot.clock.wall_now_ms())?;
            PreparedTool::prepare(conn, &snapshot, slug, candidate)
        })
        .await?;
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
    invalid_input(format!("/candidate/definition{}", issue.path))
}

impl PreparedTool {
    fn prepare(
        conn: &Connection,
        state: &AppState,
        slug: String,
        candidate: ToolCandidate,
    ) -> ApiResult<(Self, Selection)> {
        let ToolCandidate {
            mut definition,
            example,
            pinned_node_ids,
            account,
        } = candidate;
        definition
            .validate_source(definition.spec.account_id().is_some())
            .map_err(definition_issue)?;
        let schema = definition
            .input_schema
            .as_ref()
            .ok_or_else(ApiError::internal)?;
        let example = Value::Object(example);
        schema::check_example(schema, &example)?;
        let arguments = example.as_object().ok_or_else(ApiError::internal)?;
        definition.validate_example(arguments).map_err(|issue| {
            ApiError::new(StatusCode::BAD_REQUEST, error_codes::INVALID_ARGUMENTS).with_extension(
                "path",
                format!("/candidate/definition{}", issue.path).into(),
            )
        })?;
        let schema_digest =
            compute_input_schema_sha256(schema).map_err(|_| ApiError::internal())?;
        if definition.spec.account_id() != account.map(|p| p.account_id) {
            return Err(invalid_input("/candidate/account"));
        }

        let selector = definition
            .spec
            .target_selector()
            .ok_or_else(ApiError::internal)?;
        let (node_ids, selection) = Selection::resolve(conn, selector, pinned_node_ids)?;
        definition
            .spec
            .set_target_selector(TargetSelector::Fixed {
                node_ids: node_ids.clone(),
            })
            .map_err(|_| ApiError::internal())?;
        let payload = account
            .as_ref()
            .map(|pin| open_account(conn, &state.vault, pin))
            .transpose()?;
        let managed = account
            .zip(payload.as_ref())
            .map(|(pin, payload)| ManagedAccount {
                account_id: pin.account_id,
                upstream_id: None,
                payload,
            });
        // Recheck the expanded definition and the actual action, including
        // credential bytes, header collisions and installation egress policy.
        definition
            .validate_managed_example(
                arguments,
                managed,
                state.config.max_runtime_ms,
                &state.config.egress_policy(),
            )
            .map_err(definition_issue)?;
        let value = serde_json::to_value(&definition).map_err(|_| ApiError::internal())?;
        let digest = canonical_json_sha256(&value).map_err(|_| ApiError::internal())?;
        let bytes = canonical_json_bytes(&value).map_err(|_| ApiError::internal())?;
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

    /// Planning and writing use the same comparison. A missing last body
    /// leaves its version reserved. Only the current body can be replayed.
    fn assess(&self, conn: &Connection, expected: Option<ToolExpected>) -> ApiResult<Decision> {
        let current = conn
            .prepare_cached(
                "SELECT t.tool_id, t.last_version, t.kind,
                    t.deleted_at_ms IS NULL AND t.disabled_at_ms IS NULL,
                    r.definition_digest, r.input_schema_sha256, r.account_id,
                    r.upstream_id IS NULL,
                    CASE WHEN r.definition_digest = ?2 THEN r.definition_json END
             FROM tools t LEFT JOIN tool_revisions r
               ON r.tool_id = t.tool_id AND r.version = t.last_version
             WHERE t.slug = ?1",
            )?
            .query_row([&self.slug, &self.digest], |row| {
                let tool_id: ToolId = id(row, 0)?;
                let version = NonZeroU64::new(row.get(1)?)
                    .ok_or(rusqlite::Error::IntegralValueOutOfRange(1, 0))?;
                let active = row.get::<_, bool>(3)? && scalar::<ToolKind>(row, 2)? == self.kind;
                let identical = row.get_ref(4)?.as_str_or_null()? == Some(&self.digest)
                    && row.get_ref(5)?.as_str()? == self.schema_digest
                    && opt_id(row, 6)? == self.pins.account.map(|pin| pin.account_id)
                    && row.get::<_, bool>(7)?
                    && row.get_ref(8)?.as_str()? == self.definition_json;
                Ok((tool_id, version, active, identical))
            })
            .optional()?;

        let Some((tool_id, last_version, active, identical)) = current else {
            if matches!(expected, Some(ToolExpected::Existing { .. })) {
                return Err(conflict());
            }
            return Ok(Decision {
                base: ToolExpected::Absent {},
                outcome: Outcome::Created,
                version: NonZeroU64::MIN,
            });
        };
        let base = ToolExpected::Existing {
            tool_id,
            last_version,
        };
        if !active
            || matches!(expected, Some(ToolExpected::Existing { tool_id: id, .. }) if id != tool_id)
        {
            return Err(conflict());
        }
        if identical {
            return Ok(Decision {
                base,
                outcome: Outcome::Unchanged,
                version: last_version,
            });
        }
        if expected.is_some_and(|expected| expected != base) {
            return Err(conflict());
        }
        Ok(Decision {
            base,
            outcome: Outcome::Updated,
            version: next_version(last_version)?,
        })
    }

    fn stage(
        &self,
        tx: &mut WriteTx<'_>,
        caller: PrincipalId,
        expected: ToolExpected,
    ) -> Result<ToolPutResponse, WriteTxError<ApiError>> {
        let Decision {
            base,
            outcome,
            version,
        } = self.assess(tx.conn(), Some(expected))?;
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
