//! An explicit test selects one immutable revision and one registered Node.
//! Only the writer can turn a prepared frame into a dispatch after commit.

use std::{num::NonZeroU64, sync::Arc};

use efferian_protocol::{
    AccountPin, DEFAULT_REQUEST_ID_MAX_AGE_MS, DEFAULT_REQUEST_ID_MAX_FUTURE_SKEW_MS, ExecutionId,
    InvokeKind, MAX_TOOL_DEFINITION_BYTES, MAX_WAIT_MS, ManagedAccount, NodeId,
    PreparedArgumentsDigest, RequestDigestMetadata, RequestKey, Target, TargetSelector, TokenId,
    ToolDefinition, ToolId, ToolKind, ToolSpec, ToolTestRequest, ValidationError,
    error_codes as code, is_sha256_hex, sha256_hex,
};
use http::StatusCode;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::watch;

use crate::{
    catalog::{self, SchemaCache, TestPreparePermit},
    http::{
        ApiError, ApiResult, AppState, TestRawJson, decode_raw_api_json, refresh_admin,
        refresh_admin_tx,
    },
    node_bridge::{ExecuteFrame, NodeDispatcher, ReadyNode},
    storage::{
        Invocation, InvokeOutcome, InvokeWriteError, NewExecutionWrite, StorageClock, WriteTx,
        WriteTxError, id, lookup_invocation_replay, opt_id, scalar,
    },
    vault::auth::VerifiedCredential,
};

type Credential = VerifiedCredential<TokenId>;

struct CommitContext {
    clock: Arc<dyn StorageClock>,
    bridge: Arc<dyn NodeDispatcher>,
    shutdown: watch::Receiver<bool>,
    max_runtime_ms: u64,
    max_node_concurrent_executions: usize,
}

/// Inputs retained through admission. The compiler, unsealed account and raw
/// arguments stay out of the work queue.
struct Test {
    key: RequestKey,
    slug: String,
    tool_id: ToolId,
    version: NonZeroU64,
    definition_digest: String,
    node: NodeId,
    account: Option<AccountPin>,
    binding_ref: Option<String>,
    arguments: PreparedArgumentsDigest,
}

struct Prepared {
    execution_id: ExecutionId,
    epoch: u64,
    runtime_ms: u64,
    kind: ToolKind,
    schema_digest: String,
    frame: ExecuteFrame,
}

enum Snapshot {
    Replay(InvokeOutcome),
    Prepare(ApiResult<Preflight>),
}

struct Preflight {
    revision: Revision,
    sealed_account: ApiResult<Option<Vec<u8>>>,
    node_epoch: ApiResult<u64>,
}

/// Owns decoded `/test` inputs alongside the `TestPreparePermit` so Rust's
/// top-to-bottom struct field drop order always frees large values before
/// releasing the permit — including on `.await` cancellation and dropped
/// closures.
struct HeldWork<T> {
    value: T,
    _permit: TestPreparePermit,
}

pub(crate) async fn admit(
    state: &AppState,
    credential: &Credential,
    slug: String,
    raw: TestRawJson,
) -> ApiResult<(InvokeOutcome, u32)> {
    if !state.is_accepting() {
        return Err(ApiError::admission_closed());
    }
    // Wait for an active `/test` preparation slot while holding the pre-body
    // pending slot alongside the compact raw bytes (`<= 256 KiB`), waking
    // immediately on shutdown so queued callers do not burn HTTP drain time
    // and cancellation scrubs `bytes` strictly before releasing `_pending`.
    let mut shutdown = state.shutdown_receiver();
    let active_slot = tokio::select! {
        biased;
        _ = shutdown.wait_for(|stopped| *stopped) => return Err(ApiError::admission_closed()),
        slot = state.schemas.acquire_test_prepare_slot() => slot?,
    };
    let body_bytes = raw.len();
    let (bytes, pending) = raw.into_parts();
    let held_raw = HeldWork {
        value: bytes,
        _permit: TestPreparePermit::new(active_slot, pending),
    };
    let expected_hub_id = *state.storage.hub_id();
    let expected_history_id = *state.storage.history_id();
    let decode_and_prepare = move || {
        let held_raw = held_raw;
        let HeldWork {
            value: bytes,
            _permit: prep_permit,
        } = held_raw;
        let request: ToolTestRequest = decode_raw_api_json(bytes)?;
        if request.hub_id != expected_hub_id {
            return Err(ApiError::conflict(code::HUB_IDENTITY_MISMATCH));
        }
        if request.history_id != expected_history_id {
            return Err(ApiError::conflict(code::HISTORY_CHANGED));
        }
        if request.wait_ms.is_some_and(|ms| ms > MAX_WAIT_MS) {
            return Err(ApiError::bad_input()
                .with_extension("path", "/wait_ms".into())
                .with_validation_error(ValidationError::InvalidField("wait_ms")));
        }
        if !is_sha256_hex(&request.definition_digest) {
            return Err(ApiError::bad_input()
                .with_extension("path", "/definition_digest".into())
                .with_validation_error(ValidationError::InvalidField("definition_digest")));
        }
        let wait_ms = request.wait_ms.unwrap_or_default();
        let key = request.request_key();
        let binding_ref = request
            .account
            .map(|pin| serde_json::to_string(&(pin.kind, pin.account_id, pin.secret_version)))
            .transpose()
            .map_err(|_| ApiError::internal())?;
        let held = HeldWork {
            value: Value::Object(request.arguments),
            _permit: prep_permit,
        };
        let prepared_arguments = held
            .value
            .as_object()
            .ok_or_else(ApiError::internal)
            .and_then(|map| PreparedArgumentsDigest::new(map).map_err(|_| invalid_arguments()))?;
        let test = Test {
            key,
            slug,
            tool_id: request.tool_id,
            version: request.tool_version,
            definition_digest: request.definition_digest,
            node: request.node_id,
            account: request.account,
            binding_ref,
            arguments: prepared_arguments,
        };
        Ok::<_, ApiError>((test, held, wait_ms))
    };
    let (test, held, wait_ms) = if body_bytes < crate::http::JSON_OFFLOAD_BYTES {
        decode_and_prepare()?
    } else {
        state.run_cpu(decode_and_prepare).await??
    };

    let arg_bytes = test.arguments.canonical_bytes();

    let clock = Arc::clone(&state.clock);
    let proof = credential.clone();
    let (test, snapshot) = match state
        .storage
        .read_snapshot(move |conn| {
            let now = clock.wall_now_ms();
            let caller = refresh_admin(conn, &proof, now)?.caller.principal_id;
            if test.key.caller_principal_id != caller {
                return Err(ApiError::forbidden());
            }
            let snapshot = match test.replay(conn)? {
                Some(original) => Snapshot::Replay(original),
                None => Snapshot::Prepare(test.read_preflight(conn, now)),
            };
            Ok::<_, ApiError>((test, snapshot))
        })
        .await
    {
        Ok(pair) => pair,
        Err(error) => {
            state.drop_cpu(held, arg_bytes).await;
            return Err(error);
        }
    };

    let preflight = match snapshot {
        Snapshot::Replay(original) => {
            state.drop_cpu(held, arg_bytes).await;
            return Ok((original, wait_ms));
        }
        Snapshot::Prepare(result) => result,
    };
    let (test, decision) = match preflight {
        Ok(preflight) => {
            let result = test.prepare_async(state, preflight, held, arg_bytes).await;
            (test, result)
        }
        Err(error) => {
            state.drop_cpu(held, arg_bytes).await;
            (test, Err(error))
        }
    };

    let prepared = match decision {
        Ok(prepared) => prepared,
        Err(error) => {
            // A concurrent acceptance can itself make this preflight fail,
            // for example if its Node goes offline just after the first read.
            let proof = credential.clone();
            let clock = state.clock.clone();
            return state
                .storage
                .read_snapshot(move |conn| {
                    test.authorize(conn, &proof, clock.wall_now_ms())?;
                    test.replay(conn)?.ok_or(error)
                })
                .await
                .map(|outcome| (outcome, wait_ms));
        }
    };
    let bytes = prepared.frame.len()
        + test.slug.capacity()
        + test.definition_digest.capacity()
        + prepared.schema_digest.capacity()
        + test.binding_ref.as_ref().map_or(0, String::capacity)
        + credential.verifier().len();
    let ctx = CommitContext {
        clock: Arc::clone(&state.clock),
        bridge: Arc::clone(&state.bridge),
        shutdown: state.shutdown_receiver(),
        max_runtime_ms: state.config.max_runtime_ms,
        max_node_concurrent_executions: state.config.max_node_concurrent_executions,
    };
    let proof = credential.clone();
    let commit = move |tx: &mut WriteTx<'_>| test.commit(tx, &ctx, proof, prepared);
    let outcome = state
        .storage
        .execute_work(size_of_val(&commit) + bytes, commit)
        .await?;
    Ok((outcome, wait_ms))
}

impl Test {
    fn authorize(&self, conn: &Connection, credential: &Credential, now: i64) -> ApiResult<()> {
        let context = refresh_admin(conn, credential, now)?;
        if self.key.caller_principal_id != context.caller.principal_id {
            return Err(ApiError::forbidden());
        }
        Ok(())
    }

    fn authorize_tx(
        &self,
        tx: &mut WriteTx<'_>,
        credential: &Credential,
    ) -> Result<(), WriteTxError<ApiError>> {
        let context = refresh_admin_tx(tx, credential)?;
        if self.key.caller_principal_id != context.caller.principal_id {
            return Err(WriteTxError::Domain(ApiError::forbidden()));
        }
        Ok(())
    }

    fn replay(&self, conn: &Connection) -> ApiResult<Option<InvokeOutcome>> {
        match self.replay_tx(conn) {
            Ok(outcome) => Ok(outcome),
            Err(WriteTxError::Domain(error)) => Err(error),
            Err(WriteTxError::Sqlite(error)) => Err(error.into()),
            Err(_) => Err(ApiError::internal()),
        }
    }

    fn replay_tx(
        &self,
        conn: &Connection,
    ) -> Result<Option<InvokeOutcome>, WriteTxError<ApiError>> {
        let Some(recorded) = lookup_invocation_replay(conn, self.key)? else {
            return Ok(None);
        };
        let digest = self
            .arguments
            .finish(&RequestDigestMetadata {
                invoke_kind: InvokeKind::ToolTest,
                profile_id: None,
                edition_id: None,
                public_name: &self.slug,
                tool_id: self.tool_id,
                tool_version: self.version,
                target: Target::Node { node_id: self.node },
                binding_ref: self.binding_ref.as_deref(),
            })
            .map_err(|_| WriteTxError::Domain(invalid_arguments()))?;
        if recorded.request_digest != digest
            || recorded.tool_id != self.tool_id
            || recorded.tool_version != self.version
            || recorded.definition_digest != self.definition_digest
        {
            return Err(WriteTxError::Domain(ApiError::conflict(
                code::REQUEST_ID_CONFLICT,
            )));
        }
        Ok(Some(InvokeOutcome {
            execution_id: recorded.execution_id,
            snapshot: recorded.snapshot,
            replayed: true,
            waiter: None,
        }))
    }

    fn check_freshness(&self, now: i64) -> ApiResult<()> {
        self.key
            .request_id
            .validate_freshness(
                now,
                DEFAULT_REQUEST_ID_MAX_AGE_MS,
                DEFAULT_REQUEST_ID_MAX_FUTURE_SKEW_MS,
            )
            .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, code::REQUEST_ID_EXPIRED))
    }

    fn node_epoch(&self, conn: &Connection) -> ApiResult<u64> {
        match self.node_epoch_tx(conn) {
            Ok(epoch) => Ok(epoch),
            Err(WriteTxError::Domain(error)) => Err(error),
            Err(WriteTxError::Sqlite(error)) => Err(error.into()),
            Err(_) => Err(ApiError::internal()),
        }
    }

    fn node_epoch_tx(&self, conn: &Connection) -> Result<u64, WriteTxError<ApiError>> {
        conn.prepare_cached(
            "SELECT session_epoch FROM nodes WHERE node_id = ?1 AND history_id = ?2
            AND revoked_at_ms IS NULL",
        )?
        .query_row(
            params![
                self.node.to_string(),
                self.key.origin_history_id.to_string()
            ],
            |row| row.get(0),
        )
        .optional()?
        .ok_or_else(|| WriteTxError::Domain(revision_conflict()))
    }

    fn check_ready_for(
        node: NodeId,
        epoch: u64,
        bridge: &dyn NodeDispatcher,
        shutdown: &watch::Receiver<bool>,
    ) -> ApiResult<ReadyNode> {
        if *shutdown.borrow() {
            return Err(ApiError::admission_closed());
        }
        bridge
            .ready_node(node)
            .filter(|ready| ready.epoch == epoch && epoch > 0)
            .ok_or_else(|| {
                if *shutdown.borrow() {
                    ApiError::admission_closed()
                } else {
                    node_offline()
                }
            })
    }

    fn ready_tx(
        &self,
        conn: &Connection,
        ctx: &CommitContext,
    ) -> Result<ReadyNode, WriteTxError<ApiError>> {
        let epoch = self.node_epoch_tx(conn)?;
        Self::check_ready_for(self.node, epoch, ctx.bridge.as_ref(), &ctx.shutdown)
            .map_err(WriteTxError::Domain)
    }

    fn read_preflight(&self, conn: &Connection, now: i64) -> ApiResult<Preflight> {
        self.check_freshness(now)?;
        let revision = self.revision(conn, true)?;
        let sealed_account = self
            .account
            .as_ref()
            .map(|pin| catalog::read_sealed_account(conn, pin))
            .transpose();
        let node_epoch = self.node_epoch(conn);
        Ok(Preflight {
            revision,
            sealed_account,
            node_epoch,
        })
    }

    async fn prepare_async(
        &self,
        state: &AppState,
        preflight: Preflight,
        held: HeldWork<Value>,
        arg_bytes: usize,
    ) -> ApiResult<Prepared> {
        let Preflight {
            revision,
            sealed_account,
            node_epoch,
        } = preflight;
        let Some(raw) = revision.body else {
            state.drop_cpu(held, arg_bytes).await;
            return Err(ApiError::internal());
        };
        if raw.len() > MAX_TOOL_DEFINITION_BYTES {
            state.drop_cpu(held, arg_bytes).await;
            return Err(revision_conflict());
        }
        let policy = state.config.egress_policy();
        let maximum = state.config.max_runtime_ms;

        // Warm hits skip synchronous SHA-256 on Tokio workers and verify the
        // revision digest inside the single `run_cpu` closure below; cold
        // misses verify large revision digests off Tokio before invoking the
        // dedicated compiler thread.
        let (validator, raw, digest_verified) = match state.schemas.get(
            self.tool_id,
            self.version,
            &self.definition_digest,
            &revision.schema_digest,
        ) {
            Some(validator) => (validator, raw, false),
            None => {
                let raw = if raw.len() < crate::vault::CRYPTO_OFFLOAD_BYTES {
                    if sha256_hex(raw.as_bytes()) != self.definition_digest {
                        state.drop_cpu(held, arg_bytes).await;
                        return Err(revision_conflict());
                    }
                    raw
                } else {
                    let expected_digest = self.definition_digest.clone();
                    match state
                        .run_cpu(move || {
                            if sha256_hex(raw.as_bytes()) != expected_digest {
                                return Err(revision_conflict());
                            }
                            Ok::<_, ApiError>(raw)
                        })
                        .await
                    {
                        Ok(Ok(raw)) => raw,
                        Ok(Err(error)) | Err(error) => {
                            state.drop_cpu(held, arg_bytes).await;
                            return Err(error);
                        }
                    }
                };
                match state
                    .schemas
                    .compile_revision(catalog::RevisionCompileRequest {
                        tool_id: self.tool_id,
                        version: self.version,
                        definition_digest: self.definition_digest.clone(),
                        schema_digest: revision.schema_digest.clone(),
                        raw,
                        expected_kind: revision.kind,
                        expected_account: self.account.map(|pin| pin.account_id),
                        expected_node: self.node,
                        max_runtime_ms: maximum,
                        policy: policy.clone(),
                    })
                    .await
                {
                    Ok((validator, raw)) => (validator, raw, true),
                    Err(error) => {
                        state.drop_cpu(held, arg_bytes).await;
                        return Err(error);
                    }
                }
            }
        };

        // Capture only the narrow handles needed inside the worker closure so
        // `SchemaCache`'s validator threads never retain an `Arc<SchemaCache>`
        // (which could otherwise self-join on shutdown if dropped last there).
        // Keep `arguments`, `validator`, `raw`, and `TestPreparePermit` inside
        // one `HeldWork` owner so `arguments` always drops before the slot is
        // released — even when `work` is dropped without running.
        let vault = std::sync::Arc::clone(&state.vault);
        let bridge = std::sync::Arc::clone(&state.bridge);
        let shutdown = state.shutdown_receiver();
        let key = self.key;
        let account_pin = self.account;
        let node = self.node;
        let revision_kind = revision.kind;
        let schema_digest = revision.schema_digest;
        let expected_digest = (!digest_verified).then(|| self.definition_digest.clone());
        let use_regex_pool = validator.has_patterns();
        let HeldWork {
            value: arguments,
            _permit,
        } = held;
        let inputs = HeldWork {
            value: (arguments, validator, raw),
            _permit,
        };
        let work = move || {
            let inputs = inputs;
            let (arguments, validator, raw) = &inputs.value;
            #[derive(Deserialize)]
            struct SpecOnly {
                spec: ToolSpec,
            }

            // Cryptographic match on canonical bytes plus a validated cache
            // entry prove the immutable revision's source invariants and schema
            // digest already passed full validation under this Hub's policy.
            if let Some(expected_digest) = expected_digest
                && sha256_hex(raw.as_bytes()) != expected_digest
            {
                return Err(revision_conflict());
            }
            let SpecOnly { spec } = serde_json::from_str(raw).map_err(|_| ApiError::internal())?;
            if spec.kind() != revision_kind
                || spec.account_id() != account_pin.map(|pin| pin.account_id)
                || !matches!(spec.target_selector(), Some(TargetSelector::Fixed { node_ids }) if node_ids.contains(&node))
            {
                return Err(revision_conflict());
            }
            SchemaCache::validate_with(validator, arguments)?;
            let definition = ToolDefinition {
                description: None,
                input_schema: None,
                annotations: None,
                spec,
            };
            let arguments = arguments.as_object().ok_or_else(ApiError::internal)?;
            let secret = account_pin
                .as_ref()
                .zip(sealed_account?)
                .map(|(pin, sealed)| {
                    catalog::decrypt_account(
                        &vault,
                        efferian_protocol::AccountTarget::Managed,
                        pin,
                        &sealed,
                    )
                })
                .transpose()?;
            let account = account_pin
                .zip(secret.as_ref())
                .map(|(pin, payload)| ManagedAccount {
                    account_id: pin.account_id,
                    upstream_id: None,
                    payload,
                });
            let execution_id = ExecutionId::new();
            let action = definition
                .resolve_managed_validated(execution_id, key, arguments, account, maximum, &policy)
                .map_err(|error| match error {
                    ValidationError::InvalidAccount
                    | ValidationError::MissingSecret
                    | ValidationError::HeaderCollision => revision_conflict(),
                    other => invalid_arguments().with_validation_error(other),
                })?;
            let epoch = Self::check_ready_for(node, node_epoch?, bridge.as_ref(), &shutdown)?.epoch;
            let frame = ExecuteFrame::new(node, epoch, action).map_err(|_| {
                invalid_arguments().with_validation_error(ValidationError::ActionLimit)
            })?;
            Ok(Prepared {
                execution_id,
                epoch,
                runtime_ms: definition.spec.runtime_ms(),
                kind: definition.kind(),
                schema_digest,
                frame,
            })
        };
        if use_regex_pool {
            match state.schemas.run_regex_work(work).await {
                Ok(result) => result,
                Err((error, rejected)) => {
                    if let Some(rejected) = rejected {
                        // Always offload on regex enqueue rejection: `rejected`
                        // owns both `arguments` and `Arc<CompiledSchema>`.
                        state
                            .drop_cpu(rejected, crate::http::JSON_OFFLOAD_BYTES)
                            .await;
                    }
                    Err(error)
                }
            }
        } else {
            state.run_cpu(work).await?
        }
    }

    /// The catalog never rewrites a revision. The writer confirms the exact
    /// digest and dependencies without loading code or compiling schemas.
    fn revision(&self, conn: &Connection, load_body: bool) -> ApiResult<Revision> {
        match self.revision_tx(conn, load_body) {
            Ok(revision) => Ok(revision),
            Err(WriteTxError::Domain(error)) => Err(error),
            Err(WriteTxError::Sqlite(error)) => Err(error.into()),
            Err(_) => Err(ApiError::internal()),
        }
    }

    fn revision_tx(
        &self,
        conn: &Connection,
        load_body: bool,
    ) -> Result<Revision, WriteTxError<ApiError>> {
        let version = i64::try_from(self.version.get())
            .map_err(|_| WriteTxError::Domain(ApiError::bad_input()))?;
        conn.prepare_cached(
            "SELECT t.tool_id, t.kind, t.disabled_at_ms IS NOT NULL OR t.deleted_at_ms IS NOT NULL,
                    r.definition_digest, r.input_schema_sha256, r.account_id, r.upstream_id IS NOT NULL,
                    CASE WHEN ?3 THEN r.definition_json END
             FROM tools t LEFT JOIN tool_revisions r
               ON t.tool_id = r.tool_id AND r.version = ?2 AND r.version <= t.last_version
             WHERE t.slug = ?1"
        )?.query_row(params![self.slug, version, load_body], |row| {
            if id::<ToolId>(row, 0)? != self.tool_id || row.get::<_, bool>(2)? {
                return Ok(Err(revision_conflict()));
            }
            let Some(digest) = row.get::<_,Option<String>>(3)? else {
                return Ok(Err(ApiError::not_found()));
            };
            let kind: ToolKind = scalar(row, 1)?;
            if digest != self.definition_digest || kind == ToolKind::UpstreamRef
                || opt_id(row, 5)? != self.account.map(|pin| pin.account_id)
                || row.get::<_,bool>(6)?
            {
                return Ok(Err(revision_conflict()));
            }
            Ok(Ok(Revision {
                kind,
                schema_digest: row.get(4)?,
                body: row.get(7)?,
            }))
        }).optional()?.ok_or_else(|| WriteTxError::Domain(ApiError::not_found()))?
        .map_err(WriteTxError::Domain)
    }

    fn commit(
        self,
        tx: &mut WriteTx<'_>,
        ctx: &CommitContext,
        credential: Credential,
        prepared: Prepared,
    ) -> Result<InvokeOutcome, WriteTxError<ApiError>> {
        self.authorize_tx(tx, &credential)?;
        if let Some(mut original) = self.replay_tx(tx.conn())? {
            if !original.snapshot.state.is_terminal() {
                original.waiter = tx.waiter(original.execution_id);
            }
            return Ok(original);
        }
        let revision = self.revision_tx(tx.conn(), false)?;
        if revision.schema_digest != prepared.schema_digest
            || revision.kind != prepared.kind
            || prepared.runtime_ms > ctx.max_runtime_ms
        {
            return Err(WriteTxError::Domain(revision_conflict()));
        }
        if let Some(pin) = &self.account {
            catalog::check_account_tx(tx.conn(), pin)?;
        }
        let ready = self.ready_tx(tx.conn(), ctx)?;
        if ready.epoch != prepared.epoch {
            return Err(WriteTxError::Domain(node_offline()));
        }
        let active: usize = tx
            .conn()
            .prepare_cached(
                "SELECT count(*) FROM executions
             WHERE node_id = ?1 AND origin_history_id = ?2 AND state IN ('accepted','running')",
            )?
            .query_row(
                params![self.node.to_string(), tx.history_id.to_string()],
                |row| row.get(0),
            )?;
        let limit = ctx
            .max_node_concurrent_executions
            .min(ready.max_concurrent_executions);
        if active >= limit {
            return Err(WriteTxError::Domain(
                ApiError::new(StatusCode::TOO_MANY_REQUESTS, code::NODE_BUSY).retryable(),
            ));
        }
        if *ctx.shutdown.borrow() {
            return Err(WriteTxError::Domain(ApiError::admission_closed()));
        }
        self.check_freshness(ctx.clock.wall_now_ms())
            .map_err(WriteTxError::Domain)?;
        let deadline_at_ms =
            efferian_protocol::execution_deadline_ms(tx.now_ms(), prepared.runtime_ms);
        let outcome = tx
            .insert_execution(
                self.key.caller_principal_id,
                NewExecutionWrite {
                    execution_id: prepared.execution_id,
                    invocation: Invocation::ToolTest {
                        key: self.key,
                        tool_id: self.tool_id,
                        tool_version: self.version,
                        public_name: &self.slug,
                        target: Target::Node { node_id: self.node },
                        binding_ref: self.binding_ref.as_deref(),
                    },
                    token: credential.id(),
                    arguments: &self.arguments,
                    node_epoch: Some(ready.epoch),
                    credential: self.account.map(|pin| (pin.account_id, pin.secret_version)),
                    deadline_at_ms,
                },
            )
            .map_err(write_error)?;
        if !outcome.replayed {
            prepared.frame.stage(
                tx,
                Arc::clone(&ctx.bridge),
                ctx.shutdown.clone(),
                credential,
            );
        }
        Ok(outcome)
    }
}

struct Revision {
    kind: ToolKind,
    schema_digest: String,
    body: Option<String>,
}

fn invalid_arguments() -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, code::INVALID_ARGUMENTS)
        .with_extension("path", "/arguments".into())
}

fn revision_conflict() -> ApiError {
    ApiError::conflict(code::REVISION_CONFLICT)
}

fn node_offline() -> ApiError {
    ApiError::new(StatusCode::SERVICE_UNAVAILABLE, code::NODE_OFFLINE).retryable()
}

fn write_error(error: WriteTxError<InvokeWriteError>) -> WriteTxError<ApiError> {
    match error {
        WriteTxError::Domain(error) => WriteTxError::Domain(match error {
            InvokeWriteError::RequestIdConflict => ApiError::conflict(code::REQUEST_ID_CONFLICT),
            InvokeWriteError::TargetUnavailable => node_offline(),
            InvokeWriteError::IntegerOutOfRange => ApiError::bad_input(),
            InvokeWriteError::PrincipalUnavailable => ApiError::forbidden(),
            _ => ApiError::internal(),
        }),
        WriteTxError::Sqlite(error) => WriteTxError::Sqlite(error),
        WriteTxError::InvalidDatabase(reason) => WriteTxError::InvalidDatabase(reason),
        WriteTxError::StoragePressure => WriteTxError::StoragePressure,
        WriteTxError::LastAdmin => WriteTxError::LastAdmin,
    }
}

#[cfg(test)]
pub(crate) mod fixture;
#[cfg(test)]
mod tests;
