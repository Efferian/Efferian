//! Immutable HTTP destinations and explicit, conditional discovery snapshots.

use std::{collections::BTreeMap, num::NonZeroU64};

use efferian_protocol::{
    DiscoveredUpstreamTool, EgressPolicy, EgressUrlMode, MAX_API_BODY_BYTES, MAX_DISCOVERED_BYTES,
    MAX_DISCOVERED_TOOLS, MAX_HTTP_URL_BYTES, MAX_UPSTREAM_HEADERS, Outcome, RegistrationMode,
    SsrfError, Upstream, UpstreamContract, UpstreamDetail, UpstreamExpected, UpstreamId,
    UpstreamPutRequest, UpstreamPutResponse, ValidationError, first_lossy_json_number_offset,
    validate_egress_url, validate_egress_url_syntax, validate_http_header_value,
    validate_upstream_mcp_header_name,
};
use rusqlite::{Connection, OptionalExtension, params};

use super::{Credential, Held, conflict, invalid_input, next_version};
use crate::{
    http::{ApiError, ApiResult, AppState, refresh_admin},
    storage::{CatalogWrite, StorageError, WriteTx, WriteTxError, id, scalar, scalar_text},
};

mod discovery;
pub(crate) use discovery::discover_upstream;

#[cfg(test)]
mod tests;

/// Compare the exact canonical headers and URL in SQLite. The address and
/// digest in a response are safe projections, never the identity check.
struct RegistrationWrite {
    slug: String,
    url: String,
    headers: String,
    mode: String,
    expected: UpstreamExpected,
    approved: bool,
}

/// Revoking `context_approved` adds zero catalog bytes or slugs and must
/// remain available under 75% storage pressure. Reuse the existing overflow
/// chains for `url`, `headers_template_json`, and `discovered_tools_json`
/// inside this savepoint (just as `archive_on_disable` does for
/// `profile_editions`) so updating the row cannot fail with `SQLITE_FULL` in
/// the control reserve.
fn revoke_approval_in_place(
    tx: &mut WriteTx<'_>,
    upstream_id: UpstreamId,
    url: &str,
    headers: &str,
    next: NonZeroU64,
    now: i64,
) -> Result<(), StorageError> {
    let id = upstream_id.to_string();
    let conn = tx.conn();
    let cache: String = conn
        .prepare_cached(
            "SELECT discovered_tools_json FROM upstreams
             WHERE upstream_id = ?1 AND context_approved = 1
               AND octet_length(discovered_tools_json) <= ?2",
        )?
        .query_row(params![id, MAX_DISCOVERED_BYTES], |row| row.get(0))?;
    // Release all three overflow chains for immediate page reuse within this
    // savepoint. No other reader observes the placeholders even if the second
    // UPDATE fails.
    conn.prepare_cached(
        "UPDATE upstreams SET url = '', headers_template_json = '{}', discovered_tools_json = '[]'
         WHERE upstream_id = ?1",
    )?
    .execute([&id])?;
    conn.prepare_cached(
        "UPDATE upstreams SET context_approved = 0, config_version = ?2, updated_at_ms = ?3,
                url = ?4, headers_template_json = ?5, discovered_tools_json = ?6
         WHERE upstream_id = ?1",
    )?
    .execute(params![id, next.get(), now, url, headers, cache])?;
    tx.bump_access_revision()?;
    Ok(())
}

impl RegistrationWrite {
    fn apply(
        self,
        tx: &mut WriteTx<'_>,
    ) -> Result<(Outcome, UpstreamId, NonZeroU64), WriteTxError<ApiError>> {
        let current = tx
            .conn()
            .prepare_cached(
                "SELECT upstream_id, config_version, context_approved,
                    disabled_at_ms IS NULL AND url = ?2 AND registration_mode = ?3
                        AND headers_template_json = ?4,
                    octet_length(discovered_tools_json)
             FROM upstreams WHERE slug = ?1",
            )?
            .query_row(
                params![self.slug, self.url, self.mode, self.headers],
                |row| {
                    Ok((
                        id::<UpstreamId>(row, 0)?,
                        version(row, 1)?,
                        row.get::<_, bool>(2)?,
                        row.get::<_, bool>(3)?,
                        row.get::<_, usize>(4)?,
                    ))
                },
            )
            .optional()?;

        let now = tx.now_ms();
        let registration_bytes = self.url.len() + self.mode.len() + self.headers.len();
        let Some((upstream_id, config_version, approved, same_destination, cache_bytes)) = current
        else {
            if !matches!(self.expected, UpstreamExpected::Absent) {
                return Err(WriteTxError::Domain(conflict()));
            }
            let upstream_id = UpstreamId::new();
            let change = CatalogWrite::Upstream {
                bytes: registration_bytes + "[]".len(),
            };
            tx.write_catalog(change, |tx| {
                tx.conn().prepare_cached(
                    "INSERT INTO upstreams(upstream_id, slug, url, registration_mode, context_approved,
                                           created_at_ms, updated_at_ms, headers_template_json)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7)",
                )?.execute(params![upstream_id.to_string(), self.slug, self.url, self.mode,
                                   self.approved, now, self.headers])?;
                tx.bump_access_revision()?;
                Ok(())
            })?;
            return Ok((Outcome::Created, upstream_id, NonZeroU64::MIN));
        };
        let expected = match self.expected {
            UpstreamExpected::Absent => {
                config_version == NonZeroU64::MIN && self.approved == approved
            }
            UpstreamExpected::Existing {
                upstream_id: id,
                config_version: base,
            } => id == upstream_id && base == config_version,
        };
        if !same_destination || !expected {
            return Err(WriteTxError::Domain(conflict()));
        }
        if approved == self.approved {
            return Ok((Outcome::Unchanged, upstream_id, config_version));
        }
        let next = next_version(config_version).map_err(WriteTxError::Domain)?;
        if !self.approved {
            revoke_approval_in_place(tx, upstream_id, &self.url, &self.headers, next, now)?;
        } else {
            let change = CatalogWrite::Approval {
                row_bytes: registration_bytes + cache_bytes,
            };
            tx.write_catalog(change, |tx| {
                tx.conn().prepare_cached(
                    "UPDATE upstreams SET context_approved = ?2, config_version = ?3, updated_at_ms = ?4
                     WHERE upstream_id = ?1",
                )?.execute(params![upstream_id.to_string(), self.approved, next.get(), now])?;
                tx.bump_access_revision()?;
                Ok(())
            })?;
        }
        Ok((Outcome::Updated, upstream_id, next))
    }
}

pub(crate) async fn put_upstream(
    state: &AppState,
    credential: &Credential,
    slug: String,
    mut request: UpstreamPutRequest,
) -> ApiResult<UpstreamPutResponse> {
    let policy = state.config.egress_policy();
    let registration_mode = request.registration_mode;
    let context_approved = request.context_approved;
    let response_slug = slug.clone();
    let (write, address, destination_digest) = state
        .run_cpu(move || {
            request.normalize().map_err(|error| {
                let path = if matches!(error, ValidationError::Egress(_)) {
                    "/url"
                } else {
                    "/headers"
                };
                invalid_input(path).with_validation_error(error)
            })?;
            validate_egress_url(&request.url, &policy, EgressUrlMode::RequireHttpsByDefault)
                .map_err(|error| invalid_input("/url").with_detail(error.static_detail()))?;
            let address = request.address().map_err(|_| ApiError::internal())?;
            let digest = request
                .destination_digest()
                .map_err(|_| ApiError::internal())?;
            let write = RegistrationWrite {
                slug,
                url: request.url,
                headers: serde_json::to_string(&request.headers)
                    .map_err(|_| ApiError::internal())?,
                mode: scalar_text(registration_mode)?,
                expected: request.expected,
                approved: context_approved,
            };
            Ok::<_, ApiError>((write, address, digest))
        })
        .await??;
    let credential = credential.clone();
    let bytes = size_of::<Credential>()
        + credential.verifier().len()
        + size_of::<RegistrationWrite>()
        + write.slug.capacity()
        + write.url.capacity()
        + write.mode.capacity()
        + write.headers.capacity();
    let (outcome, upstream_id, config_version) = state
        .storage
        .execute_work(bytes, move |tx| {
            refresh_admin(tx.conn(), &credential, tx.now_ms())?;
            write.apply(tx)
        })
        .await?;
    Ok(UpstreamPutResponse {
        outcome,
        upstream: Upstream {
            slug: response_slug,
            upstream_id,
            config_version,
            registration_mode,
            context_approved,
            available: true,
            address,
            destination_digest,
        },
    })
}

fn version(row: &rusqlite::Row<'_>, column: usize) -> rusqlite::Result<NonZeroU64> {
    NonZeroU64::new(row.get(column)?).ok_or(rusqlite::Error::IntegralValueOutOfRange(column, 0))
}

fn lookup(conn: &Connection, slug: &str) -> rusqlite::Result<Option<UpstreamId>> {
    conn.prepare_cached("SELECT upstream_id FROM upstreams WHERE slug = ?1")?
        .query_row([slug], |row| id(row, 0))
        .optional()
}

/// A changed observation is a reason to compare the selected methods again.
/// A disabled or reconfigured registration invalidates this proof outright.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DiscoveryProof {
    upstream_id: UpstreamId,
    pub context_approved: bool,
    config_version: NonZeroU64,
    discovery_revision: u64,
}

impl DiscoveryProof {
    pub(super) fn same_registration(self, other: Self) -> bool {
        self.upstream_id == other.upstream_id
            && self.config_version == other.config_version
            && self.context_approved == other.context_approved
    }

    pub(super) fn confirm(&self, conn: &Connection) -> Result<bool, WriteTxError<ApiError>> {
        let revision = conn
            .prepare_cached(
                "SELECT discovery_revision FROM upstreams
             WHERE upstream_id = ?1 AND config_version = ?2 AND context_approved = ?3
               AND disabled_at_ms IS NULL",
            )?
            .query_row(
                params![
                    self.upstream_id.to_string(),
                    self.config_version.get(),
                    self.context_approved
                ],
                |row| row.get::<_, u64>(0),
            )
            .optional()?
            .ok_or_else(|| WriteTxError::Domain(conflict()))?;
        Ok(revision == self.discovery_revision)
    }
}

/// Validate a persisted upstream URL on `cpu_offload`, strip any query for the
/// public address projection, and classify live egress policy. Returns
/// `Err(500)` on syntax or length corruption (both raw and percent-encoded URI
/// length) and `Ok((address, false))` when live egress policy rejects an
/// otherwise well-formed URL (`409`).
fn check_stored_url(url: &str, policy: &EgressPolicy) -> ApiResult<(String, bool)> {
    if url.len() > MAX_HTTP_URL_BYTES {
        return Err(ApiError::internal());
    }
    match validate_egress_url(url, policy, EgressUrlMode::RequireHttpsByDefault) {
        Ok(mut parsed) if parsed.as_str().len() <= MAX_HTTP_URL_BYTES => {
            parsed.set_query(None);
            Ok((parsed.into(), true))
        }
        Err(SsrfError::DisallowedIp(_) | SsrfError::InsecureHttpForbidden) => {
            let mut parsed = validate_egress_url_syntax(url).map_err(|_| ApiError::internal())?;
            if parsed.as_str().len() > MAX_HTTP_URL_BYTES {
                return Err(ApiError::internal());
            }
            parsed.set_query(None);
            Ok((parsed.into(), false))
        }
        _ => Err(ApiError::internal()),
    }
}

struct Registration {
    public: Upstream,
    url: String,
    headers: BTreeMap<String, String>,
    proof: DiscoveryProof,
}

/// Raw persisted upstream row read on `ReadPool` without URL-parsing,
/// JSON-parsing or hashing `headers_template_json`.
pub(super) struct RawRegistration {
    slug: String,
    upstream_id: UpstreamId,
    available: bool,
    observed: bool,
    url: String,
    registration_mode: RegistrationMode,
    raw_headers: String,
    pub proof: DiscoveryProof,
}

pub(super) enum RawMetadataRead {
    Inline(RawRegistration, usize),
    Deferred(DiscoveryProof),
}

/// Parse and verify canonical persisted `upstreams.headers_template_json` on
/// `cpu_offload` (strict lowercase keys, valid MCP header names/values,
/// bounded count, exact canonical JSON match).
pub(super) fn parse_canonical_headers(raw: &str) -> ApiResult<BTreeMap<String, String>> {
    let headers: BTreeMap<String, String> =
        serde_json::from_str(raw).map_err(|_| ApiError::internal())?;
    if headers.len() > MAX_UPSTREAM_HEADERS {
        return Err(ApiError::internal());
    }
    for (name, value) in &headers {
        if name.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(ApiError::internal());
        }
        validate_upstream_mcp_header_name(name).map_err(|_| ApiError::internal())?;
        validate_http_header_value(value).map_err(|_| ApiError::internal())?;
    }
    if serde_json::to_string(&headers).map_err(|_| ApiError::internal())? != raw {
        return Err(ApiError::internal());
    }
    Ok(headers)
}

impl RawRegistration {
    fn normalize_request(&self) -> ApiResult<UpstreamPutRequest> {
        let headers = parse_canonical_headers(&self.raw_headers)?;
        let mut request = UpstreamPutRequest {
            expected: UpstreamExpected::Existing {
                upstream_id: self.upstream_id,
                config_version: self.proof.config_version,
            },
            url: self.url.clone(),
            registration_mode: self.registration_mode,
            context_approved: self.proof.context_approved,
            headers,
        };
        request.normalize().map_err(|_| ApiError::internal())?;
        Ok(request)
    }

    fn into_registration_with_address(self, address: String) -> ApiResult<Registration> {
        let request = self.normalize_request()?;
        let public = Upstream {
            slug: self.slug,
            upstream_id: self.upstream_id,
            config_version: self.proof.config_version,
            registration_mode: self.registration_mode,
            context_approved: self.proof.context_approved,
            available: self.available,
            address,
            destination_digest: request
                .destination_digest()
                .map_err(|_| ApiError::internal())?,
        };
        Ok(Registration {
            public,
            url: request.url,
            headers: request.headers,
            proof: self.proof,
        })
    }

    fn into_live_registration(
        self,
        policy: &EgressPolicy,
        expected_version: NonZeroU64,
    ) -> ApiResult<(bool, Registration)> {
        let (address, policy_ok) = check_stored_url(&self.url, policy)?;
        let live_ok = self.available && policy_ok && self.proof.config_version == expected_version;
        let reg = self.into_registration_with_address(address)?;
        Ok((live_ok, reg))
    }

    /// Verify persisted URL, egress policy, and canonical headers on
    /// `cpu_offload`. Returns `(live_ok_for_profile, Option<Upstream>)`.
    pub(super) fn verify_for_profile(
        self,
        policy: &EgressPolicy,
        preview: bool,
    ) -> ApiResult<(bool, Option<Upstream>)> {
        let (address, policy_ok) = check_stored_url(&self.url, policy)?;
        let live_ok = self.available && policy_ok && self.proof.context_approved && self.observed;
        let public = if preview {
            Some(self.into_registration_with_address(address)?.public)
        } else {
            self.normalize_request()?;
            None
        };
        Ok((live_ok, public))
    }

    pub(super) fn into_public(self) -> ApiResult<Upstream> {
        let mut parsed = validate_egress_url_syntax(&self.url).map_err(|_| ApiError::internal())?;
        if parsed.as_str().len() > MAX_HTTP_URL_BYTES {
            return Err(ApiError::internal());
        }
        parsed.set_query(None);
        Ok(self.into_registration_with_address(parsed.into())?.public)
    }
}

/// Read an FK-referenced upstream row on `ReadPool`, deferring large `url` +
/// `headers_template_json` payloads when they exceed `remaining_bytes` so
/// SQLite never loads unbounded overflow pages in one snapshot.
pub(super) fn raw_metadata_bounded(
    conn: &Connection,
    upstream_id: UpstreamId,
    remaining_bytes: usize,
) -> ApiResult<RawMetadataRead> {
    let (
        slug,
        available,
        observed,
        url_len,
        headers_len,
        url,
        registration_mode,
        raw_headers,
        config_version,
        context_approved,
        discovery_revision,
    ) = conn
        .prepare_cached(
            "SELECT slug, disabled_at_ms IS NULL, discovered_at_ms IS NOT NULL,
                    octet_length(url), octet_length(headers_template_json),
                    CASE WHEN octet_length(url) <= ?2
                          AND octet_length(headers_template_json) <= ?3
                          AND octet_length(url) + octet_length(headers_template_json) <= ?4
                         THEN url END,
                    registration_mode,
                    CASE WHEN octet_length(url) <= ?2
                          AND octet_length(headers_template_json) <= ?3
                          AND octet_length(url) + octet_length(headers_template_json) <= ?4
                         THEN headers_template_json END,
                    config_version, context_approved, discovery_revision
             FROM upstreams WHERE upstream_id = ?1",
        )?
        .query_row(
            params![
                upstream_id.to_string(),
                MAX_HTTP_URL_BYTES,
                MAX_API_BODY_BYTES,
                remaining_bytes,
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, bool>(1)?,
                    row.get::<_, bool>(2)?,
                    row.get::<_, usize>(3)?,
                    row.get::<_, usize>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    scalar::<RegistrationMode>(row, 6)?,
                    row.get::<_, Option<String>>(7)?,
                    version(row, 8)?,
                    row.get::<_, bool>(9)?,
                    row.get::<_, u64>(10)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(ApiError::internal)?;
    if url_len > MAX_HTTP_URL_BYTES || headers_len > MAX_API_BODY_BYTES {
        return Err(ApiError::internal());
    }
    let proof = DiscoveryProof {
        upstream_id,
        config_version,
        context_approved,
        discovery_revision,
    };
    let total = url_len.saturating_add(headers_len);
    if total > remaining_bytes {
        return Ok(RawMetadataRead::Deferred(proof));
    }
    let url = url.ok_or_else(ApiError::internal)?;
    let raw_headers = raw_headers.ok_or_else(ApiError::internal)?;
    Ok(RawMetadataRead::Inline(
        RawRegistration {
            slug,
            upstream_id,
            available,
            observed,
            url,
            registration_mode,
            raw_headers,
            proof,
        },
        total,
    ))
}

/// A retained edition can still describe a destination after its withdrawal.
/// Missing an FK-referenced row indicates database corruption.
fn raw_metadata(conn: &Connection, upstream_id: UpstreamId) -> ApiResult<RawRegistration> {
    match raw_metadata_bounded(conn, upstream_id, MAX_HTTP_URL_BYTES + MAX_API_BODY_BYTES)? {
        RawMetadataRead::Inline(reg, _) => Ok(reg),
        RawMetadataRead::Deferred(_) => Err(ApiError::internal()),
    }
}

fn cache_bytes(conn: &Connection, upstream_id: UpstreamId) -> ApiResult<(Option<i64>, String)> {
    Ok(conn
        .prepare_cached(
            "SELECT discovered_at_ms, discovered_tools_json FROM upstreams
         WHERE upstream_id = ?1 AND octet_length(discovered_tools_json) <= ?2",
        )?
        .query_row(
            params![upstream_id.to_string(), MAX_DISCOVERED_BYTES],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?)
}

fn decode_cache(raw: &str) -> ApiResult<Vec<DiscoveredUpstreamTool>> {
    if first_lossy_json_number_offset(raw.as_bytes()).is_some() {
        return Err(ApiError::internal());
    }
    let tools: Vec<DiscoveredUpstreamTool> =
        serde_json::from_str(raw).map_err(|_| ApiError::internal())?;
    if tools.len() > MAX_DISCOVERED_TOOLS {
        return Err(ApiError::internal());
    }
    let mut names = std::collections::BTreeSet::new();
    for tool in &tools {
        if !names.insert(&tool.name) {
            return Err(ApiError::internal());
        }
        tool.validate_shape().map_err(|_| ApiError::internal())?;
    }
    Ok(tools)
}

// Keep the decoded schemas and their destruction inside a single CPU job.
fn encode_detail(
    upstream: Upstream,
    discovered_at_ms: Option<i64>,
    raw: &str,
) -> ApiResult<Vec<u8>> {
    let mut tools = Vec::new();
    for tool in decode_cache(raw)? {
        let contract_digest = tool.contract_digest().map_err(|_| ApiError::internal())?;
        tools.push(UpstreamContract {
            tool,
            contract_digest,
        });
    }
    if discovered_at_ms.is_none() && !tools.is_empty() {
        return Err(ApiError::internal());
    }
    serde_json::to_vec(&UpstreamDetail {
        upstream,
        discovered_at_ms,
        tools,
    })
    .map_err(|_| ApiError::internal())
}

pub(crate) async fn get_upstream(
    state: &AppState,
    credential: &Credential,
    slug: String,
) -> ApiResult<Vec<u8>> {
    let permit = state.acquire_permit(&state.catalog_reads).await?;
    let credential = credential.clone();
    let clock = state.clock.clone();
    let held = state
        .storage
        .read_snapshot(move |conn| {
            refresh_admin(conn, &credential, clock.wall_now_ms())?;
            let upstream_id = lookup(conn, &slug)?.ok_or_else(ApiError::not_found)?;
            let raw_reg = raw_metadata(conn, upstream_id)?;
            let (discovered_at_ms, raw_catalog) = cache_bytes(conn, upstream_id)?;
            Ok::<_, ApiError>(Held::new((raw_reg, discovered_at_ms, raw_catalog), permit))
        })
        .await?;
    state
        .run_cpu(move || {
            held.finish(|(raw_reg, discovered_at_ms, raw_catalog)| {
                let upstream = raw_reg.into_public()?;
                encode_detail(upstream, discovered_at_ms, &raw_catalog)
            })
        })
        .await?
}

/// Build `UpstreamDetail` directly from the validated canonical catalog bytes
/// and pre-computed SHA-256 digests produced by discovery without re-parsing or
/// re-hashing up to 1 MiB of tool schemas.
fn encode_detail_canonical(
    upstream: &Upstream,
    discovered_at_ms: i64,
    raw: &str,
    entries: &[((usize, usize), String)],
) -> ApiResult<Vec<u8>> {
    use std::io::Write as _;

    let upstream_json = serde_json::to_vec(upstream).map_err(|_| ApiError::internal())?;
    let mut out = Vec::with_capacity(upstream_json.len() + raw.len() + entries.len() * 104 + 64);
    out.extend_from_slice(br#"{"upstream":"#);
    out.extend_from_slice(&upstream_json);
    write!(out, r#","discovered_at_ms":{discovered_at_ms},"tools":["#)
        .map_err(|_| ApiError::internal())?;
    for (index, ((start, end), digest)) in entries.iter().enumerate() {
        let slice = raw.get(*start..*end).ok_or_else(ApiError::internal)?;
        if index != 0 {
            out.push(b',');
        }
        out.extend_from_slice(br#"{"tool":"#);
        out.extend_from_slice(slice.as_bytes());
        out.extend_from_slice(br#","contract_digest":""#);
        out.extend_from_slice(digest.as_bytes());
        out.extend_from_slice(br#""}"#);
    }
    out.extend_from_slice(b"]}");
    Ok(out)
}

/// Keep the observation compact until the blocking job that consumes it.
/// URL syntax/egress parsing and JSON decoding run strictly on `cpu_offload`.
pub(super) struct DiscoverySnapshot {
    available: bool,
    url: String,
    raw: String,
    observed: bool,
    proof: DiscoveryProof,
}

/// Decoded and integrity-checked discovery catalog. Constructed on
/// `cpu_offload` before checking live conflicts so database corruption always
/// surfaces as `500` ahead of `409`.
pub(super) struct VerifiedDiscovery {
    tools: Vec<DiscoveredUpstreamTool>,
    live_ok: bool,
    proof: DiscoveryProof,
}

impl DiscoverySnapshot {
    /// Lightweight snapshot read on `ReadPool` with zero URL or JSON parsing:
    /// missing rows return `Ok(None)`, while oversized stored URLs or caches
    /// fail closed immediately with `500`.
    pub(super) fn read(conn: &Connection, upstream_id: UpstreamId) -> ApiResult<Option<Self>> {
        let Some((available, url, proof, observed, raw)) = conn
            .prepare_cached(
                "SELECT disabled_at_ms IS NULL,
                        CASE WHEN octet_length(url) <= ?2 THEN url END,
                        config_version, context_approved, discovery_revision,
                        discovered_at_ms IS NOT NULL,
                        CASE WHEN octet_length(discovered_tools_json) <= ?3
                             THEN discovered_tools_json END
                 FROM upstreams WHERE upstream_id = ?1",
            )?
            .query_row(
                params![
                    upstream_id.to_string(),
                    MAX_HTTP_URL_BYTES,
                    MAX_DISCOVERED_BYTES,
                ],
                |row| {
                    let proof = DiscoveryProof {
                        upstream_id,
                        config_version: version(row, 2)?,
                        context_approved: row.get(3)?,
                        discovery_revision: row.get(4)?,
                    };
                    Ok((
                        row.get::<_, bool>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        proof,
                        row.get::<_, bool>(5)?,
                        row.get::<_, Option<String>>(6)?,
                    ))
                },
            )
            .optional()?
        else {
            return Ok(None);
        };
        let url = url.ok_or_else(ApiError::internal)?;
        let raw = raw.ok_or_else(ApiError::internal)?;
        Ok(Some(Self {
            available,
            url,
            raw,
            observed,
            proof,
        }))
    }

    pub(super) fn proof(&self) -> DiscoveryProof {
        self.proof
    }

    pub(super) fn decode_verified(self, policy: &EgressPolicy) -> ApiResult<VerifiedDiscovery> {
        let (_, policy_ok) = check_stored_url(&self.url, policy)?;
        let tools = decode_cache(&self.raw)?;
        if !self.observed && !tools.is_empty() {
            return Err(ApiError::internal());
        }
        Ok(VerifiedDiscovery {
            tools,
            live_ok: self.available && policy_ok && self.observed,
            proof: self.proof,
        })
    }
}

impl VerifiedDiscovery {
    pub(super) fn proof(&self) -> DiscoveryProof {
        self.proof
    }

    pub(super) fn select(
        self,
        tool_name: &str,
        digest: &str,
    ) -> ApiResult<(DiscoveredUpstreamTool, DiscoveryProof)> {
        if !self.live_ok {
            return Err(conflict());
        }
        let tool = self
            .tools
            .into_iter()
            .find(|t| t.name == tool_name)
            .ok_or_else(conflict)?;
        if tool.contract_digest().map_err(|_| ApiError::internal())? != digest {
            return Err(conflict());
        }
        Ok((tool, self.proof))
    }

    /// Verify all selected `(tool_name, contract_digest)` pairs against the
    /// already-decoded catalog on `cpu_offload`.
    ///
    /// Returns `Ok(Some(proof))` when all contracts match, `Ok(None)` for live
    /// availability/approval/contract conflicts (`409`), and `Err(500)` on
    /// internal serialization/integrity failures.
    pub(super) fn check_contracts<'a>(
        self,
        contracts: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> ApiResult<Option<DiscoveryProof>> {
        if !self.live_ok || !self.proof.context_approved {
            return Ok(None);
        }
        let mut selected = BTreeMap::new();
        for (name, digest) in contracts {
            if selected
                .insert(name, digest)
                .is_some_and(|prior| prior != digest)
            {
                return Ok(None);
            }
        }
        for tool in self.tools {
            if let Some(expected) = selected.remove(tool.name.as_str())
                && tool.contract_digest().map_err(|_| ApiError::internal())? != expected
            {
                return Ok(None);
            }
        }
        if !selected.is_empty() {
            return Ok(None);
        }
        Ok(Some(self.proof))
    }
}
