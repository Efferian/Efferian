//! Immutable HTTP destinations and explicit, conditional discovery snapshots.

use std::{collections::BTreeMap, num::NonZeroU64};

use efferian_protocol::{
    DiscoveredUpstreamTool, EgressPolicy, EgressUrlMode, MAX_DISCOVERED_BYTES,
    MAX_DISCOVERED_TOOLS, Outcome, Upstream, UpstreamContract, UpstreamDetail, UpstreamExpected,
    UpstreamId, UpstreamPutRequest, UpstreamPutResponse, ValidationError, validate_egress_url,
};
use rusqlite::{Connection, OptionalExtension, params};

use super::{Credential, conflict, invalid_input, next_version};
use crate::{
    http::{ApiError, ApiResult, AppState, refresh_admin},
    storage::{CatalogWrite, WriteTx, WriteTxError, id, scalar, scalar_text},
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
            if !matches!(self.expected, UpstreamExpected::Absent {}) {
                return Err(conflict().into());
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
            UpstreamExpected::Absent {} => {
                config_version == NonZeroU64::MIN && self.approved == approved
            }
            UpstreamExpected::Existing {
                upstream_id: id,
                config_version: base,
            } => id == upstream_id && base == config_version,
        };
        if !same_destination || !expected {
            return Err(conflict().into());
        }
        if approved == self.approved {
            return Ok((Outcome::Unchanged, upstream_id, config_version));
        }
        let next = next_version(config_version)?;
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
    discovery_revision: i64,
}

impl DiscoveryProof {
    pub(super) fn confirm(&self, conn: &Connection) -> ApiResult<bool> {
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
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .ok_or_else(conflict)?;
        Ok(revision == self.discovery_revision)
    }
}

struct Registration {
    public: Upstream,
    url: String,
    headers: BTreeMap<String, String>,
    proof: DiscoveryProof,
}

fn registration(conn: &Connection, upstream_id: UpstreamId) -> ApiResult<Registration> {
    let (slug, available, url, registration_mode, raw_headers, proof) = conn
        .prepare_cached(
            "SELECT slug, disabled_at_ms IS NULL, url, registration_mode, headers_template_json,
                config_version, context_approved, discovery_revision
         FROM upstreams WHERE upstream_id = ?1",
        )?
        .query_row([upstream_id.to_string()], |row| {
            let proof = DiscoveryProof {
                upstream_id,
                config_version: version(row, 5)?,
                context_approved: row.get(6)?,
                discovery_revision: row.get(7)?,
            };
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                scalar(row, 3)?,
                row.get::<_, String>(4)?,
                proof,
            ))
        })
        .optional()?
        .ok_or_else(conflict)?;
    let mut request = UpstreamPutRequest {
        expected: UpstreamExpected::Existing {
            upstream_id,
            config_version: proof.config_version,
        },
        url,
        registration_mode,
        context_approved: proof.context_approved,
        headers: serde_json::from_str(&raw_headers).map_err(|_| ApiError::internal())?,
    };
    request.normalize().map_err(|_| ApiError::internal())?;
    if serde_json::to_string(&request.headers).map_err(|_| ApiError::internal())? != raw_headers {
        return Err(ApiError::internal());
    }
    let public = Upstream {
        slug,
        upstream_id,
        config_version: proof.config_version,
        registration_mode,
        context_approved: proof.context_approved,
        available,
        address: request.address().map_err(|_| ApiError::internal())?,
        destination_digest: request
            .destination_digest()
            .map_err(|_| ApiError::internal())?,
    };
    Ok(Registration {
        public,
        url: request.url,
        headers: request.headers,
        proof,
    })
}

impl Registration {
    fn check(&self, policy: &EgressPolicy) -> ApiResult<()> {
        if !self.public.available
            || validate_egress_url(&self.url, policy, EgressUrlMode::RequireHttpsByDefault).is_err()
        {
            return Err(conflict());
        }
        Ok(())
    }
}

/// A retained edition can still describe a destination after its withdrawal.
pub(super) fn metadata(conn: &Connection, upstream_id: UpstreamId) -> ApiResult<Upstream> {
    Ok(registration(conn, upstream_id)?.public)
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
    let credential = credential.clone();
    let clock = state.clock.clone();
    let (upstream, discovered_at_ms, raw) = state
        .storage
        .read_snapshot(move |conn| {
            refresh_admin(conn, &credential, clock.wall_now_ms())?;
            let upstream_id = lookup(conn, &slug)?.ok_or_else(ApiError::not_found)?;
            let upstream = metadata(conn, upstream_id)?;
            let (discovered_at_ms, raw) = cache_bytes(conn, upstream_id)?;
            Ok::<_, ApiError>((upstream, discovered_at_ms, raw))
        })
        .await?;
    state
        .run_cpu(move || encode_detail(upstream, discovered_at_ms, &raw))
        .await?
}

/// Keep the observation compact until the blocking job that consumes it.
pub(super) struct DiscoverySnapshot {
    raw: String,
    proof: DiscoveryProof,
}

impl DiscoverySnapshot {
    pub(super) fn read(
        conn: &Connection,
        upstream_id: UpstreamId,
        policy: &EgressPolicy,
    ) -> ApiResult<Self> {
        let source = registration(conn, upstream_id)?;
        source.check(policy)?;
        let (observed, raw) = cache_bytes(conn, upstream_id)?;
        if observed.is_none() {
            return Err(conflict());
        }
        Ok(Self {
            raw,
            proof: source.proof,
        })
    }

    pub(super) fn select(
        self,
        tool_name: &str,
        digest: &str,
    ) -> ApiResult<(DiscoveredUpstreamTool, DiscoveryProof)> {
        let tool = decode_cache(&self.raw)?
            .into_iter()
            .find(|t| t.name == tool_name)
            .ok_or_else(conflict)?;
        if tool.contract_digest().map_err(|_| ApiError::internal())? != digest {
            return Err(conflict());
        }
        Ok((tool, self.proof))
    }
}

/// One cache read per destination, one comparison per selected method.
/// Rebinding the same contract under multiple public names is allowed.
pub(super) fn check_contracts<'a>(
    conn: &Connection,
    upstream_id: UpstreamId,
    contracts: impl IntoIterator<Item = (&'a str, &'a str)>,
    policy: &EgressPolicy,
) -> ApiResult<DiscoveryProof> {
    let DiscoverySnapshot { raw, proof } = DiscoverySnapshot::read(conn, upstream_id, policy)?;
    let tools = decode_cache(&raw)?;
    if !proof.context_approved {
        return Err(conflict());
    }
    let mut selected = BTreeMap::new();
    for (name, digest) in contracts {
        if selected
            .insert(name, digest)
            .is_some_and(|prior| prior != digest)
        {
            return Err(conflict());
        }
    }
    for tool in tools {
        if let Some(expected) = selected.remove(tool.name.as_str())
            && tool.contract_digest().map_err(|_| ApiError::internal())? != expected
        {
            return Err(conflict());
        }
    }
    if !selected.is_empty() {
        return Err(conflict());
    }
    Ok(proof)
}
