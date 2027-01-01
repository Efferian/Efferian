//! Authorize each outbound request and commit the complete response in one step.

use efferian_protocol::{
    AccountKind, AccountPin, AccountSecretPayload, AccountTarget, MAX_API_BODY_BYTES,
    MAX_DISCOVERED_BYTES, UpstreamDiscoverRequest, ValidationError, error_codes,
    validate_upstream_mcp_auth_header_name,
};
use http::StatusCode;
use rusqlite::{Connection, params};

use super::{Credential, DiscoveryProof, conflict, encode_detail_canonical, invalid_input, lookup};
use crate::{
    catalog::accounts::{check_account, decrypt_account, read_sealed_account},
    egress,
    http::{ApiError, ApiResult, AppState, refresh_admin},
    storage::{CatalogWrite, WriteTxError},
};

#[derive(Clone, Copy)]
struct Discovery {
    proof: DiscoveryProof,
    account: Option<AccountPin>,
}

impl Discovery {
    fn check(
        &self,
        conn: &Connection,
        credential: &Credential,
        now: i64,
    ) -> Result<(), WriteTxError<ApiError>> {
        refresh_admin(conn, credential, now)?;
        if !self.proof.confirm(conn)? {
            return Err(WriteTxError::Domain(conflict()));
        }
        if let Some(pin) = &self.account {
            check_account(
                conn,
                AccountTarget::Upstream {
                    upstream_id: self.proof.upstream_id,
                },
                pin,
            )?;
        }
        Ok(())
    }

    async fn save(
        self,
        state: &AppState,
        credential: &Credential,
        raw: String,
    ) -> ApiResult<(i64, String)> {
        let credential = credential.clone();
        let bytes = size_of::<Credential>()
            + credential.verifier().len()
            + size_of::<Self>()
            + size_of::<String>()
            + raw.capacity();
        state.storage.execute_work(bytes, move |tx| -> Result<_, WriteTxError<ApiError>> {
            let now = tx.now_ms();
            self.check(tx.conn(), &credential, now)?;
            let id = self.proof.upstream_id.to_string();
            let next_revision = self
                .proof
                .discovery_revision
                .checked_add(1)
                .ok_or_else(|| WriteTxError::Domain(conflict()))?;
            let change = tx.conn().prepare_cached(
                "SELECT octet_length(discovered_tools_json),
                        octet_length(url) + octet_length(registration_mode) + octet_length(headers_template_json)
                 FROM upstreams WHERE upstream_id = ?1",
            )?.query_row([&id], |row| {
                Ok(CatalogWrite::Discovery {
                    bytes: raw.len(),
                    previous_bytes: row.get(0)?,
                    registration_bytes: row.get(1)?,
                })
            })?;
            tx.write_catalog(change, |tx| {
                tx.conn().prepare_cached(
                    "UPDATE upstreams SET discovered_tools_json = ?2, discovery_revision = ?3,
                                          discovered_at_ms = ?4
                     WHERE upstream_id = ?1",
                )?.execute(params![id, raw, next_revision, now])?;
                Ok(())
            })?;
            // Return the committed bytes. A concurrent discover may already
            // have superseded the snapshot by the time the client reads it.
            Ok((now, raw))
        }).await.map_err(Into::into)
    }
}

pub(crate) async fn discover_upstream(
    state: &AppState,
    credential: &Credential,
    slug: String,
    request: UpstreamDiscoverRequest,
) -> ApiResult<Vec<u8>> {
    if request
        .account
        .is_some_and(|pin| pin.kind != AccountKind::HttpAuth)
    {
        return Err(
            invalid_input("/account").with_validation_error(ValidationError::InvalidAccount)
        );
    }
    let policy = state.config.egress_policy();
    let clock = state.clock.clone();
    let caller = credential.clone();
    let (raw_reg, live_ok, sealed) = state
        .storage
        .read_snapshot(move |conn| {
            refresh_admin(conn, &caller, clock.wall_now_ms())?;
            let upstream_id = request.upstream_id;
            if lookup(conn, &slug)? != Some(upstream_id) {
                return Err(conflict());
            }
            let raw_reg = super::raw_metadata(conn, upstream_id)?;
            let live_ok =
                raw_reg.is_live(&policy)? && raw_reg.proof.config_version == request.config_version;
            let sealed = request.account.map(|pin| {
                (
                    pin,
                    read_sealed_account(conn, AccountTarget::Upstream { upstream_id }, &pin),
                )
            });
            Ok((raw_reg, live_ok, sealed))
        })
        .await?;
    let vault = state.vault.clone();
    let target = AccountTarget::Upstream {
        upstream_id: request.upstream_id,
    };
    let (source, auth) = state
        .run_cpu(move || {
            let source = raw_reg.into_registration()?;
            let mut account_conflict = false;
            let payload = match sealed {
                None => None,
                Some((pin, Ok(sealed))) => {
                    let AccountSecretPayload::HttpAuth { auth } =
                        decrypt_account(&vault, target, &pin, &sealed)?
                    else {
                        return Err(ApiError::internal());
                    };
                    Some(auth)
                }
                Some((_, Err(WriteTxError::Domain(_)))) => {
                    account_conflict = true;
                    None
                }
                Some((_, Err(err))) => return Err(err.into()),
            };
            if !live_ok || account_conflict {
                return Err(conflict());
            }
            let auth = if let Some(auth) = payload {
                validate_upstream_mcp_auth_header_name(auth.header_name())
                    .map_err(|_| conflict())?;
                // A valid Basic credential may expand past the account request
                // size when base64-encoded. Keep room for the name and prefix.
                let mut remaining = 2 * MAX_API_BODY_BYTES;
                let header = auth
                    .resolve_header(&mut remaining)
                    .map_err(|_| conflict())?;
                if source.headers.contains_key(&header.0.to_ascii_lowercase()) {
                    return Err(conflict());
                }
                Some(header)
            } else {
                None
            };
            Ok::<_, ApiError>((source, auth))
        })
        .await??;

    let discovery = Discovery {
        proof: source.proof,
        account: request.account,
    };
    let storage = state.storage.clone();
    let clock = state.clock.clone();
    let caller = credential.clone();
    let check = move || {
        let storage = storage.clone();
        let clock = clock.clone();
        let caller = caller.clone();
        async move {
            storage
                .read_snapshot(move |conn| -> ApiResult<()> {
                    discovery.check(conn, &caller, clock.wall_now_ms())?;
                    Ok(())
                })
                .await
        }
    };
    let egress = state.egress_client().await?;
    let mut shutdown = state.shutdown_receiver();
    let catalog = tokio::select! {
        biased;
        _ = shutdown.wait_for(|stopped| *stopped) => return Err(ApiError::overloaded()),
        result = egress::discover(
            egress,
            state.discovery_slots.clone(),
            state.cpu_offload.clone(),
            source.url,
            source.headers,
            auth,
            check,
        ) => result?,
    };
    if catalog.bytes.len() > MAX_DISCOVERED_BYTES {
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            error_codes::UPSTREAM_INVALID_RESPONSE,
        ));
    }
    let raw = String::from_utf8(catalog.bytes).map_err(|_| ApiError::internal())?;
    let (now, raw) = discovery.save(state, credential, raw).await?;
    let entries = catalog.entries;
    state
        .run_cpu(move || encode_detail_canonical(&source.public, now, &raw, &entries))
        .await?
}
