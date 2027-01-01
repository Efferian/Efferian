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
                .filter(|next| i64::try_from(*next).is_ok())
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
    let permit = std::sync::Arc::clone(&state.discovery_slots)
        .try_acquire_owned()
        .map_err(|_| ApiError::overloaded())?;
    let policy = state.config.egress_policy();
    let clock = state.clock.clone();
    let caller = credential.clone();
    let held_snapshot = state
        .storage
        .read_snapshot(move |conn| {
            refresh_admin(conn, &caller, clock.wall_now_ms())?;
            let upstream_id = request.upstream_id;
            if lookup(conn, &slug)? != Some(upstream_id) {
                return Err(conflict());
            }
            let raw_reg = super::raw_metadata(conn, upstream_id)?;
            let sealed = request.account.map(|pin| {
                (
                    pin,
                    read_sealed_account(conn, AccountTarget::Upstream { upstream_id }, &pin),
                )
            });
            Ok::<_, ApiError>(crate::http::Held::new((raw_reg, sealed), permit))
        })
        .await?;
    let vault = state.vault.clone();
    let target = AccountTarget::Upstream {
        upstream_id: request.upstream_id,
    };
    let held_prepared = state
        .run_cpu(move || {
            held_snapshot.try_map(|(raw_reg, sealed)| {
                let (live_ok, source) =
                    raw_reg.into_live_registration(&policy, request.config_version)?;
                let mut account_conflict = false;
                let auth = match sealed {
                    None => None,
                    Some((pin, Ok(sealed))) => {
                        let AccountSecretPayload::HttpAuth { auth } =
                            decrypt_account(&vault, target, &pin, &sealed)?
                        else {
                            return Err(ApiError::internal());
                        };
                        validate_upstream_mcp_auth_header_name(auth.header_name())
                            .map_err(|_| ApiError::internal())?;
                        // A valid Basic credential may expand past the account request
                        // size when base64-encoded. Keep room for the name and prefix.
                        let mut remaining = 2 * MAX_API_BODY_BYTES;
                        let header = auth
                            .resolve_header(&mut remaining)
                            .map_err(|_| ApiError::internal())?;
                        if source.headers.contains_key(&header.0.to_ascii_lowercase()) {
                            return Err(ApiError::internal());
                        }
                        Some(header)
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
                let headers = egress::DiscoveryHeaders::build(source.headers, auth)
                    .map_err(|_| ApiError::internal())?;
                Ok::<_, ApiError>((source.public, source.url, source.proof, headers))
            })
        })
        .await??;

    let header_bytes = held_prepared.value.3.bytes();
    let egress = match state.egress_client().await {
        Ok(egress) => egress,
        Err(err) => {
            state.drop_cpu(held_prepared, header_bytes).await;
            return Err(err);
        }
    };
    let (permit, (public, url, proof, headers)) = held_prepared.into_parts();
    let held_headers = crate::http::Held::new(headers, permit);
    let discovery = Discovery {
        proof,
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
    let mut shutdown = state.shutdown_receiver();
    let (result, cleanup) = tokio::select! {
        biased;
        _ = shutdown.wait_for(|stopped| *stopped) => return Err(ApiError::overloaded()),
        done = egress::discover(
            egress,
            held_headers,
            state.cpu_offload.clone(),
            url,
            check,
        ) => done,
    };
    let catalog = match result {
        Ok(catalog) => catalog,
        Err(err) => {
            if let Some(cleanup) = cleanup {
                state.drop_cpu(cleanup, header_bytes).await;
            }
            return Err(err);
        }
    };
    if catalog.bytes.len() > MAX_DISCOVERED_BYTES {
        let drop_bytes = header_bytes.saturating_add(catalog.bytes.len());
        state.drop_cpu((catalog, cleanup), drop_bytes).await;
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            error_codes::UPSTREAM_INVALID_RESPONSE,
        ));
    }
    let raw = match String::from_utf8(catalog.bytes) {
        Ok(raw) => raw,
        Err(err) => {
            let bytes = err.into_bytes();
            let drop_bytes = header_bytes.saturating_add(bytes.len());
            state
                .drop_cpu((bytes, catalog.entries, cleanup), drop_bytes)
                .await;
            return Err(ApiError::internal());
        }
    };
    let entries = catalog.entries;
    let raw_len = raw.len();
    let (now, raw) = match discovery.save(state, credential, raw).await {
        Ok(saved) => saved,
        Err(err) => {
            state
                .drop_cpu((entries, cleanup), header_bytes.saturating_add(raw_len))
                .await;
            return Err(err);
        }
    };
    let held_work = (public, raw, entries, cleanup);
    state
        .run_cpu(move || {
            let encoded = encode_detail_canonical(&held_work.0, now, &held_work.1, &held_work.2);
            drop(held_work);
            encoded
        })
        .await?
}
