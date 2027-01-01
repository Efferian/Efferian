use std::{collections::BTreeMap, num::NonZeroU64};

use efferian_protocol::{
    AccountExpected, AccountId, AccountKind, AccountPin, AccountPutRequest, AccountPutResponse,
    AccountSecretPayload, AccountTarget, HttpAuthSecret, MAX_API_BODY_BYTES, MAX_SECRET_KV_ENTRIES,
    Outcome, SecretString, SharedAccount, UpstreamId, ValidationError, ZeroizingBytes,
    validate_upstream_mcp_auth_header_name,
};
use rusqlite::{Connection, OptionalExtension, params};

use super::{Credential, conflict, invalid_input, next_version};
use crate::{
    http::{ApiError, ApiResult, AppState, refresh_admin},
    storage::{CatalogWrite, MAX_WORK_BYTES, WriteTxError, id, opt_id, scalar, scalar_text},
    vault::{AccountAad, Vault},
};

const ACCOUNT_SECRET_FORMAT: u8 = 2;
const TAG_HTTP_BEARER: u8 = b'B';
const TAG_HTTP_HEADER: u8 = b'H';
const TAG_HTTP_BASIC: u8 = b'U';
const TAG_SSH_KEY: u8 = b'S';
const TAG_SECRET_KV: u8 = b'K';
/// Binary secret framing adds 2 header bytes, a 4-byte entry count, and 8
/// length-prefix bytes per KV entry (vs 6 JSON separator bytes per KV entry).
/// Reserve headroom above `MAX_API_BODY_BYTES` so every valid HTTP secret body
/// up to 256 KiB encodes cleanly.
const MAX_ACCOUNT_SECRET_BLOB_BYTES: usize = MAX_API_BODY_BYTES + 2 + 4 + MAX_SECRET_KV_ENTRIES * 8;

fn write_len_str(out: &mut ZeroizingBytes, text: &str) {
    out.extend_from_slice(&(text.len() as u32).to_be_bytes());
    out.extend_from_slice(text.as_bytes());
}

fn read_len_str<'a>(input: &mut &'a [u8]) -> Result<&'a str, ApiError> {
    let (len_bytes, rest) = input.split_at_checked(4).ok_or_else(ApiError::internal)?;
    let len = u32::from_be_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize;
    let (raw, rest) = rest.split_at_checked(len).ok_or_else(ApiError::internal)?;
    *input = rest;
    std::str::from_utf8(raw).map_err(|_| ApiError::internal())
}

/// Encode an account secret directly into one exact-sized bulk-zeroizing binary
/// buffer so Vault sealing and decryption never pass plaintext PEM keys or
/// escaped secrets through `serde_json`'s unzeroized scratch buffer.
fn encode_account_secret(secret: &AccountSecretPayload) -> ApiResult<ZeroizingBytes> {
    let add_str = |acc: usize, text: &str| -> ApiResult<usize> {
        u32::try_from(text.len()).map_err(|_| ApiError::too_large())?;
        acc.checked_add(4)
            .and_then(|n| n.checked_add(text.len()))
            .filter(|&n| n <= MAX_ACCOUNT_SECRET_BLOB_BYTES)
            .ok_or_else(ApiError::too_large)
    };
    let exact_len = match secret {
        AccountSecretPayload::HttpAuth {
            auth: HttpAuthSecret::Bearer { token },
        } => add_str(2, token.expose_secret())?,
        AccountSecretPayload::HttpAuth {
            auth: HttpAuthSecret::Header { name, value },
        } => {
            let n = add_str(2, name)?;
            add_str(n, value.expose_secret())?
        }
        AccountSecretPayload::HttpAuth {
            auth: HttpAuthSecret::Basic { username, password },
        } => {
            let n = add_str(2, username)?;
            add_str(n, password.expose_secret())?
        }
        AccountSecretPayload::SshKey { private_key_pem } => {
            add_str(2, private_key_pem.expose_secret())?
        }
        AccountSecretPayload::SecretKv { entries } => {
            let mut n = 2usize.checked_add(4).ok_or_else(ApiError::too_large)?;
            for (k, v) in entries {
                n = add_str(n, k)?;
                n = add_str(n, v.expose_secret())?;
            }
            n
        }
    };
    let mut out = ZeroizingBytes::with_capacity(exact_len);
    out.push(ACCOUNT_SECRET_FORMAT);
    match secret {
        AccountSecretPayload::HttpAuth {
            auth: HttpAuthSecret::Bearer { token },
        } => {
            out.push(TAG_HTTP_BEARER);
            write_len_str(&mut out, token.expose_secret());
        }
        AccountSecretPayload::HttpAuth {
            auth: HttpAuthSecret::Header { name, value },
        } => {
            out.push(TAG_HTTP_HEADER);
            write_len_str(&mut out, name);
            write_len_str(&mut out, value.expose_secret());
        }
        AccountSecretPayload::HttpAuth {
            auth: HttpAuthSecret::Basic { username, password },
        } => {
            out.push(TAG_HTTP_BASIC);
            write_len_str(&mut out, username);
            write_len_str(&mut out, password.expose_secret());
        }
        AccountSecretPayload::SshKey { private_key_pem } => {
            out.push(TAG_SSH_KEY);
            write_len_str(&mut out, private_key_pem.expose_secret());
        }
        AccountSecretPayload::SecretKv { entries } => {
            out.push(TAG_SECRET_KV);
            out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
            for (k, v) in entries {
                write_len_str(&mut out, k);
                write_len_str(&mut out, v.expose_secret());
            }
        }
    }
    if out.len() != exact_len {
        return Err(ApiError::internal());
    }
    Ok(out)
}

fn decode_account_secret(bytes: &[u8]) -> ApiResult<AccountSecretPayload> {
    let (header, mut input) = bytes.split_at_checked(2).ok_or_else(ApiError::internal)?;
    if header[0] != ACCOUNT_SECRET_FORMAT {
        return Err(ApiError::internal());
    }
    let payload = match header[1] {
        TAG_HTTP_BEARER => AccountSecretPayload::HttpAuth {
            auth: HttpAuthSecret::Bearer {
                token: SecretString::new(read_len_str(&mut input)?),
            },
        },
        TAG_HTTP_HEADER => AccountSecretPayload::HttpAuth {
            auth: HttpAuthSecret::Header {
                name: read_len_str(&mut input)?.to_owned(),
                value: SecretString::new(read_len_str(&mut input)?),
            },
        },
        TAG_HTTP_BASIC => AccountSecretPayload::HttpAuth {
            auth: HttpAuthSecret::Basic {
                username: read_len_str(&mut input)?.to_owned(),
                password: SecretString::new(read_len_str(&mut input)?),
            },
        },
        TAG_SSH_KEY => AccountSecretPayload::SshKey {
            private_key_pem: SecretString::new(read_len_str(&mut input)?),
        },
        TAG_SECRET_KV => {
            let (count_bytes, rest) = input.split_at_checked(4).ok_or_else(ApiError::internal)?;
            let count = u32::from_be_bytes([
                count_bytes[0],
                count_bytes[1],
                count_bytes[2],
                count_bytes[3],
            ]) as usize;
            if count == 0 || count > MAX_SECRET_KV_ENTRIES {
                return Err(ApiError::internal());
            }
            input = rest;
            let mut entries = BTreeMap::new();
            for _ in 0..count {
                let key = read_len_str(&mut input)?.to_owned();
                let value = SecretString::new(read_len_str(&mut input)?);
                if entries.insert(key, value).is_some() {
                    return Err(ApiError::internal());
                }
            }
            AccountSecretPayload::SecretKv { entries }
        }
        _ => return Err(ApiError::internal()),
    };
    if !input.is_empty() {
        return Err(ApiError::internal());
    }
    Ok(payload)
}

pub(crate) async fn get_account(
    state: &AppState,
    credential: &Credential,
    slug: String,
) -> ApiResult<SharedAccount> {
    let credential = credential.clone();
    let clock = state.clock.clone();
    state
        .storage
        .read_snapshot(move |conn| {
            refresh_admin(conn, &credential, clock.wall_now_ms())?;
            lookup(conn, &slug)?.ok_or_else(ApiError::not_found)
        })
        .await
}

/// Return only public metadata, including for a disabled shared account.
fn lookup(conn: &Connection, slug: &str) -> Result<Option<SharedAccount>, WriteTxError<ApiError>> {
    let found = conn
        .prepare_cached(
            "SELECT a.account_id, a.kind, a.secret_version, a.upstream_id,
                    a.disabled_at_ms IS NULL,
                    u.upstream_id IS NOT NULL,
                    u.disabled_at_ms IS NULL
             FROM accounts a LEFT JOIN upstreams u ON u.upstream_id = a.upstream_id
             WHERE a.visibility = 'shared' AND a.slug = ?1",
        )?
        .query_row([slug], |row| {
            Ok((
                id(row, 0)?,
                scalar::<AccountKind>(row, 1)?,
                NonZeroU64::new(row.get(2)?)
                    .ok_or(rusqlite::Error::IntegralValueOutOfRange(2, 0))?,
                opt_id::<UpstreamId>(row, 3)?,
                row.get::<_, bool>(4)?,
                row.get::<_, bool>(5)?,
                row.get::<_, bool>(6)?,
            ))
        })
        .optional()?;
    let Some((
        account_id,
        kind,
        secret_version,
        row_upstream,
        account_active,
        upstream_exists,
        upstream_active,
    )) = found
    else {
        return Ok(None);
    };
    if row_upstream.is_some() && (!upstream_exists || kind != AccountKind::HttpAuth) {
        return Err(WriteTxError::InvalidDatabase(
            "corrupt upstream account reference",
        ));
    }
    let (available, target) = match row_upstream {
        Some(upstream_id) => (
            account_active && upstream_active,
            AccountTarget::Upstream { upstream_id },
        ),
        None => (account_active, AccountTarget::Managed),
    };
    Ok(Some(SharedAccount {
        slug: slug.to_owned(),
        account_id,
        kind,
        secret_version,
        available,
        target,
    }))
}

pub(crate) fn check_account(
    conn: &Connection,
    target: AccountTarget,
    pin: &AccountPin,
) -> Result<(), WriteTxError<ApiError>> {
    let found = conn
        .prepare_cached(
            "SELECT a.kind, a.secret_version, a.upstream_id,
                    a.disabled_at_ms IS NULL,
                    u.upstream_id IS NOT NULL,
                    u.disabled_at_ms IS NULL
             FROM accounts a LEFT JOIN upstreams u ON u.upstream_id = a.upstream_id
             WHERE a.account_id = ?1 AND a.visibility = 'shared'",
        )?
        .query_row([pin.account_id.to_string()], |row| {
            Ok((
                scalar::<AccountKind>(row, 0)?,
                NonZeroU64::new(row.get(1)?)
                    .ok_or(rusqlite::Error::IntegralValueOutOfRange(1, 0))?,
                opt_id::<UpstreamId>(row, 2)?,
                row.get::<_, bool>(3)?,
                row.get::<_, bool>(4)?,
                row.get::<_, bool>(5)?,
            ))
        })
        .optional()?;
    let Some((
        kind,
        secret_version,
        row_upstream,
        account_active,
        upstream_exists,
        upstream_active,
    )) = found
    else {
        return Err(WriteTxError::Domain(conflict()));
    };
    if row_upstream.is_some() && (!upstream_exists || kind != AccountKind::HttpAuth) {
        return Err(WriteTxError::InvalidDatabase(
            "corrupt upstream account reference",
        ));
    }
    let matches = match target {
        AccountTarget::Managed => {
            account_active
                && row_upstream.is_none()
                && kind == pin.kind
                && secret_version == pin.secret_version
        }
        AccountTarget::Upstream { upstream_id } => {
            pin.kind == AccountKind::HttpAuth
                && account_active
                && upstream_active
                && row_upstream == Some(upstream_id)
                && secret_version == pin.secret_version
        }
    };
    if !matches {
        return Err(WriteTxError::Domain(conflict()));
    }
    Ok(())
}

fn aad(pin: &AccountPin, target: AccountTarget) -> AccountAad {
    AccountAad {
        account_id: pin.account_id,
        secret_version: pin.secret_version,
        kind: pin.kind,
        target,
    }
}

/// Only call in an authorized read snapshot, never on the database writer.
pub(crate) fn read_sealed_account(
    conn: &Connection,
    target: AccountTarget,
    pin: &AccountPin,
) -> Result<Vec<u8>, WriteTxError<ApiError>> {
    check_account(conn, target, pin)?;
    let sealed: Option<Vec<u8>> = conn
        .prepare_cached(
            "SELECT CASE WHEN typeof(sealed_secret_blob) = 'blob'
                          AND octet_length(sealed_secret_blob) <= ?2
                         THEN sealed_secret_blob END
             FROM accounts WHERE account_id = ?1",
        )?
        .query_row(params![pin.account_id.to_string(), MAX_WORK_BYTES], |row| {
            row.get(0)
        })?;
    sealed.ok_or(WriteTxError::InvalidDatabase("oversized sealed account"))
}

/// Decrypt and validate a sealed account outside any database connection.
pub(crate) fn decrypt_account(
    vault: &Vault,
    target: AccountTarget,
    pin: &AccountPin,
    sealed: &[u8],
) -> ApiResult<AccountSecretPayload> {
    let plaintext = vault.open_account(&aad(pin, target), sealed)?;
    let payload = decode_account_secret(&plaintext)?;
    if payload.kind() != pin.kind || payload.validate().is_err() {
        return Err(ApiError::internal());
    }
    Ok(payload)
}

struct PreparedAccount {
    previous: Option<AccountPin>,
    response: AccountPutResponse,
    sealed: Option<Vec<u8>>,
}

struct UpstreamHeaderCheck {
    available: bool,
    raw_headers: Option<String>,
}

struct AccountSnapshot {
    upstream: Option<ApiResult<Option<UpstreamHeaderCheck>>>,
    current: ApiResult<Option<(SharedAccount, Option<Vec<u8>>)>>,
}

impl PreparedAccount {
    fn snapshot(
        conn: &Connection,
        slug: &str,
        expected: AccountExpected,
        kind: AccountKind,
        target: AccountTarget,
    ) -> AccountSnapshot {
        let upstream = if let AccountTarget::Upstream { upstream_id } = target {
            let row = conn
                .prepare_cached(
                    "SELECT disabled_at_ms IS NULL,
                            CASE WHEN typeof(headers_template_json) = 'text'
                                  AND octet_length(headers_template_json) <= ?2
                                 THEN headers_template_json END
                     FROM upstreams WHERE upstream_id = ?1",
                )
                .and_then(|mut stmt| {
                    stmt.query_row(
                        params![upstream_id.to_string(), MAX_API_BODY_BYTES],
                        |row| {
                            Ok(UpstreamHeaderCheck {
                                available: row.get(0)?,
                                raw_headers: row.get(1)?,
                            })
                        },
                    )
                    .optional()
                })
                .map_err(ApiError::from);
            Some(row)
        } else {
            None
        };
        let current = match lookup(conn, slug) {
            Err(err) => Err(err.into()),
            Ok(None) => Ok(None),
            Ok(Some(account)) => {
                let needs_sealed = matches!(
                    expected,
                    AccountExpected::Existing {
                        account_id,
                        secret_version,
                    } if account.account_id == account_id
                        && account.available
                        && account.kind == kind
                        && account.target == target
                        && account.secret_version == secret_version
                );
                let sealed = if needs_sealed {
                    match read_sealed_account(conn, target, &account.pin()) {
                        Ok(bytes) => Some(bytes),
                        Err(WriteTxError::Domain(_)) => None,
                        Err(err) => {
                            return AccountSnapshot {
                                upstream,
                                current: Err(err.into()),
                            };
                        }
                    }
                } else {
                    None
                };
                Ok(Some((account, sealed)))
            }
        };
        AccountSnapshot { upstream, current }
    }

    fn finish(
        vault: &Vault,
        slug: String,
        expected: AccountExpected,
        target: AccountTarget,
        auth_header: Option<&str>,
        secret: AccountSecretPayload,
        snapshot: AccountSnapshot,
    ) -> ApiResult<Self> {
        let mut upstream_conflict = false;
        if let Some(upstream_row) = snapshot.upstream {
            match upstream_row? {
                None => upstream_conflict = true,
                Some(UpstreamHeaderCheck {
                    available,
                    raw_headers,
                }) => {
                    let raw = raw_headers.ok_or_else(ApiError::internal)?;
                    let headers = super::upstreams::parse_canonical_headers(&raw)?;
                    if !available {
                        upstream_conflict = true;
                    } else if auth_header.is_some_and(|name| {
                        headers.keys().any(|key| key.eq_ignore_ascii_case(name))
                    }) {
                        return Err(invalid_input("/secret")
                            .with_validation_error(ValidationError::HeaderCollision));
                    }
                }
            }
        }
        let current = snapshot.current?;
        if upstream_conflict {
            return Err(conflict());
        }
        let kind = secret.kind();
        let previous = current.as_ref().map(|(account, _)| account.pin());
        let (account, outcome) = match (current, expected) {
            (None, AccountExpected::Absent) => (
                SharedAccount {
                    slug,
                    account_id: AccountId::new(),
                    target,
                    kind,
                    secret_version: NonZeroU64::MIN,
                    available: true,
                },
                Outcome::Created,
            ),
            (
                Some((mut account, Some(existing_sealed))),
                AccountExpected::Existing {
                    account_id,
                    secret_version,
                },
            ) if account.account_id == account_id
                && account.available
                && account.kind == kind
                && account.target == target
                && account.secret_version == secret_version =>
            {
                let existing = decrypt_account(vault, target, &account.pin(), &existing_sealed)?;
                if secret.ct_eq(&existing) {
                    (account, Outcome::Unchanged)
                } else {
                    account.secret_version = next_version(account.secret_version)?;
                    (account, Outcome::Updated)
                }
            }
            _ => return Err(conflict()),
        };
        let sealed = if outcome == Outcome::Unchanged {
            None
        } else {
            let bytes = encode_account_secret(&secret)?;
            Some(vault.seal_account(&aad(&account.pin(), target), &bytes)?)
        };
        Ok(Self {
            previous,
            response: AccountPutResponse { account, outcome },
            sealed,
        })
    }
}

pub(crate) async fn put_account(
    state: &AppState,
    credential: &Credential,
    slug: String,
    request: AccountPutRequest,
    body_bytes: usize,
) -> ApiResult<AccountPutResponse> {
    let AccountPutRequest {
        expected,
        target,
        secret,
    } = request;
    let kind = secret.kind();
    let auth_header = if let AccountTarget::Upstream { .. } = target {
        let name = match &secret {
            AccountSecretPayload::HttpAuth { auth } => {
                validate_upstream_mcp_auth_header_name(auth.header_name())
                    .map(|()| auth.header_name().to_owned())
            }
            _ => Err(ValidationError::InvalidAccount),
        };
        match name {
            Ok(name) => Some(name),
            Err(error) => {
                state.drop_cpu(secret, body_bytes).await;
                return Err(invalid_input("/secret").with_validation_error(error));
            }
        }
    } else {
        None
    };
    let clock = state.clock.clone();
    let proof = credential.clone();
    let lookup_slug = slug.clone();
    let snapshot = match state
        .storage
        .read_snapshot(move |conn| {
            refresh_admin(conn, &proof, clock.wall_now_ms())?;
            Ok::<_, ApiError>(PreparedAccount::snapshot(
                conn,
                &lookup_slug,
                expected,
                kind,
                target,
            ))
        })
        .await
    {
        Ok(snapshot) => snapshot,
        Err(error) => {
            state.drop_cpu(secret, body_bytes).await;
            return Err(error);
        }
    };
    // Keep input validation error precedence ahead of 409 revision_conflict
    // while performing all JSON parsing and Vault crypto outside ReadPool.
    let vault = state.vault.clone();
    let prepared = state
        .run_cpu(move || {
            secret
                .validate()
                .map_err(|error| invalid_input("/secret").with_validation_error(error))?;
            PreparedAccount::finish(
                &vault,
                slug,
                expected,
                target,
                auth_header.as_deref(),
                secret,
                snapshot,
            )
        })
        .await??;

    let credential = credential.clone();
    let bytes = size_of::<PreparedAccount>()
        + size_of::<Credential>()
        + credential.verifier().len()
        + prepared.response.account.slug.capacity()
        + prepared.sealed.as_ref().map_or(0, Vec::capacity);
    state.storage.execute_work(bytes, move |tx| -> Result<_, WriteTxError<ApiError>> {
        let now = tx.now_ms();
        let ctx = refresh_admin(tx.conn(), &credential, now)?;
        let PreparedAccount { previous, response, sealed } = prepared;
        let account = &response.account;
        let current = lookup(tx.conn(), &account.slug)?;
        if current.as_ref().is_some_and(|a| !a.available || a.target != account.target)
            || current.as_ref().map(SharedAccount::pin) != previous
        {
            return Err(WriteTxError::Domain(conflict()));
        }
        let Some(sealed) = sealed else {
            return Ok(response);
        };

        let id = account.account_id.to_string();
        let upstream_id = match account.target {
            AccountTarget::Managed => None,
            AccountTarget::Upstream { upstream_id } => {
                let id = upstream_id.to_string();
                if !tx.conn().prepare_cached(
                    "SELECT 1 FROM upstreams WHERE upstream_id = ?1 AND disabled_at_ms IS NULL"
                )?.exists([&id])? {
                    return Err(WriteTxError::Domain(conflict()));
                }
                Some(id)
            }
        };
        let previous_bytes = if previous.is_some() {
            Some(tx.conn().prepare_cached(
                "SELECT length(sealed_secret_blob) FROM accounts WHERE account_id = ?1",
            )?.query_row([&id], |row| row.get(0))?)
        } else {
            None
        };
        let change = CatalogWrite::Account { sealed_bytes: sealed.len(), previous_bytes };
        tx.write_catalog(change, |tx| {
            let conn = tx.conn();
            if previous.is_none() {
                conn.prepare_cached(
                    "INSERT INTO accounts(account_id, slug, owner_principal_id, visibility, kind,
                                          secret_version, created_at_ms, updated_at_ms, sealed_secret_blob, upstream_id)
                     VALUES (?1, ?2, ?3, 'shared', ?4, 1, ?5, ?5, ?6, ?7)",
                )?.execute(params![id, account.slug, ctx.caller.principal_id.to_string(),
                                  scalar_text(account.kind)?, now, sealed, upstream_id])?;
            } else {
                conn.prepare_cached(
                    "UPDATE accounts SET secret_version = ?2, updated_at_ms = ?3, sealed_secret_blob = ?4
                     WHERE account_id = ?1",
                )?.execute(params![id, account.secret_version.get(), now, sealed])?;
            }
            Ok(())
        })?;
        Ok(response)
    }).await.map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_account_secret_codec_round_trips_all_variants_and_rejects_corrupt_blobs()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut kv = BTreeMap::new();
        kv.insert("API_KEY".into(), SecretString::new("k\n\"\\1"));
        kv.insert("TOKEN".into(), SecretString::new("val-2"));

        let cases = [
            AccountSecretPayload::HttpAuth {
                auth: HttpAuthSecret::Bearer {
                    token: SecretString::new("tok-bearer-123"),
                },
            },
            AccountSecretPayload::HttpAuth {
                auth: HttpAuthSecret::Header {
                    name: "X-Api-Key".into(),
                    value: SecretString::new("hdr-secret"),
                },
            },
            AccountSecretPayload::HttpAuth {
                auth: HttpAuthSecret::Basic {
                    username: "svc-user".into(),
                    password: SecretString::new("p@ss:word"),
                },
            },
            AccountSecretPayload::SshKey {
                private_key_pem: SecretString::new("synthetic-ssh-key-material\nline-2\n"),
            },
            AccountSecretPayload::SecretKv { entries: kv },
        ];

        for case in &cases {
            let encoded = encode_account_secret(case).map_err(|_| "encode valid account secret")?;
            assert_eq!(encoded.capacity(), encoded.len());
            let decoded =
                decode_account_secret(&encoded).map_err(|_| "decode valid account secret")?;
            assert!(decoded.ct_eq(case));

            // Trailing byte must be rejected.
            let mut trailing = encoded.to_vec();
            trailing.push(0);
            assert!(decode_account_secret(&trailing).is_err());

            // Truncated blob must be rejected.
            assert!(decode_account_secret(&encoded[..encoded.len() - 1]).is_err());
        }

        // Reject bad format byte, unknown tag, empty KV, duplicate KV keys, and invalid UTF-8.
        assert!(decode_account_secret(&[]).is_err());
        assert!(decode_account_secret(&[1, TAG_HTTP_BEARER, 0, 0, 0, 1, b'a']).is_err());
        assert!(decode_account_secret(&[ACCOUNT_SECRET_FORMAT, b'?', 0, 0, 0, 0]).is_err());
        assert!(
            decode_account_secret(&[ACCOUNT_SECRET_FORMAT, TAG_SECRET_KV, 0, 0, 0, 0]).is_err()
        );
        assert!(
            decode_account_secret(&[ACCOUNT_SECRET_FORMAT, TAG_HTTP_BEARER, 0, 0, 0, 1, 0xff])
                .is_err()
        );
        let dup_kv = [
            ACCOUNT_SECRET_FORMAT,
            TAG_SECRET_KV,
            0,
            0,
            0,
            2,
            0,
            0,
            0,
            1,
            b'A',
            0,
            0,
            0,
            1,
            b'1',
            0,
            0,
            0,
            1,
            b'A',
            0,
            0,
            0,
            1,
            b'2',
        ];
        assert!(decode_account_secret(&dup_kv).is_err());

        // 128-entry KV payload filling the full 256 KiB HTTP body limit must encode cleanly.
        let mut max_kv = BTreeMap::new();
        for idx in 0..MAX_SECRET_KV_ENTRIES {
            let key = format!("K{idx:03}");
            let val = "v".repeat(2_037);
            max_kv.insert(key, SecretString::new(val));
        }
        let max_payload = AccountSecretPayload::SecretKv { entries: max_kv };
        let req_json = serde_json::json!({
            "expected": {"kind": "absent"},
            "target": {"kind": "managed"},
            "secret": &max_payload,
        });
        let http_len = serde_json::to_vec(&req_json)?.len();
        assert!(
            http_len <= MAX_API_BODY_BYTES,
            "fixture HTTP body {http_len} must stay within MAX_API_BODY_BYTES"
        );
        let encoded = encode_account_secret(&max_payload)
            .map_err(|_| "128-entry KV within MAX_API_BODY_BYTES must encode")?;
        assert!(encoded.len() > MAX_API_BODY_BYTES);
        let decoded = decode_account_secret(&encoded).map_err(|_| "decode 128-entry KV")?;
        assert!(decoded.ct_eq(&max_payload));
        Ok(())
    }
}
