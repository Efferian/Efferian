use std::num::NonZeroU64;

use efferian_protocol::{
    AccountExpected, AccountId, AccountPin, AccountPutRequest, AccountPutResponse,
    AccountSecretPayload, Outcome, SharedAccount, encode_api_body,
};
use rusqlite::{Connection, OptionalExtension, params};

use super::{Credential, check_slug, conflict, invalid_input, next_version};
use crate::{
    http::{ApiError, ApiResult, AppState, refresh_admin},
    storage::{CatalogWrite, WriteTxError, id, scalar, scalar_text},
    vault::{AccountAad, Vault},
};

pub(crate) async fn get_account(
    state: &AppState,
    credential: &Credential,
    slug: String,
) -> ApiResult<SharedAccount> {
    check_slug(&slug)?;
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
fn lookup(conn: &Connection, slug: &str) -> rusqlite::Result<Option<SharedAccount>> {
    conn.prepare_cached(
        "SELECT account_id, kind, secret_version, disabled_at_ms IS NULL AND upstream_id IS NULL
         FROM accounts WHERE visibility = 'shared' AND slug = ?1",
    )?
    .query_row([slug], |row| {
        Ok(SharedAccount {
            slug: slug.to_owned(),
            account_id: id(row, 0)?,
            kind: scalar(row, 1)?,
            secret_version: NonZeroU64::new(row.get(2)?)
                .ok_or(rusqlite::Error::IntegralValueOutOfRange(2, 0))?,
            available: row.get(3)?,
        })
    })
    .optional()
}

pub(crate) fn check_account(conn: &Connection, pin: &AccountPin) -> ApiResult<()> {
    let found = conn
        .prepare_cached(
            "SELECT kind, secret_version FROM accounts
         WHERE account_id = ?1 AND visibility = 'shared'
           AND upstream_id IS NULL AND disabled_at_ms IS NULL",
        )?
        .query_row([pin.account_id.to_string()], |row| {
            Ok((scalar(row, 0)?, row.get(1)?))
        })
        .optional()?;
    if found != Some((pin.kind, pin.secret_version.get())) {
        return Err(conflict());
    }
    Ok(())
}

fn aad(pin: &AccountPin) -> AccountAad {
    AccountAad {
        account_id: pin.account_id,
        secret_version: pin.secret_version,
        kind: pin.kind,
    }
}

/// Only call in an authorized read snapshot, never on the database writer.
pub(crate) fn read_sealed_account(conn: &Connection, pin: &AccountPin) -> ApiResult<Vec<u8>> {
    check_account(conn, pin)?;
    conn.prepare_cached("SELECT sealed_secret_blob FROM accounts WHERE account_id = ?1")?
        .query_row([pin.account_id.to_string()], |row| row.get(0))
        .map_err(Into::into)
}

/// Decrypt and validate a sealed account outside any database connection.
pub(crate) fn decrypt_account(
    vault: &Vault,
    pin: &AccountPin,
    sealed: &[u8],
) -> ApiResult<AccountSecretPayload> {
    let plaintext = vault.open_account(&aad(pin), sealed)?;
    let payload: AccountSecretPayload =
        serde_json::from_slice(&plaintext).map_err(|_| ApiError::internal())?;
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

struct AccountSnapshot {
    previous: Option<AccountPin>,
    current: Option<(SharedAccount, Vec<u8>)>,
}

impl PreparedAccount {
    fn snapshot(
        conn: &Connection,
        slug: &str,
        expected: AccountExpected,
        kind: efferian_protocol::AccountKind,
    ) -> ApiResult<AccountSnapshot> {
        let current = lookup(conn, slug)?;
        let previous = current.as_ref().map(SharedAccount::pin);
        match (current, expected) {
            (None, AccountExpected::Absent {}) => Ok(AccountSnapshot {
                previous,
                current: None,
            }),
            (
                Some(account),
                AccountExpected::Existing {
                    account_id,
                    secret_version,
                },
            ) if account.account_id == account_id
                && account.available
                && account.kind == kind
                && account.secret_version == secret_version =>
            {
                let sealed = read_sealed_account(conn, &account.pin())?;
                Ok(AccountSnapshot {
                    previous,
                    current: Some((account, sealed)),
                })
            }
            _ => Err(conflict()),
        }
    }

    fn finish(
        vault: &Vault,
        slug: String,
        secret: AccountSecretPayload,
        snapshot: AccountSnapshot,
    ) -> ApiResult<Self> {
        let (account, outcome) = match snapshot.current {
            None => (
                SharedAccount {
                    slug,
                    account_id: AccountId::new(),
                    kind: secret.kind(),
                    secret_version: NonZeroU64::MIN,
                    available: true,
                },
                Outcome::Created,
            ),
            Some((mut account, existing_sealed)) => {
                let existing = decrypt_account(vault, &account.pin(), &existing_sealed)?;
                if secret.ct_eq(&existing) {
                    (account, Outcome::Unchanged)
                } else {
                    account.secret_version = next_version(account.secret_version)?;
                    (account, Outcome::Updated)
                }
            }
        };
        let sealed = if outcome == Outcome::Unchanged {
            None
        } else {
            let bytes = encode_api_body(&secret).map_err(|_| ApiError::too_large())?;
            Some(vault.seal_account(&aad(&account.pin()), &bytes)?)
        };
        Ok(Self {
            previous: snapshot.previous,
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
    if let Err(error) = check_slug(&slug) {
        state.drop_cpu(request, body_bytes).await;
        return Err(error);
    }
    let AccountPutRequest { expected, secret } = request;
    let kind = secret.kind();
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
    // while performing all Vault crypto outside the SQLite read pool.
    let vault = state.vault.clone();
    let prepared = state
        .run_cpu(move || {
            secret.validate().map_err(|_| invalid_input("/secret"))?;
            let snapshot = snapshot?;
            PreparedAccount::finish(&vault, slug, secret, snapshot)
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
        if current.as_ref().is_some_and(|a| !a.available)
            || current.as_ref().map(SharedAccount::pin) != previous
        {
            return Err(conflict().into());
        }
        let Some(sealed) = sealed else {
            return Ok(response);
        };

        let id = account.account_id.to_string();
        let previous_bytes = if previous.is_some() {
            Some(tx.conn().prepare_cached(
                "SELECT length(sealed_secret_blob) FROM accounts WHERE account_id = ?1",
            )?.query_row([&id], |row| row.get(0))?)
        } else {
            None
        };
        let change = CatalogWrite::Account { sealed_bytes: sealed.len(), previous_bytes };
        tx.write_catalog(change, |conn| {
            if previous.is_none() {
                conn.prepare_cached(
                    "INSERT INTO accounts(account_id, slug, owner_principal_id, visibility, kind,
                                          secret_version, created_at_ms, updated_at_ms, sealed_secret_blob)
                     VALUES (?1, ?2, ?3, 'shared', ?4, 1, ?5, ?5, ?6)",
                )?.execute(params![id, account.slug, ctx.caller.principal_id.to_string(),
                                  scalar_text(account.kind)?, now, sealed])?;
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
