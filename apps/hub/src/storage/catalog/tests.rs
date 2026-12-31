use efferian_protocol::{AccountId, PrincipalId};
use futures_util::poll;
use rusqlite::params;

use super::*;
use crate::storage::{
    ShutdownReport, StorageConfig, StorageHandle, WriteError, WriteTxError,
    tests::{Fixture, TestResult, pause_writer},
};

fn write_account(
    tx: &mut WriteTx<'_>,
    owner: PrincipalId,
    slug: &str,
    sealed_bytes: usize,
    previous_bytes: Option<usize>,
) -> Result<(), StorageError> {
    let change = CatalogWrite::Account {
        sealed_bytes,
        previous_bytes,
    };
    tx.write_catalog(change, |tx| {
        tx.conn().execute(
            "INSERT INTO accounts(account_id, slug, owner_principal_id, visibility, kind,
                                 sealed_secret_blob, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, 'shared', 'secret_kv', zeroblob(?4), 0, 0)
             ON CONFLICT(slug) WHERE visibility = 'shared' DO UPDATE
             SET sealed_secret_blob = excluded.sealed_secret_blob",
            params![
                AccountId::new().to_string(),
                slug,
                owner.to_string(),
                sealed_bytes
            ],
        )?;
        Ok(())
    })
}

async fn usage(handle: &StorageHandle) -> TestResult<CatalogUsage> {
    let current = handle
        .execute_work(0, |tx| {
            assert_eq!(tx.catalog, CatalogUsage::read(tx.conn())?);
            Ok::<_, WriteTxError<std::convert::Infallible>>(tx.catalog)
        })
        .await?;
    Ok(current)
}

#[tokio::test]
async fn byte_budget_includes_utf8_revisions_and_replaces_rotated_blobs_across_restart()
-> TestResult {
    let f = Fixture::create(StorageConfig {
        max_catalog_bytes: 4096,
        max_catalog_slugs: 2,
        ..StorageConfig::default()
    })?;
    let owner = f.principal;
    let tool = f.tool;
    let (handle, runtime) = f.start()?;
    let initial = usage(&handle).await?;
    assert_eq!(initial.slugs, 1);
    let text = r#"{"description":"café"}"#;
    let bytes = 4096 - usize::try_from(initial.bytes)? - text.len();
    handle
        .execute_work(4096, move |tx| {
            write_account(tx, owner, "reader", bytes, None)?;
            tx.write_catalog(
                CatalogWrite::Revision {
                    definition_bytes: text.len(),
                    new_tool: false,
                },
                |tx| {
                    tx.conn().execute(
                        "INSERT INTO tool_revisions(tool_id, version, definition_digest,
                             input_schema_sha256, created_at_ms, stage_expires_at_ms, definition_json)
                         VALUES (?1, 2, 'digest', 'schema', 0, 1, ?2)",
                        params![tool.to_string(), text],
                    )?;
                    Ok(())
                },
            )?;
            Ok::<_, WriteTxError<std::convert::Infallible>>(())
        })
        .await?;
    let exact = CatalogUsage {
        bytes: 4096,
        slugs: 2,
    };
    assert_eq!(usage(&handle).await?, exact);
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));

    let (handle, runtime) = f.start()?;
    assert_eq!(usage(&handle).await?, exact);
    let rotate = |old, new| {
        handle.execute_work(new, move |tx| {
            write_account(tx, owner, "reader", new, Some(old))?;
            Ok::<_, WriteTxError<std::convert::Infallible>>(())
        })
    };
    assert!(matches!(
        rotate(bytes, bytes + 1).await,
        Err(WriteError::Storage(StorageError::StoragePressure))
    ));
    rotate(bytes, bytes - 1).await?;
    assert_eq!(usage(&handle).await?.bytes, 4095);
    rotate(bytes - 1, bytes).await?;
    assert_eq!(usage(&handle).await?, exact);
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn page_projection_includes_previous_commands_in_the_same_batch() -> TestResult {
    let f = Fixture::create(StorageConfig {
        max_page_count: 300,
        ..StorageConfig::default()
    })?;
    let owner = f.principal;
    let (handle, runtime) = f.start()?;
    let status = handle.status_snapshot().await?;
    let remaining = 225 - (status.page_count - status.freelist_count);
    // Either blob fits on its own. Both plus index splits exceed the reserve.
    let bytes = (remaining / 2 * (PAGE_SIZE - 4)) as usize;
    let insert = |slug: &'static str| {
        handle.execute_work(bytes, move |tx| {
            write_account(tx, owner, slug, bytes, None)?;
            Ok::<_, WriteTxError<std::convert::Infallible>>(())
        })
    };
    let (release, anchor) = pause_writer(&handle).await?;
    let mut first = std::pin::pin!(insert("first"));
    let mut second = std::pin::pin!(insert("second"));
    assert!(poll!(first.as_mut()).is_pending());
    assert!(poll!(second.as_mut()).is_pending());
    release.send(()).map_err(|()| "writer stopped")?;
    anchor.await?;
    first.await?;
    assert!(matches!(
        second.await,
        Err(WriteError::Storage(StorageError::StoragePressure))
    ));
    assert_eq!(usage(&handle).await?.slugs, 2);
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn slug_budget_follows_savepoint_and_outer_transaction_outcomes() -> TestResult {
    let f = Fixture::create(StorageConfig {
        max_catalog_slugs: 2,
        ..StorageConfig::default()
    })?;
    let owner = f.principal;
    let (handle, runtime) = f.start()?;
    let initial = usage(&handle).await?;
    let insert = |slug: &'static str| {
        handle.execute_work(1, move |tx| {
            write_account(tx, owner, slug, 1, None)?;
            Ok::<_, WriteTxError<std::convert::Infallible>>(())
        })
    };
    let (release, anchor) = pause_writer(&handle).await?;
    let mut rolled_back = std::pin::pin!(insert("discard"));
    let mut fatal = std::pin::pin!(handle.execute_work(0, |tx| {
        tx.conn()
            .execute_batch("INSERT INTO missing_table VALUES (1)")?;
        Ok::<_, WriteTxError<std::convert::Infallible>>(())
    }));
    assert!(poll!(rolled_back.as_mut()).is_pending());
    assert!(poll!(fatal.as_mut()).is_pending());
    release.send(()).map_err(|()| "writer stopped")?;
    anchor.await?;
    assert!(matches!(
        rolled_back.await,
        Err(WriteError::PreCommitAborted)
    ));
    assert!(matches!(fatal.await, Err(WriteError::PreCommitAborted)));
    assert_eq!(usage(&handle).await?, initial);

    let (release, anchor) = pause_writer(&handle).await?;
    let mut local = std::pin::pin!(handle.execute_work(1, move |tx| {
        write_account(tx, owner, "discard", 1, None)?;
        Err::<(), _>(WriteTxError::Domain("rollback"))
    }));
    let mut accepted = std::pin::pin!(insert("accepted"));
    let mut denied = std::pin::pin!(insert("denied"));
    assert!(poll!(local.as_mut()).is_pending());
    assert!(poll!(accepted.as_mut()).is_pending());
    assert!(poll!(denied.as_mut()).is_pending());
    release.send(()).map_err(|()| "writer stopped")?;
    anchor.await?;
    assert!(matches!(local.await, Err(WriteError::Domain("rollback"))));
    accepted.await?;
    assert!(matches!(
        denied.await,
        Err(WriteError::Storage(StorageError::StoragePressure))
    ));
    let current = usage(&handle).await?;
    assert_eq!(current.bytes, initial.bytes + 1);
    assert_eq!(current.slugs, 2);
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn explicit_revocation_and_principal_cascade_return_only_profile_grant_bytes() -> TestResult {
    use crate::storage::OpenMode;
    use efferian_protocol::{EditionId, GrantId, ProfileId};

    let f = Fixture::create(StorageConfig::default())?;
    let db = f.open(OpenMode::Serve)?;
    let owner = f.principal.to_string();
    let principal = PrincipalId::new_agent();
    let agent = principal.to_string();
    let profile = ProfileId::new().to_string();
    let node = f.node.to_string();
    db.conn.execute(
        "INSERT INTO principals(principal_id, kind, name, managed_by_principal_id, disabled_at_ms,
                                created_at_ms, updated_at_ms)
         VALUES (?1, 'agent', 'cleanup', ?2, 0, 0, 0)",
        params![agent, owner],
    )?;
    db.conn.execute(
        "INSERT INTO profiles(profile_id, slug, last_edition_id, last_version, disabled_at_ms, created_at_ms, updated_at_ms)
         VALUES (?1, 'reports', ?2, 1, 0, 0, 0)",
        params![profile, EditionId::new().to_string()],
    )?;
    let initial = CatalogUsage::read(&db.conn)?;
    db.conn.execute(
        "INSERT INTO grants(grant_id, principal_id, capability, created_by, created_at_ms)
         VALUES (?1, ?2, 'admin', ?2, 0)",
        params![GrantId::new().to_string(), owner],
    )?;
    assert_eq!(CatalogUsage::read(&db.conn)?, initial);
    let revoked = GrantId::new();
    let fixed =
        revoked.to_string().len() + agent.len() + profile.len() + node.len() + owner.len() + 16;
    for (capability, grant) in [("discover", revoked), ("invoke", GrantId::new())] {
        db.conn.execute(
            "INSERT INTO grants(grant_id,principal_id,profile_id,follow,node_id,capability,created_by,created_at_ms)
             VALUES (?1,?2,?3,1,?4,?5,?6,0)",
            params![grant.to_string(), agent, profile, node, capability, owner],
        )?;
    }
    let (storage, runtime) = db.start_runtime()?;
    assert_eq!(
        usage(&storage).await?.bytes,
        initial.bytes + (2 * fixed + "discoverinvoke".len()) as u64
    );
    assert!(storage.revoke_grant(revoked).await?);
    let after_one = usage(&storage).await?;
    assert_eq!(
        after_one.bytes,
        initial.bytes + (fixed + "invoke".len()) as u64
    );
    let aborted = storage
        .execute_work(0, move |tx| {
            assert_eq!(tx.delete_principal_row(&principal.to_string())?, 1);
            Err::<(), _>(WriteTxError::Domain("rollback"))
        })
        .await;
    assert!(matches!(aborted, Err(WriteError::Domain("rollback"))));
    assert_eq!(usage(&storage).await?, after_one);
    storage
        .execute_work(0, move |tx| {
            assert_eq!(tx.delete_principal_row(&agent)?, 1);
            Ok::<_, WriteTxError<std::convert::Infallible>>(())
        })
        .await?;
    assert_eq!(usage(&storage).await?, initial);
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}
