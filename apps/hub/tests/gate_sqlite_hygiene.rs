mod support;

use std::fs;
use std::os::unix::fs::PermissionsExt;

use efferian_hub::storage::{
    OpenMode, ShutdownReport, StorageConfig, StorageError, WalCheckpointOutcome,
};
use rusqlite::{Connection, ErrorCode};

use support::{TestDb, TestResult};

const TABLES: [&str; 15] = [
    "account_bindings",
    "accounts",
    "auth_tokens",
    "events",
    "executions",
    "grants",
    "hub_meta",
    "node_enrollments",
    "nodes",
    "principals",
    "profile_editions",
    "profiles",
    "tool_revisions",
    "tools",
    "upstreams",
];

const INDEXES: [&str; 48] = [
    "idx_account_bindings_account",
    "idx_account_bindings_upstream",
    "idx_accounts_owner",
    "idx_accounts_private_owner_slug",
    "idx_accounts_shared_slug",
    "idx_accounts_upstream",
    "idx_auth_tokens_created_by",
    "idx_auth_tokens_expires",
    "idx_auth_tokens_limits",
    "idx_auth_tokens_principal",
    "idx_auth_tokens_principal_active",
    "idx_auth_tokens_revoked",
    "idx_executions_account",
    "idx_executions_active_deadline",
    "idx_executions_active_node",
    "idx_executions_active_upstream",
    "idx_executions_caller_created",
    "idx_executions_created",
    "idx_executions_edition",
    "idx_executions_expires",
    "idx_executions_node_created",
    "idx_executions_owner_created",
    "idx_executions_profile_created",
    "idx_executions_result_expires",
    "idx_executions_tool",
    "idx_executions_upstream_created",
    "idx_grants_created_by",
    "idx_grants_edition",
    "idx_grants_exact",
    "idx_grants_global_admin",
    "idx_grants_node",
    "idx_grants_principal",
    "idx_grants_upstream",
    "idx_node_enrollments_created_by",
    "idx_node_enrollments_expires",
    "idx_node_enrollments_managed_by",
    "idx_node_enrollments_target_node",
    "idx_nodes_active_name",
    "idx_nodes_managed_by",
    "idx_principals_disabled_agents",
    "idx_principals_managed_by",
    "idx_principals_owner",
    "idx_profile_editions_archive",
    "idx_profile_editions_published_by",
    "idx_tool_revisions_account",
    "idx_tool_revisions_stage",
    "idx_tool_revisions_upstream",
    "idx_tools_created_by",
];

#[tokio::test]
async fn gate_sqlite_hygiene() -> TestResult {
    let db = TestDb::new(StorageConfig::default())?;
    db.create(|_| Ok(()))?;
    let opened = db.open(OpenMode::Offline)?;
    let result = opened.run_offline_tx(|conn| {
        for (pragma, value) in [
            ("user_version", 2),
            ("page_size", 4096),
            ("auto_vacuum", 2),
            ("foreign_keys", 1),
            ("synchronous", 2),
            ("secure_delete", 1),
            ("busy_timeout", 5000),
            ("wal_autocheckpoint", 1000),
            ("journal_size_limit", 64 * 1024 * 1024),
            ("max_page_count", 1_048_576),
            ("temp_store", 2),
            ("cache_size", -16_000),
        ] {
            assert_eq!(integer_pragma(conn, pragma)?, value, "{pragma}");
        }
        let mode: String = conn.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
        assert_eq!(mode, "wal");
        let mut stmt = conn.prepare(
            "SELECT name FROM sqlite_schema
            WHERE type = ?1 AND name NOT GLOB 'sqlite_*' ORDER BY name",
        )?;
        for (kind, expected) in [
            ("table", TABLES.as_slice()),
            ("index", INDEXES.as_slice()),
            ("trigger", &[]),
            ("view", &[]),
        ] {
            let names = stmt
                .query_map([kind], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            assert_eq!(names, expected, "{kind}");
        }
        let mut check = conn.prepare("PRAGMA foreign_key_check")?;
        assert!(check.query([])?.next()?.is_none());
        for (table, column) in [
            ("auth_tokens", "last_used_at_ms"),
            ("auth_tokens", "allowed_profiles_json"),
            ("auth_tokens", "allowed_nodes_json"),
            ("tools", "draft_json"),
            ("tools", "current_version"),
            ("profiles", "draft_bindings_json"),
            ("profiles", "published_version"),
            ("profile_editions", "disabled_at_ms"),
            ("executions", "profile_version"),
            ("executions", "result_truncated"),
            ("executions", "result_expired"),
            ("grants", "scope_kind"),
            ("grants", "scope_id"),
        ] {
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM pragma_table_info(?1) WHERE name = ?2",
                [table, column],
                |row| row.get(0),
            )?;
            assert_eq!(count, 0, "{table}.{column}");
        }
        for (index, expected_columns) in [
            (
                "idx_executions_result_expires",
                ["result_expires_at_ms", "execution_id"].as_slice(),
            ),
            (
                "idx_tool_revisions_stage",
                ["stage_expires_at_ms", "tool_id", "version"].as_slice(),
            ),
            (
                "idx_profile_editions_archive",
                ["archive_expires_at_ms", "edition_id"].as_slice(),
            ),
            (
                "idx_auth_tokens_principal",
                ["principal_id", "token_id"].as_slice(),
            ),
            (
                "idx_grants_principal",
                ["principal_id", "profile_id", "grant_id"].as_slice(),
            ),
            (
                "idx_nodes_managed_by",
                ["managed_by_principal_id", "node_id"].as_slice(),
            ),
            (
                "idx_principals_owner",
                ["owner_principal_id", "principal_id"].as_slice(),
            ),
            (
                "idx_principals_managed_by",
                ["managed_by_principal_id", "principal_id"].as_slice(),
            ),
        ] {
            let mut stmt = conn.prepare(&format!(
                "SELECT name FROM pragma_index_info('{index}') ORDER BY seqno"
            ))?;
            let columns = stmt
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            assert_eq!(columns, expected_columns, "{index}");
        }
        verify_foreign_key_indexes(conn)?;
        for table in [
            "node_enrollments",
            "nodes",
            "hub_meta",
            "profile_editions",
            "events",
        ] {
            let required: bool = conn.query_row(
                r#"SELECT "notnull" FROM pragma_table_info(?1) WHERE name = 'history_id'"#,
                [table],
                |row| row.get(0),
            )?;
            assert!(required, "{table}.history_id");
        }
        Ok::<_, StorageError>(())
    })?;
    assert!(matches!(result.checkpoint, WalCheckpointOutcome::Truncated));

    let (handle, runtime) = db.open(OpenMode::Serve)?.start_runtime()?;
    assert_eq!(handle.hub_id(), &db.id);
    assert_eq!(handle.history_id(), &db.history_id);
    assert_eq!(handle.hub_mode(), efferian_protocol::HubMode::Live);
    handle.read_snapshot(|conn| {
        assert!(conn.is_readonly("main")?);
        for (pragma, value) in [("query_only", 1), ("temp_store", 2), ("busy_timeout", 5000), ("cache_size", -2000)] {
            assert_eq!(integer_pragma(conn, pragma)?, value, "{pragma}");
        }
        let write = conn.execute("UPDATE hub_meta SET updated_at_ms = -1", []);
        assert!(matches!(write, Err(error) if error.sqlite_error_code() == Some(ErrorCode::ReadOnly)));
        Ok::<_, StorageError>(())
    }).await?;
    assert_eq!(
        fs::metadata(&db.dir)?.permissions().mode() & 0o7777,
        0o700,
        "{}",
        db.dir.display()
    );
    for path in [
        db.dir.join("hub.lock"),
        db.path(),
        db.dir.join("hub.sqlite3-wal"),
        db.dir.join("hub.sqlite3-shm"),
    ] {
        assert_eq!(
            fs::metadata(&path)?.permissions().mode() & 0o7777,
            0o600,
            "{}",
            path.display()
        );
    }
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

fn integer_pragma(conn: &Connection, pragma: &str) -> rusqlite::Result<i64> {
    conn.pragma_query_value(None, pragma, |row| row.get(0))
}

#[test]
fn v2_constraints_enforce_identity_grants_and_execution_shape() -> TestResult {
    use efferian_hub::storage::read_principal;
    use efferian_protocol::PrincipalId;
    use rusqlite::params;

    let db = TestDb::new(StorageConfig::default())?;
    db.create(|conn| {
        for name in ["alice", "bob"] {
            conn.execute("INSERT INTO principals(principal_id, kind, name, created_at_ms, updated_at_ms)
                VALUES (?1, 'member', ?1, 0, 0)", [name])?;
        }
        for statement in [
            "UPDATE principals SET allowed_node_tags_json = '[\"a\"]' WHERE principal_id = 'alice'",
            "UPDATE principals SET managed_by_principal_id = 'bob' WHERE principal_id = 'alice'",
            "UPDATE hub_meta SET mode = 'ready'",
            "INSERT INTO nodes(node_id, name, credential_hmac, created_at_ms, updated_at_ms)
             VALUES ('n0', 'node', 'h0', 0, 0)",
            "INSERT INTO nodes(node_id, name, credential_hmac, history_id, platform_os, created_at_ms, updated_at_ms)
             VALUES ('n0', 'node', 'h0', 'h', 'windows', 0, 0)",
        ] {
            assert!(constraint(conn.execute(statement, [])), "{statement}");
        }
        conn.execute("INSERT INTO nodes(node_id, name, credential_hmac, history_id, created_at_ms, updated_at_ms)
            VALUES ('n1', 'node', 'h1', 'h', 0, 0)", [])?;
        let second_node = "INSERT INTO nodes(node_id, name, credential_hmac, history_id, created_at_ms, updated_at_ms)
                           VALUES ('n2', 'node', 'h2', 'h', 0, 0)";
        assert!(constraint(conn.execute(second_node, [])));
        conn.execute("UPDATE nodes SET revoked_at_ms = 1 WHERE node_id = 'n1'", [])?;
        conn.execute(second_node, [])?;

        let insert_account = "INSERT INTO accounts(account_id, slug, owner_principal_id, visibility, kind,
                              sealed_secret_blob, created_at_ms, updated_at_ms)
                              VALUES (?1, 'account', ?2, ?3, 'secret_kv', X'01', 0, 0)";
        conn.execute(insert_account, ["a1", "alice", "private"])?;
        assert!(constraint(conn.execute(insert_account, ["a2", "alice", "private"])));
        conn.execute(insert_account, ["a2", "bob", "private"])?;
        conn.execute(insert_account, ["a3", "alice", "shared"])?;
        assert!(constraint(conn.execute(insert_account, ["a4", "bob", "shared"])));

        v2_profile_and_grant_constraints(conn)?;
        v2_execution_constraints(conn)?;
        let orchestrator = PrincipalId::new_service();
        conn.execute(
            "INSERT INTO principals(principal_id, kind, name, is_orchestrator, allowed_node_tags_json, created_at_ms, updated_at_ms)
             VALUES (?1, 'service', 'orchestrator', 1, '[\"allowed\"]', 0, 0)",
            [orchestrator.to_string()],
        )?;
        let view = read_principal(conn, orchestrator)?.ok_or("missing orchestrator")?;
        assert!(view.allowed_node_tags.contains("allowed"));
        for malformed in ["{", "[42]", "[\"INVALID TAG\"]", "[\"allowed\",\"allowed\"]"] {
            conn.execute("UPDATE principals SET allowed_node_tags_json = ?1 WHERE principal_id = ?2",
                params![malformed, orchestrator.to_string()])?;
            assert!(read_principal(conn, orchestrator).is_err(), "{malformed}");
        }
        Ok(())
    })?;
    Ok(())
}

fn constraint(result: rusqlite::Result<usize>) -> bool {
    matches!(result, Err(error) if error.sqlite_error_code() == Some(ErrorCode::ConstraintViolation))
}

// Require a full index prefix for each child key, including composite keys.
// Keep expression slots as None so later columns never shift to the left.
fn verify_foreign_key_indexes(conn: &Connection) -> rusqlite::Result<()> {
    let mut keys =
        conn.prepare(r#"SELECT id, "from" FROM pragma_foreign_key_list(?1) ORDER BY id, seq"#)?;
    let mut indexes =
        conn.prepare("SELECT name, origin FROM pragma_index_list(?1) WHERE partial = 0")?;
    let mut columns = conn.prepare("SELECT name FROM pragma_index_info(?1) ORDER BY seqno")?;
    for table in TABLES {
        let mut fks = std::collections::BTreeMap::<i64, Vec<String>>::new();
        let mut rows = keys.query([table])?;
        while let Some(row) = rows.next()? {
            fks.entry(row.get(0)?).or_default().push(row.get(1)?);
        }
        let mut rows = indexes.query([table])?;
        let mut prefixes = Vec::new();
        while let Some(row) = rows.next()? {
            let name: String = row.get(0)?;
            let origin: String = row.get(1)?;
            let names = columns
                .query_map([name], |column| column.get::<_, Option<String>>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            prefixes.push((origin, names));
        }
        for fk in fks.values() {
            if table == "hub_meta" && fk == &["gc_purging_principal_id"] {
                continue;
            }
            assert!(
                prefixes.iter().any(|(origin, cols)| {
                    let single_profile = table == "profiles"
                        && fk == &["profile_id", "active_edition_id"]
                        && origin == "pk"
                        && cols.len() == 1;
                    (single_profile || cols.len() >= fk.len())
                        && cols
                            .iter()
                            .zip(fk)
                            .all(|(col, key)| col.as_ref() == Some(key))
                }),
                "no index covers {table} {fk:?}, found {prefixes:?}"
            );
        }
    }
    Ok(())
}

fn v2_profile_and_grant_constraints(conn: &Connection) -> TestResult {
    conn.execute_batch(
        "INSERT INTO profiles(profile_id, slug, active_edition_id, last_edition_id, last_version, created_at_ms, updated_at_ms)
          VALUES ('p', 'p', 'ed', 'ed', 1, 0, 0);
         INSERT INTO profile_editions(edition_id, profile_id, history_id, version, discovery_mode,
                                      published_by, published_at_ms, bindings_json, dependencies_json)
          VALUES ('ed', 'p', 'h', 1, 'full', 'alice', 0, '[]', '{}');
         INSERT INTO upstreams(upstream_id, slug, url, registration_mode, created_at_ms, updated_at_ms)
          VALUES ('u', 'u', 'https://example.test', 'streamable_http', 0, 0);
         INSERT INTO grants(grant_id, principal_id, capability, created_by, created_at_ms)
          VALUES ('admin', 'alice', 'admin', 'alice', 0);
         INSERT INTO grants(grant_id, principal_id, profile_id, edition_id, follow, node_id, upstream_id,
                            capability, created_by, created_at_ms) VALUES
          ('exact', 'bob', 'p', 'ed', 0, 'n1', NULL, 'invoke', 'alice', 0),
          ('follow', 'bob', 'p', NULL, 1, NULL, 'u', 'invoke', 'alice', 0);",
    )?;
    let revision: u64 = conn.query_row(
        "SELECT discovery_revision FROM upstreams WHERE upstream_id = 'u'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(revision, 0);
    for statement in [
        "UPDATE upstreams SET discovery_revision = NULL",
        "UPDATE upstreams SET discovery_revision = -1",
        "UPDATE profiles SET active_edition_id = NULL",
        "UPDATE profiles SET last_edition_id = 'other'",
        "UPDATE profiles SET previous_edition_id = 'prev'",
        "UPDATE profiles SET last_version = 2",
        "UPDATE profiles SET previous_edition_id = 'ed', last_version = 2",
        "UPDATE profiles SET disabled_at_ms = 1",
        "UPDATE profiles SET deleted_at_ms = 1",
        "UPDATE grants SET node_id = 'n1' WHERE grant_id = 'admin'",
        "UPDATE grants SET capability = 'admin' WHERE grant_id = 'exact'",
        "UPDATE grants SET follow = 1 WHERE grant_id = 'exact'",
        "UPDATE grants SET follow = 0 WHERE grant_id = 'follow'",
        "UPDATE grants SET node_id = NULL WHERE grant_id = 'exact'",
        "UPDATE grants SET upstream_id = 'u' WHERE grant_id = 'exact'",
    ] {
        assert!(constraint(conn.execute(statement, [])), "{statement}");
    }
    conn.execute(
        "UPDATE profiles SET active_edition_id = NULL, disabled_at_ms = 1, deleted_at_ms = 2",
        [],
    )?;
    for grant in ["admin", "exact", "follow"] {
        let copy = "INSERT INTO grants SELECT 'copy', principal_id, profile_id, edition_id, follow,
                    node_id, upstream_id, capability, created_by, created_at_ms
                    FROM grants WHERE grant_id = ?1";
        assert!(constraint(conn.execute(copy, [grant])), "{grant}");
    }
    conn.execute(
        "UPDATE grants SET capability = 'discover' WHERE grant_id = 'exact'",
        [],
    )?;
    let unique: bool = conn.query_row(
        r#"SELECT "unique" FROM pragma_index_list('grants') WHERE name = 'idx_grants_exact'"#,
        [],
        |row| row.get(0),
    )?;
    assert!(unique);
    let definition: String = conn.query_row(
        "SELECT sql FROM sqlite_schema WHERE name = 'idx_grants_exact'",
        [],
        |row| row.get(0),
    )?;
    assert!(definition.split_whitespace().collect::<String>().contains(
        "grants(principal_id,coalesce(profile_id,''),coalesce(edition_id,''),follow,coalesce(node_id,''),coalesce(upstream_id,''),capability)"
    ));
    Ok(())
}

fn v2_execution_constraints(conn: &Connection) -> TestResult {
    conn.execute_batch(
        "INSERT INTO tools(tool_id, slug, kind, created_by, last_version, created_at_ms, updated_at_ms)
          VALUES ('tool', 'demo', 'command', 'alice', 1, 0, 0);
         INSERT INTO tool_revisions(tool_id, version, definition_digest, input_schema_sha256,
                                     created_at_ms, stage_expires_at_ms, definition_json)
          VALUES ('tool', 1, 'digest', 'schema', 0, 1000, '{}');",
    )?;
    let insert = "INSERT INTO executions(execution_id, invoke_kind, origin_history_id, request_id, request_digest,
        caller_principal_id, caller_token_id, tool_id, tool_version, public_name, executor_kind,
        node_id, node_session_epoch, state, deadline_at_ms, created_at_ms, result_expires_at_ms, expires_at_ms)
        VALUES (?1, 'tool_test', ?2, 'request', 'digest', ?3, 'token', 'tool', 1, 'demo', 'node', 'n1', 1, 'accepted', 1, 0, 1, 2)";
    conn.execute(insert, ["e1", "h", "alice"])?;
    assert!(constraint(conn.execute(insert, ["e2", "h", "alice"])));
    conn.execute(insert, ["e2", "h", "bob"])?;
    conn.execute(insert, ["e3", "h2", "alice"])?;
    for assignment in [
        "tool_version = 2",
        "revision = 0",
        "node_session_epoch = NULL",
        "upstream_id = 'u'",
        "executor_kind = 'upstream'",
        "invoke_kind = 'profile'",
        "state = 'failed'",
        "account_id = 'a1'",
        "credential_version = 1",
        "account_id = 'a1', credential_version = 0",
        "result_status = 'available'",
        "sealed_result_blob = X'01', result_bytes = 1",
        "sealed_result_blob = X'01', result_bytes = 2, result_status = 'available'",
    ] {
        let statement = format!("UPDATE executions SET {assignment} WHERE execution_id = 'e1'");
        assert!(constraint(conn.execute(&statement, [])), "{statement}");
    }
    conn.execute(
        "UPDATE executions SET account_id = 'a1', credential_version = 1, state = 'succeeded',
         finished_at_ms = 1, sealed_result_blob = X'01', result_bytes = 1, result_status = 'available'
         WHERE execution_id = 'e1'",
        [],
    )?;
    Ok(())
}
