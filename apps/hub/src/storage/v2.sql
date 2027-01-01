CREATE TABLE hub_meta (
    id                        INTEGER PRIMARY KEY CHECK (id = 1),
    hub_id                    TEXT    NOT NULL,
    history_id                TEXT    NOT NULL,
    mode                      TEXT    NOT NULL CHECK (mode IN ('live', 'snapshot', 'recovery')),
    access_revision           INTEGER NOT NULL DEFAULT 0 CHECK (access_revision >= 0),
    active_key_id             INTEGER NOT NULL DEFAULT 1,
    master_key_fingerprint    TEXT    NOT NULL,
    gc_purging_principal_id   TEXT REFERENCES principals(principal_id) ON DELETE SET NULL,
    history_floor_seq         INTEGER NOT NULL DEFAULT 0,
    events_pruned_through_seq INTEGER NOT NULL DEFAULT 0,
    events_head_seq           INTEGER NOT NULL DEFAULT 0,
    created_at_ms             INTEGER NOT NULL,
    updated_at_ms             INTEGER NOT NULL
);

CREATE TABLE principals (
    principal_id            TEXT    PRIMARY KEY NOT NULL,
    kind                    TEXT    NOT NULL CHECK (kind IN ('admin', 'member', 'agent', 'service')),
    name                    TEXT    NOT NULL UNIQUE,
    owner_principal_id      TEXT    REFERENCES principals(principal_id) ON DELETE RESTRICT,
    managed_by_principal_id TEXT    REFERENCES principals(principal_id) ON DELETE RESTRICT,
    inherit_owner_bindings  INTEGER NOT NULL DEFAULT 0 CHECK (inherit_owner_bindings IN (0, 1)),
    is_orchestrator         INTEGER NOT NULL DEFAULT 0 CHECK (is_orchestrator IN (0, 1)),
    allowed_node_tags_json  TEXT    NOT NULL DEFAULT '[]',
    observe_executions      INTEGER NOT NULL DEFAULT 0 CHECK (observe_executions IN (0, 1)),
    disabled_at_ms          INTEGER,
    created_at_ms           INTEGER NOT NULL,
    updated_at_ms           INTEGER NOT NULL,
    CHECK (owner_principal_id IS NULL OR kind = 'agent'),
    CHECK (managed_by_principal_id IS NULL OR kind = 'agent'),
    CHECK (inherit_owner_bindings = 0 OR (kind = 'agent' AND owner_principal_id IS NOT NULL)),
    CHECK (is_orchestrator = 0 OR kind = 'service'),
    CHECK (allowed_node_tags_json = '[]' OR is_orchestrator = 1),
    CHECK (observe_executions = 0 OR kind = 'service')
);
CREATE INDEX idx_principals_owner ON principals(owner_principal_id, principal_id);
CREATE INDEX idx_principals_managed_by ON principals(managed_by_principal_id, principal_id);
CREATE INDEX idx_principals_disabled_agents
    ON principals(disabled_at_ms, principal_id)
    WHERE kind = 'agent' AND managed_by_principal_id IS NOT NULL AND disabled_at_ms IS NOT NULL;

CREATE TABLE auth_tokens (
    token_id              TEXT    PRIMARY KEY NOT NULL,
    principal_id          TEXT    NOT NULL REFERENCES principals(principal_id) ON DELETE CASCADE,
    created_by            TEXT    NOT NULL REFERENCES principals(principal_id) ON DELETE RESTRICT,
    label                 TEXT    NOT NULL,
    key_id                INTEGER NOT NULL DEFAULT 1,
    verifier_hmac         TEXT    NOT NULL UNIQUE,
    max_capability        TEXT    CHECK (max_capability IN ('discover', 'invoke', 'admin')),
    limits_json           TEXT    CHECK (limits_json IS NULL OR
                                        (json_valid(limits_json) AND json_type(limits_json) = 'array')),
    withhold_sensitive    INTEGER NOT NULL DEFAULT 0 CHECK (withhold_sensitive IN (0, 1)),
    expires_at_ms         INTEGER,
    revoked_at_ms         INTEGER,
    created_at_ms         INTEGER NOT NULL
);
CREATE INDEX idx_auth_tokens_created_by ON auth_tokens(created_by);
CREATE INDEX idx_auth_tokens_principal ON auth_tokens(principal_id, token_id);
CREATE INDEX idx_auth_tokens_principal_active
    ON auth_tokens(principal_id, expires_at_ms)
    WHERE revoked_at_ms IS NULL;
CREATE INDEX idx_auth_tokens_expires ON auth_tokens(expires_at_ms) WHERE expires_at_ms IS NOT NULL;
CREATE INDEX idx_auth_tokens_revoked ON auth_tokens(revoked_at_ms) WHERE revoked_at_ms IS NOT NULL;
CREATE INDEX idx_auth_tokens_limits
    ON auth_tokens(token_id)
    WHERE limits_json IS NOT NULL AND limits_json != '[]';

CREATE TABLE node_enrollments (
    enrollment_id           TEXT    PRIMARY KEY NOT NULL,
    key_id                  INTEGER NOT NULL DEFAULT 1,
    verifier_hmac           TEXT    NOT NULL UNIQUE,
    history_id              TEXT    NOT NULL,
    target_node_name        TEXT,
    target_node_id          TEXT    REFERENCES nodes(node_id) ON DELETE CASCADE,
    tags_json               TEXT    NOT NULL DEFAULT '[]',
    managed_by_principal_id TEXT    REFERENCES principals(principal_id) ON DELETE RESTRICT,
    created_by              TEXT    NOT NULL REFERENCES principals(principal_id) ON DELETE RESTRICT,
    expires_at_ms           INTEGER NOT NULL,
    consumed_at_ms          INTEGER,
    revoked_at_ms           INTEGER,
    created_at_ms           INTEGER NOT NULL,
    CHECK ((target_node_name IS NOT NULL AND target_node_id IS NULL)
        OR (target_node_name IS NULL AND target_node_id IS NOT NULL))
);
CREATE INDEX idx_node_enrollments_expires ON node_enrollments(expires_at_ms);
CREATE INDEX idx_node_enrollments_target_node ON node_enrollments(target_node_id);
CREATE INDEX idx_node_enrollments_created_by ON node_enrollments(created_by);
CREATE INDEX idx_node_enrollments_managed_by ON node_enrollments(managed_by_principal_id);

CREATE TABLE nodes (
    node_id                   TEXT    PRIMARY KEY NOT NULL,
    name                      TEXT    NOT NULL,
    key_id                    INTEGER NOT NULL DEFAULT 1,
    history_id                TEXT    NOT NULL,
    credential_hmac           TEXT    NOT NULL UNIQUE,
    session_epoch             INTEGER NOT NULL DEFAULT 0,
    tags_json                 TEXT    NOT NULL DEFAULT '[]',
    managed_by_principal_id   TEXT    REFERENCES principals(principal_id) ON DELETE RESTRICT,
    platform_os               TEXT    CHECK (platform_os IS NULL OR platform_os IN ('linux', 'macos')),
    platform_arch             TEXT,
    allowed_cwd_roots_json    TEXT    NOT NULL DEFAULT '[]',
    max_concurrent_executions INTEGER,
    last_connected_at_ms      INTEGER,
    last_disconnected_at_ms   INTEGER,
    revoked_at_ms             INTEGER,
    created_at_ms             INTEGER NOT NULL,
    updated_at_ms             INTEGER NOT NULL
);
CREATE UNIQUE INDEX idx_nodes_active_name ON nodes(name) WHERE revoked_at_ms IS NULL;
CREATE INDEX idx_nodes_managed_by ON nodes(managed_by_principal_id, node_id);

CREATE TABLE upstreams (
    upstream_id           TEXT    PRIMARY KEY NOT NULL,
    slug                  TEXT    NOT NULL UNIQUE,
    url                   TEXT    NOT NULL,
    registration_mode     TEXT    NOT NULL,
    context_approved      INTEGER NOT NULL DEFAULT 0 CHECK (context_approved IN (0, 1)),
    config_version        INTEGER NOT NULL DEFAULT 1 CHECK (config_version > 0),
    discovery_revision    INTEGER NOT NULL DEFAULT 0 CHECK (discovery_revision >= 0),
    discovered_at_ms      INTEGER,
    disabled_at_ms        INTEGER,
    created_at_ms         INTEGER NOT NULL,
    updated_at_ms         INTEGER NOT NULL,
    headers_template_json TEXT    NOT NULL DEFAULT '{}',
    discovered_tools_json TEXT    NOT NULL DEFAULT '[]'
);

CREATE TABLE accounts (
    account_id         TEXT    PRIMARY KEY NOT NULL,
    slug               TEXT    NOT NULL,
    owner_principal_id TEXT    NOT NULL REFERENCES principals(principal_id) ON DELETE RESTRICT,
    visibility         TEXT    NOT NULL CHECK (visibility IN ('private', 'shared')),
    kind               TEXT    NOT NULL CHECK (kind IN ('http_auth', 'ssh_key', 'secret_kv')),
    upstream_id        TEXT    REFERENCES upstreams(upstream_id) ON DELETE RESTRICT,
    secret_version     INTEGER NOT NULL DEFAULT 1 CHECK (secret_version > 0),
    disabled_at_ms     INTEGER,
    created_at_ms      INTEGER NOT NULL,
    updated_at_ms      INTEGER NOT NULL,
    sealed_secret_blob BLOB    NOT NULL,
    CHECK (upstream_id IS NULL OR kind = 'http_auth')
);
CREATE UNIQUE INDEX idx_accounts_shared_slug ON accounts(slug) WHERE visibility = 'shared';
CREATE UNIQUE INDEX idx_accounts_private_owner_slug ON accounts(owner_principal_id, slug) WHERE visibility = 'private';
CREATE INDEX idx_accounts_owner ON accounts(owner_principal_id);
CREATE INDEX idx_accounts_upstream ON accounts(upstream_id);

CREATE TABLE account_bindings (
    principal_id  TEXT    NOT NULL REFERENCES principals(principal_id) ON DELETE CASCADE,
    upstream_id   TEXT    NOT NULL REFERENCES upstreams(upstream_id) ON DELETE RESTRICT,
    account_id    TEXT    NOT NULL REFERENCES accounts(account_id) ON DELETE RESTRICT,
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY (principal_id, upstream_id)
);
CREATE INDEX idx_account_bindings_upstream ON account_bindings(upstream_id);
CREATE INDEX idx_account_bindings_account ON account_bindings(account_id);

CREATE TABLE tools (
    tool_id         TEXT    PRIMARY KEY NOT NULL,
    slug            TEXT    NOT NULL UNIQUE,
    kind            TEXT    NOT NULL CHECK (kind IN ('command', 'script', 'http', 'ssh', 'upstream_ref')),
    created_by      TEXT    NOT NULL REFERENCES principals(principal_id) ON DELETE RESTRICT,
    last_version    INTEGER NOT NULL CHECK (last_version > 0),
    deleted_at_ms   INTEGER CHECK (deleted_at_ms IS NULL OR disabled_at_ms IS NOT NULL),
    disabled_at_ms  INTEGER,
    created_at_ms   INTEGER NOT NULL,
    updated_at_ms   INTEGER NOT NULL
);
CREATE INDEX idx_tools_created_by ON tools(created_by);

CREATE TABLE tool_revisions (
    tool_id             TEXT    NOT NULL REFERENCES tools(tool_id) ON DELETE RESTRICT,
    version             INTEGER NOT NULL CHECK (version > 0),
    definition_digest   TEXT    NOT NULL,
    input_schema_sha256 TEXT    NOT NULL,
    upstream_id         TEXT    REFERENCES upstreams(upstream_id) ON DELETE RESTRICT,
    contract_digest     TEXT,
    account_id          TEXT    REFERENCES accounts(account_id) ON DELETE RESTRICT,
    created_at_ms       INTEGER NOT NULL,
    stage_expires_at_ms INTEGER NOT NULL,
    definition_json     TEXT    NOT NULL,
    PRIMARY KEY (tool_id, version),
    CHECK ((upstream_id IS NULL) = (contract_digest IS NULL))
);
CREATE INDEX idx_tool_revisions_stage ON tool_revisions(stage_expires_at_ms, tool_id, version);
CREATE INDEX idx_tool_revisions_upstream ON tool_revisions(upstream_id);
CREATE INDEX idx_tool_revisions_account ON tool_revisions(account_id);

CREATE TABLE profiles (
    profile_id          TEXT    PRIMARY KEY NOT NULL,
    slug                TEXT    NOT NULL UNIQUE,
    active_edition_id   TEXT,
    last_edition_id     TEXT    NOT NULL,
    previous_edition_id TEXT,
    last_version        INTEGER NOT NULL CHECK (last_version > 0),
    deleted_at_ms       INTEGER CHECK (deleted_at_ms IS NULL OR disabled_at_ms IS NOT NULL),
    disabled_at_ms      INTEGER,
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL,
    CHECK ((active_edition_id IS NULL AND disabled_at_ms IS NOT NULL)
        OR (active_edition_id IS NOT NULL AND active_edition_id = last_edition_id AND disabled_at_ms IS NULL)),
    CHECK ((last_version = 1 AND previous_edition_id IS NULL)
        OR (last_version > 1 AND previous_edition_id IS NOT NULL AND previous_edition_id != last_edition_id)),
    FOREIGN KEY (profile_id, active_edition_id)
        REFERENCES profile_editions(profile_id, edition_id) ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE profile_editions (
    edition_id            TEXT    PRIMARY KEY NOT NULL,
    profile_id            TEXT    NOT NULL REFERENCES profiles(profile_id) ON DELETE RESTRICT,
    history_id            TEXT    NOT NULL,
    version               INTEGER NOT NULL CHECK (version > 0),
    discovery_mode        TEXT    NOT NULL CHECK (discovery_mode IN ('full', 'curated', 'search')),
    published_by          TEXT    NOT NULL REFERENCES principals(principal_id) ON DELETE RESTRICT,
    published_at_ms       INTEGER NOT NULL,
    archive_expires_at_ms INTEGER,
    bindings_json         TEXT    NOT NULL,
    dependencies_json     TEXT    NOT NULL,
    UNIQUE (profile_id, edition_id),
    UNIQUE (profile_id, version)
);
CREATE INDEX idx_profile_editions_published_by ON profile_editions(published_by);
CREATE INDEX idx_profile_editions_archive ON profile_editions(archive_expires_at_ms, edition_id)
    WHERE archive_expires_at_ms IS NOT NULL;

CREATE TABLE grants (
    grant_id      TEXT    PRIMARY KEY NOT NULL,
    principal_id  TEXT    NOT NULL REFERENCES principals(principal_id) ON DELETE CASCADE,
    profile_id    TEXT    REFERENCES profiles(profile_id) ON DELETE RESTRICT,
    edition_id    TEXT,
    follow        INTEGER NOT NULL DEFAULT 0 CHECK (follow IN (0, 1)),
    node_id       TEXT    REFERENCES nodes(node_id) ON DELETE RESTRICT,
    upstream_id   TEXT    REFERENCES upstreams(upstream_id) ON DELETE RESTRICT,
    capability    TEXT    NOT NULL CHECK (capability IN ('discover', 'invoke', 'admin')),
    created_by    TEXT    NOT NULL REFERENCES principals(principal_id) ON DELETE RESTRICT,
    created_at_ms INTEGER NOT NULL,
    FOREIGN KEY (profile_id, edition_id) REFERENCES profile_editions(profile_id, edition_id) ON DELETE RESTRICT,
    CHECK ((capability = 'admin' AND profile_id IS NULL AND edition_id IS NULL AND follow = 0
            AND node_id IS NULL AND upstream_id IS NULL)
        OR (capability IN ('discover', 'invoke') AND profile_id IS NOT NULL
            AND ((edition_id IS NOT NULL AND follow = 0) OR (edition_id IS NULL AND follow = 1))
            AND ((node_id IS NOT NULL) <> (upstream_id IS NOT NULL))))
);
CREATE UNIQUE INDEX idx_grants_exact ON grants(
    principal_id, coalesce(profile_id,''), coalesce(edition_id,''), follow,
    coalesce(node_id,''), coalesce(upstream_id,''), capability
);
CREATE INDEX idx_grants_principal ON grants(principal_id, profile_id, grant_id);
CREATE INDEX idx_grants_created_by ON grants(created_by);
CREATE INDEX idx_grants_edition ON grants(profile_id, edition_id);
CREATE INDEX idx_grants_node ON grants(node_id);
CREATE INDEX idx_grants_upstream ON grants(upstream_id);
CREATE INDEX idx_grants_global_admin ON grants(principal_id) WHERE capability = 'admin';

CREATE TABLE executions (
    execution_id           TEXT    PRIMARY KEY NOT NULL,
    invoke_kind            TEXT    NOT NULL CHECK (invoke_kind IN ('profile', 'tool_test')),
    origin_history_id      TEXT    NOT NULL,
    request_id             TEXT    NOT NULL,
    request_digest         TEXT    NOT NULL,
    caller_principal_id    TEXT    NOT NULL REFERENCES principals(principal_id) ON DELETE RESTRICT,
    owner_at_accept        TEXT    REFERENCES principals(principal_id) ON DELETE RESTRICT,
    caller_token_id        TEXT    NOT NULL,
    revision               INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
    profile_id             TEXT,
    edition_id             TEXT,
    tool_id                TEXT    NOT NULL,
    tool_version           INTEGER NOT NULL,
    public_name            TEXT    NOT NULL,
    executor_kind          TEXT    NOT NULL CHECK (executor_kind IN ('node', 'upstream')),
    node_id                TEXT    REFERENCES nodes(node_id) ON DELETE RESTRICT,
    node_session_epoch     INTEGER,
    upstream_id            TEXT    REFERENCES upstreams(upstream_id) ON DELETE RESTRICT,
    account_id             TEXT    REFERENCES accounts(account_id) ON DELETE RESTRICT,
    credential_version     INTEGER,
    state                  TEXT    NOT NULL CHECK (state IN (
                               'accepted', 'running', 'succeeded', 'failed',
                               'cancelled', 'timed_out', 'unknown'
                           )),
    cancel_requested_at_ms INTEGER,
    late_receipt_at_ms     INTEGER,
    result_bytes           INTEGER NOT NULL DEFAULT 0,
    result_status          TEXT    NOT NULL DEFAULT 'none'
                                  CHECK (result_status IN ('available', 'expired', 'lost', 'none')),
    deadline_at_ms         INTEGER NOT NULL,
    started_at_ms          INTEGER,
    finished_at_ms         INTEGER,
    created_at_ms          INTEGER NOT NULL,
    result_expires_at_ms   INTEGER NOT NULL,
    expires_at_ms          INTEGER NOT NULL,
    summary_json           TEXT    NOT NULL DEFAULT '{"truncated":false,"stdout_truncated":false,"stderr_truncated":false}',
    sealed_result_blob     BLOB,
    UNIQUE (origin_history_id, caller_principal_id, request_id),
    FOREIGN KEY (profile_id, edition_id) REFERENCES profile_editions(profile_id, edition_id) ON DELETE RESTRICT,
    FOREIGN KEY (tool_id, tool_version) REFERENCES tool_revisions(tool_id, version) ON DELETE RESTRICT,
    CHECK ((invoke_kind = 'profile' AND profile_id IS NOT NULL AND edition_id IS NOT NULL)
        OR (invoke_kind = 'tool_test' AND profile_id IS NULL AND edition_id IS NULL)),
    CHECK ((account_id IS NULL AND credential_version IS NULL)
        OR (account_id IS NOT NULL AND credential_version IS NOT NULL AND credential_version > 0)),
    CHECK ((state IN ('accepted', 'running')) = (finished_at_ms IS NULL)),
    CHECK ((result_status = 'available') = (sealed_result_blob IS NOT NULL)),
    CHECK ((executor_kind = 'node' AND node_id IS NOT NULL AND node_session_epoch IS NOT NULL AND upstream_id IS NULL)
        OR (executor_kind = 'upstream' AND upstream_id IS NOT NULL AND node_id IS NULL AND node_session_epoch IS NULL)),
    CHECK ((sealed_result_blob IS NULL AND result_bytes = 0)
        OR (sealed_result_blob IS NOT NULL AND result_bytes = length(sealed_result_blob) AND result_bytes > 0))
);
CREATE INDEX idx_executions_caller_created ON executions(caller_principal_id, created_at_ms DESC);
CREATE INDEX idx_executions_owner_created ON executions(owner_at_accept, created_at_ms DESC);
CREATE INDEX idx_executions_profile_created ON executions(profile_id, created_at_ms DESC);
CREATE INDEX idx_executions_edition ON executions(profile_id, edition_id);
CREATE INDEX idx_executions_tool ON executions(tool_id, tool_version);
CREATE INDEX idx_executions_node_created ON executions(node_id, created_at_ms DESC);
CREATE INDEX idx_executions_upstream_created ON executions(upstream_id, created_at_ms DESC);
CREATE INDEX idx_executions_account ON executions(account_id);
CREATE INDEX idx_executions_created ON executions(created_at_ms DESC);
CREATE INDEX idx_executions_active_node ON executions(node_id, state) WHERE state IN ('accepted', 'running');
CREATE INDEX idx_executions_active_upstream ON executions(upstream_id, caller_principal_id) WHERE executor_kind = 'upstream' AND state IN ('accepted', 'running');
CREATE INDEX idx_executions_active_deadline ON executions(deadline_at_ms) WHERE state IN ('accepted', 'running');
CREATE INDEX idx_executions_result_expires ON executions(result_expires_at_ms, execution_id) WHERE sealed_result_blob IS NOT NULL;
CREATE INDEX idx_executions_expires ON executions(expires_at_ms);

CREATE TABLE events (
    seq                      INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id                 TEXT    NOT NULL UNIQUE,
    history_id               TEXT    NOT NULL,
    origin_history_id        TEXT,
    kind                     TEXT    NOT NULL,
    aggregate_type           TEXT    NOT NULL,
    aggregate_id             TEXT    NOT NULL,
    actor_id                 TEXT    NOT NULL,
    owner_principal_id       TEXT,
    caller_principal_id      TEXT,
    owner_at_accept          TEXT,
    profile_id               TEXT,
    edition_id               TEXT,
    node_id                  TEXT,
    upstream_id              TEXT,
    revision                 INTEGER,
    created_at_ms            INTEGER NOT NULL,
    expires_at_ms            INTEGER NOT NULL,
    payload_json             TEXT    NOT NULL DEFAULT '{}'
);
