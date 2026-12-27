CREATE TABLE node_meta (
    id             INTEGER PRIMARY KEY CHECK (id = 1),
    node_id        TEXT    NOT NULL,
    hub_url        TEXT    NOT NULL,
    hub_id         TEXT    NOT NULL,
    history_id     TEXT    NOT NULL,
    enrolled_at_ms INTEGER NOT NULL
);

-- Execution receipts contain metadata only. Tool output and secrets stay out of SQLite.
CREATE TABLE execution_receipts (
    execution_id             TEXT    PRIMARY KEY NOT NULL,
    origin_history_id        TEXT    NOT NULL,
    caller_principal_id      TEXT    NOT NULL,
    request_id               TEXT    NOT NULL,
    state                    TEXT    NOT NULL CHECK (state IN ('running', 'succeeded', 'failed', 'cancelled', 'timed_out', 'unknown')),
    exit_code                INTEGER,
    http_status              INTEGER,
    error_code               TEXT,
    loss_reason              TEXT,
    effect_may_have_occurred INTEGER CHECK (effect_may_have_occurred IN (0, 1)),
    acked_by_hub             INTEGER NOT NULL DEFAULT 0 CHECK (acked_by_hub IN (0, 1)),
    started_at_ms            INTEGER NOT NULL,
    finished_at_ms           INTEGER,
    expires_at_ms            INTEGER NOT NULL,
    UNIQUE (origin_history_id, caller_principal_id, request_id),
    CHECK ((state = 'running' AND acked_by_hub = 0 AND finished_at_ms IS NULL)
        OR (state <> 'running' AND finished_at_ms IS NOT NULL AND effect_may_have_occurred IS NOT NULL))
);
CREATE INDEX idx_receipts_unacked ON execution_receipts(acked_by_hub) WHERE acked_by_hub = 0;
CREATE INDEX idx_receipts_expires ON execution_receipts(expires_at_ms);
