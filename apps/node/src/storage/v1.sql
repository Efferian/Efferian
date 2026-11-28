CREATE TABLE node_meta (
    id             INTEGER PRIMARY KEY CHECK (id = 1),
    node_id        TEXT    NOT NULL,
    hub_url        TEXT    NOT NULL,
    hub_id         TEXT    NOT NULL,
    enrolled_at_ms INTEGER NOT NULL
);

-- 2. Квитанции запусков (СТРОГО метаданные! 0 входящих секретов и 0 stdout_blob/stderr_blob на диске!)
CREATE TABLE execution_receipts (
    execution_id   TEXT    PRIMARY KEY,
    state          TEXT    NOT NULL CHECK (state IN ('running', 'succeeded', 'failed', 'cancelled', 'timed_out', 'unknown')),
    exit_code      INTEGER,
    error_code     TEXT,
    error_message  TEXT,
    truncated      INTEGER NOT NULL DEFAULT 0 CHECK (truncated IN (0, 1)),
    acked_by_hub   INTEGER NOT NULL DEFAULT 0 CHECK (acked_by_hub IN (0, 1)),
    started_at_ms  INTEGER NOT NULL,
    finished_at_ms INTEGER,
    expires_at_ms  INTEGER NOT NULL
);
CREATE INDEX idx_receipts_unacked ON execution_receipts(acked_by_hub) WHERE acked_by_hub = 0;
CREATE INDEX idx_receipts_expires ON execution_receipts(expires_at_ms);
