-- Bastion operations schema. Every statement is idempotent so startup can
-- safely run initialization more than once. Timestamps are UTC ISO-8601 text.

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    username TEXT,
    role TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT,
    totp_verified INTEGER NOT NULL DEFAULT 0 CHECK (totp_verified IN (0, 1)),
    success INTEGER NOT NULL CHECK (success IN (0, 1)),
    status_code INTEGER,
    output_excerpt TEXT,
    correlation_id TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log (ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_log (user_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_correlation ON audit_log (correlation_id);

CREATE TRIGGER IF NOT EXISTS audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TABLE IF NOT EXISTS pending_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL,
    role TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    preconditions TEXT NOT NULL,
    summary TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    attempts INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_pending_expiry ON pending_actions (expires_at);
CREATE INDEX IF NOT EXISTS idx_pending_user ON pending_actions (user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS used_totp (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    code_hash TEXT NOT NULL,
    used_at TEXT NOT NULL,
    UNIQUE (user_id, code_hash)
);

CREATE INDEX IF NOT EXISTS idx_used_totp_time ON used_totp (used_at);

CREATE TABLE IF NOT EXISTS roles (
    user_id INTEGER PRIMARY KEY,
    role TEXT NOT NULL CHECK (role IN ('viewer', 'operator')),
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL CHECK (status IN ('firing', 'resolved')),
    severity TEXT NOT NULL DEFAULT 'unknown',
    summary TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    starts_at TEXT,
    labels TEXT NOT NULL DEFAULT '{}',
    annotations TEXT NOT NULL DEFAULT '{}',
    container TEXT,
    source_url TEXT NOT NULL DEFAULT '',
    chat_id INTEGER,
    message_id INTEGER,
    acknowledged_by INTEGER,
    acknowledged_at TEXT,
    silenced_until TEXT,
    last_notified_at TEXT,
    resolution_notified_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts (status, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_fingerprint ON alerts (fingerprint);

CREATE TABLE IF NOT EXISTS silences (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL REFERENCES alerts (id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    until TEXT NOT NULL,
    created_by INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_silences_until ON silences (until);

-- Atomic per-fingerprint delivery claims. A row exists only while a Telegram
-- notification is in flight, so concurrent Alertmanager retries cannot post
-- the same card twice. Stale claims are replaced after the configured window.
CREATE TABLE IF NOT EXISTS alert_delivery_claims (
    fingerprint TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('firing', 'resolved')),
    claimed_at TEXT NOT NULL,
    PRIMARY KEY (fingerprint, kind),
    FOREIGN KEY (fingerprint) REFERENCES alerts (fingerprint) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_delivery_claims_age ON alert_delivery_claims (claimed_at);
