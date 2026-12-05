CREATE TABLE meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE audit (
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    event TEXT NOT NULL,
    sub TEXT,
    jti TEXT,
    tool TEXT,
    profile_id TEXT,
    tier TEXT,
    outcome TEXT NOT NULL,
    code TEXT,
    duration_ms INTEGER,
    detail TEXT
);

CREATE INDEX audit_at ON audit (at);
CREATE INDEX audit_profile_id ON audit (profile_id);

CREATE TABLE status (
    body TEXT NOT NULL
);

CREATE TABLE tool_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256 TEXT NOT NULL,
    taken_at TEXT NOT NULL,
    profile TEXT NOT NULL,
    variant TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL
);

CREATE TABLE desired_sets (
    version INTEGER PRIMARY KEY AUTOINCREMENT,
    provider TEXT NOT NULL,
    body TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL,
    restored_from INTEGER
);

CREATE TABLE profile_checks (
    profile_id TEXT PRIMARY KEY,
    version INTEGER NOT NULL,
    at TEXT NOT NULL,
    ok INTEGER CHECK (ok IN (0, 1)),
    identity TEXT
);
