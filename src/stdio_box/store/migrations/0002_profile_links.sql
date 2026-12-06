CREATE TABLE profile_links (
    profile_id TEXT PRIMARY KEY,
    purpose    TEXT NOT NULL CHECK (purpose IN ('create', 'rotate')),
    link_id    TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    draft      TEXT NOT NULL
);
