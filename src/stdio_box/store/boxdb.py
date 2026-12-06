"""SQLite that stdio-box keeps for itself: audit, status, snapshots, checks.

Profile secrets and bindings live in keystone-secrets. This file is still
``box.sqlite3``. A previous file that holds ``profile_secrets`` is renamed
aside and is not read.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import sqlite3
import threading
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from stdio_box.store import audit
from stdio_box.store.db import DB_NAME, connect, enable_wal, secure_files
from stdio_box.store.migrate import migrate

TOOL_SNAPSHOTS_KEPT = 5

logger = logging.getLogger("stdio_box.store")

_DEFAULT_RETENTION_DAYS = 30


@dataclass(frozen=True)
class ProfileCheck:
    profile_id: str
    version: int
    at: str
    ok: bool | None
    identity: str | None


@dataclass(frozen=True)
class ToolSnapshot:
    """One stored ``tools/list`` snapshot. ``body`` is empty in listings."""

    id: int
    sha256: str
    taken_at: str
    profile: str
    variant: str
    subject: str
    body: str


@dataclass(frozen=True)
class DesiredVersion:
    """One stored version of the profile set. ``body`` is empty in listings."""

    version: int
    sha256: str
    created_at: str
    created_by: str
    restored_from: int | None
    body: str


@dataclass(frozen=True)
class ProfileLink:
    """Index row for one live form link. ``draft`` is the link context."""

    profile_id: str
    purpose: str
    link_id: str
    expires_at: str
    created_by: str
    created_at: str
    draft: dict


def open_box_db(data_dir: Path | str, clock: Callable[[], datetime] | None = None) -> BoxDb:
    """Open ``box.sqlite3``, retiring a pre-library file before migration."""
    tick = clock or (lambda: datetime.now(timezone.utc))
    directory = Path(data_dir)
    _retire_previous(directory, tick())
    path = directory / DB_NAME
    conn = connect(path)
    try:
        migrate(conn, directory, tick())
    except Exception:
        conn.close()
        raise
    enable_wal(conn, path)
    database = BoxDb(directory, conn, path, tick)
    database._ensure_local_key()
    secure_files(path)
    return database


def retention_days() -> int:
    raw = os.environ.get("BOX_AUDIT_RETENTION_DAYS", str(_DEFAULT_RETENTION_DAYS))
    try:
        days = int(raw)
    except ValueError as exc:
        raise ValueError("BOX_AUDIT_RETENTION_DAYS must be an integer") from exc
    if days < 1:
        raise ValueError("BOX_AUDIT_RETENTION_DAYS must be positive")
    return days


class BoxDb:
    """Synchronous store under one lock. Async callers use a worker thread."""

    def __init__(
        self,
        data_dir: Path,
        conn: sqlite3.Connection,
        path: Path,
        clock: Callable[[], datetime],
    ) -> None:
        self._data_dir = data_dir
        self._conn = conn
        self.path = path
        self._clock = clock
        self._lock = threading.Lock()
        self._local_key = b""
        self.field_names: set[str] = set()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def revision(self) -> int:
        with self._lock:
            return self._revision()

    def bump_revision(self) -> None:
        with self._transaction():
            self._bump_revision()

    def schema_version(self) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM meta WHERE key = 'schema_version'"
            ).fetchone()
            return 0 if row is None else int(row["value"])

    def record(
        self,
        event: str,
        *,
        sub: str | None = None,
        jti: str | None = None,
        tool: str | None = None,
        profile_id: str | None = None,
        tier: str | None = None,
        outcome: str,
        code: str | None = None,
        duration_ms: int | None = None,
        detail: dict | None = None,
    ) -> str | None:
        """Write one audit row. This does not bump ``meta.revision``."""
        with self._transaction():
            return audit.record(
                self._conn,
                audit_key=self._local_key,
                field_names=self.field_names,
                now=self._now(),
                event=event,
                sub=sub,
                jti=jti,
                tool=tool,
                profile_id=profile_id,
                tier=tier,
                outcome=outcome,
                code=code,
                duration_ms=duration_ms,
                detail=detail,
            )

    def purge(self, now: datetime | None = None) -> int:
        moment = self._clock() if now is None else now
        with self._transaction():
            return audit.purge(self._conn, now=moment, retention_days=retention_days())

    def list_audit(
        self,
        *,
        since: str | None = None,
        profile_id: str | None = None,
        event: str | None = None,
    ) -> list[dict]:
        with self._lock:
            return audit.list_events(self._conn, since=since, profile_id=profile_id, event=event)

    def write_status(self, body: dict) -> None:
        """Replace the status row. This does not bump ``meta.revision``."""
        encoded = json.dumps(body, sort_keys=True, separators=(",", ":"))
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute("DELETE FROM status")
                self._conn.execute("INSERT INTO status (body) VALUES (?)", (encoded,))
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
            secure_files(self.path)

    def read_status(self) -> dict | None:
        with self._lock:
            row = self._conn.execute("SELECT body FROM status LIMIT 1").fetchone()
            if row is None:
                return None
            loaded = json.loads(row["body"])
            if isinstance(loaded, dict):
                return loaded
            return {"status": loaded}

    def put_tool_snapshot(
        self,
        body: str,
        *,
        sha256: str,
        taken_at: str,
        profile: str,
        variant: str,
        subject: str,
        keep: int = TOOL_SNAPSHOTS_KEPT,
    ) -> int:
        """Store one raw snapshot and drop all but the newest ``keep``."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cursor = self._conn.execute(
                    "INSERT INTO tool_snapshots (sha256, taken_at, profile, variant, subject, body) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (sha256, taken_at, profile, variant, subject, body),
                )
                snapshot_id = int(cursor.lastrowid)
                self._conn.execute(
                    "DELETE FROM tool_snapshots WHERE id NOT IN "
                    "(SELECT id FROM tool_snapshots ORDER BY id DESC LIMIT ?)",
                    (max(1, keep),),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
            secure_files(self.path)
            return snapshot_id

    def list_tool_snapshots(self) -> list[ToolSnapshot]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, sha256, taken_at, profile, variant, subject FROM tool_snapshots "
                "ORDER BY id DESC"
            ).fetchall()
        return [
            ToolSnapshot(
                id=int(row["id"]),
                sha256=row["sha256"],
                taken_at=row["taken_at"],
                profile=row["profile"],
                variant=row["variant"],
                subject=row["subject"],
                body="",
            )
            for row in rows
        ]

    def get_tool_snapshot(self, snapshot_id: int) -> ToolSnapshot | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT id, sha256, taken_at, profile, variant, subject, body "
                "FROM tool_snapshots WHERE id = ?",
                (snapshot_id,),
            ).fetchone()
        if row is None:
            return None
        return ToolSnapshot(
            id=int(row["id"]),
            sha256=row["sha256"],
            taken_at=row["taken_at"],
            profile=row["profile"],
            variant=row["variant"],
            subject=row["subject"],
            body=row["body"],
        )

    def put_desired(
        self,
        provider: str,
        body: str,
        by: str,
        *,
        restored_from: int | None = None,
    ) -> DesiredVersion:
        """Store a new version of the profile set. This does not bump revision."""
        digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
        with self._transaction():
            now = self._now()
            cursor = self._conn.execute(
                "INSERT INTO desired_sets (provider, body, sha256, created_at, created_by, "
                "restored_from) VALUES (?, ?, ?, ?, ?, ?)",
                (provider, body, digest, now, by, restored_from),
            )
            version = int(cursor.lastrowid)
        return DesiredVersion(version, digest, now, by, restored_from, body)

    def get_desired(self, provider: str, version: int | None = None) -> DesiredVersion | None:
        with self._lock:
            if version is None:
                row = self._conn.execute(
                    "SELECT * FROM desired_sets WHERE provider = ? ORDER BY version DESC LIMIT 1",
                    (provider,),
                ).fetchone()
            else:
                row = self._conn.execute(
                    "SELECT * FROM desired_sets WHERE provider = ? AND version = ?",
                    (provider, version),
                ).fetchone()
        if row is None:
            return None
        return _desired_from_row(row, with_body=True)

    def list_desired(self, provider: str, limit: int = 20) -> list[DesiredVersion]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM desired_sets WHERE provider = ? ORDER BY version DESC LIMIT ?",
                (provider, limit),
            ).fetchall()
        return [_desired_from_row(row, with_body=False) for row in rows]

    def sync_code(self, material: bytes) -> str:
        """Hex HMAC-SHA256 of this file's local key over ``material``."""
        return hmac.new(self._local_key, material, hashlib.sha256).hexdigest()

    def get_check(self, profile_id: str) -> ProfileCheck | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT profile_id, version, at, ok, identity FROM profile_checks WHERE profile_id = ?",
                (profile_id,),
            ).fetchone()
        if row is None:
            return None
        ok = row["ok"]
        return ProfileCheck(
            profile_id=row["profile_id"],
            version=int(row["version"]),
            at=row["at"],
            ok=None if ok is None else bool(ok),
            identity=row["identity"],
        )

    def set_check(
        self,
        profile_id: str,
        ok: bool | None,
        identity: str | None,
        at: datetime,
        *,
        version: int,
    ) -> None:
        stored = None if ok is None else (1 if ok else 0)
        with self._transaction():
            self._conn.execute(
                "INSERT INTO profile_checks (profile_id, version, at, ok, identity) "
                "VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(profile_id) DO UPDATE SET version = excluded.version, "
                "at = excluded.at, ok = excluded.ok, identity = excluded.identity",
                (profile_id, version, _iso(at), stored, identity),
            )

    def delete_check(self, profile_id: str) -> None:
        with self._transaction():
            self._conn.execute("DELETE FROM profile_checks WHERE profile_id = ?", (profile_id,))

    def put_profile_link(
        self,
        profile_id: str,
        purpose: str,
        link_id: str,
        expires_at: str,
        created_by: str,
        created_at: str,
        draft: dict,
    ) -> None:
        encoded = json.dumps(draft, sort_keys=True, separators=(",", ":"))
        with self._transaction():
            self._conn.execute(
                "INSERT INTO profile_links ("
                "profile_id, purpose, link_id, expires_at, created_by, created_at, draft"
                ") VALUES (?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(profile_id) DO UPDATE SET "
                "purpose = excluded.purpose, link_id = excluded.link_id, "
                "expires_at = excluded.expires_at, created_by = excluded.created_by, "
                "created_at = excluded.created_at, draft = excluded.draft",
                (profile_id, purpose, link_id, expires_at, created_by, created_at, encoded),
            )

    def get_profile_link(self, profile_id: str) -> ProfileLink | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM profile_links WHERE profile_id = ?", (profile_id,)
            ).fetchone()
        if row is None:
            return None
        return _link_from_row(row)

    def list_profile_links(self) -> list[ProfileLink]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM profile_links ORDER BY profile_id").fetchall()
        return [_link_from_row(row) for row in rows]

    def delete_profile_link(self, profile_id: str) -> None:
        with self._transaction():
            self._conn.execute("DELETE FROM profile_links WHERE profile_id = ?", (profile_id,))

    def purge_profile_links(self, now: datetime) -> int:
        cutoff = _iso(now)
        with self._transaction():
            cursor = self._conn.execute("DELETE FROM profile_links WHERE expires_at < ?", (cutoff,))
            return cursor.rowcount if cursor.rowcount is not None else 0

    def _ensure_local_key(self) -> None:
        row = self._conn.execute("SELECT value FROM meta WHERE key = 'local_key'").fetchone()
        if row is not None:
            self._local_key = bytes.fromhex(row["value"])
            return
        key = os.urandom(32)
        now = self._now()
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.execute(
                "INSERT INTO meta (key, value) VALUES ('local_key', ?)", (key.hex(),)
            )
            self._conn.execute(
                "INSERT INTO meta (key, value) VALUES ('revision', '0') ON CONFLICT(key) DO NOTHING"
            )
            self._conn.execute(
                "INSERT INTO meta (key, value) VALUES ('created_at', ?) "
                "ON CONFLICT(key) DO NOTHING",
                (now,),
            )
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise
        secure_files(self.path)
        self._local_key = key

    def _revision(self) -> int:
        row = self._conn.execute("SELECT value FROM meta WHERE key = 'revision'").fetchone()
        return 0 if row is None else int(row["value"])

    def _bump_revision(self) -> None:
        current = self._revision()
        self._conn.execute(
            "INSERT INTO meta (key, value) VALUES ('revision', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (str(current + 1),),
        )

    def _now(self) -> str:
        return _iso(self._clock())

    @contextmanager
    def _transaction(self):
        """One write transaction. Revision moves only through ``bump_revision``."""
        self._lock.acquire()
        try:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        finally:
            secure_files(self.path)
            self._lock.release()


def _link_from_row(row: sqlite3.Row) -> ProfileLink:
    loaded = json.loads(row["draft"])
    if not isinstance(loaded, dict):
        loaded = {}
    return ProfileLink(
        profile_id=row["profile_id"],
        purpose=row["purpose"],
        link_id=row["link_id"],
        expires_at=row["expires_at"],
        created_by=row["created_by"],
        created_at=row["created_at"],
        draft=loaded,
    )


def _desired_from_row(row: sqlite3.Row, *, with_body: bool) -> DesiredVersion:
    restored = row["restored_from"]
    return DesiredVersion(
        version=int(row["version"]),
        sha256=row["sha256"],
        created_at=row["created_at"],
        created_by=row["created_by"],
        restored_from=None if restored is None else int(restored),
        body=row["body"] if with_body else "",
    )


def _retire_previous(data_dir: Path, now: datetime) -> None:
    """Rename a pre-library database. The rows are not read."""
    path = data_dir / DB_NAME
    if not path.is_file() or not _has_profile_secrets(path):
        return
    stamp = _stamp(now)
    base = f"{DB_NAME}.old-{stamp}"
    pairs = [(path, data_dir / base)]
    for suffix in ("-wal", "-shm"):
        side = Path(str(path) + suffix)
        if side.exists():
            pairs.append((side, data_dir / f"{base}{suffix}"))
    for source, dest in pairs:
        source.rename(dest)
        os.chmod(dest, 0o600)
    logger.warning(
        "%s",
        json.dumps(
            {
                "event": "store_retired",
                "file": base,
                "message": "previous profiles are not carried over; enter the accounts again",
            },
            sort_keys=True,
        ),
    )


def _has_profile_secrets(path: Path) -> bool:
    uri = path.resolve().as_uri() + "?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True)
    except sqlite3.Error:
        return False
    try:
        row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'profile_secrets'"
        ).fetchone()
    except sqlite3.Error:
        return False
    finally:
        conn.close()
    return row is not None


def _iso(moment: datetime) -> str:
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    else:
        moment = moment.astimezone(timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _stamp(now: datetime) -> str:
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    else:
        now = now.astimezone(timezone.utc)
    return now.strftime("%Y%m%dT%H%M%SZ")
