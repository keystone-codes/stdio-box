"""The box's own SQLite file: retirement, local key, and file mode."""

import logging
import sqlite3
import stat
from datetime import datetime, timezone
from pathlib import Path

import pytest

from stdio_box.store.boxdb import open_box_db
from stdio_box.store.db import DB_NAME


def _modes(directory: Path) -> dict[str, int]:
    found = {}
    for path in sorted(directory.iterdir()):
        if path.is_file():
            found[path.name] = stat.S_IMODE(path.stat().st_mode)
    return found


def test_old_store_is_retired(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    data = tmp_path / "data"
    data.mkdir()
    path = data / DB_NAME
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE profile_secrets (profile_id TEXT)")
    conn.commit()
    conn.close()
    path.chmod(0o600)
    with caplog.at_level(logging.WARNING, logger="stdio_box.store"):
        database = open_box_db(data, lambda: datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc))
    retired = list(data.glob("box.sqlite3.old-*"))
    assert len(retired) == 1
    assert retired[0].name.startswith("box.sqlite3.old-")
    assert stat.S_IMODE(retired[0].stat().st_mode) == 0o600
    assert not path.samefile(retired[0])
    assert (data / DB_NAME).is_file()
    rows = database._conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'profile_secrets'"
    ).fetchone()
    assert rows is None
    assert not (data / "secrets.sqlite3").exists()
    messages = [
        record.getMessage() for record in caplog.records if record.name == "stdio_box.store"
    ]
    assert len(messages) == 1
    assert "store_retired" in messages[0]
    assert "previous profiles are not carried over; enter the accounts again" in messages[0]
    database.close()


def test_new_store_is_not_retired_twice(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    data = tmp_path / "data"
    first = open_box_db(data)
    first.close()
    with caplog.at_level(logging.WARNING, logger="stdio_box.store"):
        second = open_box_db(data)
    second.close()
    assert list(data.glob("box.sqlite3.old-*")) == []
    assert "store_retired" not in caplog.text


def test_local_key_created_once(tmp_path: Path) -> None:
    data = tmp_path / "data"
    first = open_box_db(data)
    code = first.sync_code(b"material")
    first.close()
    second = open_box_db(data)
    assert second.sync_code(b"material") == code
    second.close()
    other = open_box_db(tmp_path / "other")
    assert other.sync_code(b"material") != code
    other.close()


async def test_files_0600(tmp_path: Path) -> None:
    from tests.support.routing import open_secrets

    data = tmp_path / "data"
    secrets = await open_secrets(tmp_path)
    assert secrets.db is not None
    secrets.db.record("admin", outcome="ok")
    await secrets.put_profile(
        "echo/main",
        variant="token",
        public_fields={"ECHO_URL": "https://echo.invalid"},
        secrets={"ECHO_TOKEN": "token-value-aaaa"},
        description=None,
        managed_by=None,
        by="tester",
        identity=None,
    )
    await secrets.close()
    modes = _modes(data)
    for name in ("box.sqlite3", "secrets.sqlite3"):
        assert modes[name] == 0o600
    for name in (
        "box.sqlite3-wal",
        "box.sqlite3-shm",
        "secrets.sqlite3-wal",
        "secrets.sqlite3-shm",
    ):
        if name in modes:
            assert modes[name] == 0o600
