import json
import logging
from pathlib import Path

import pytest

from stdio_box.store.boxdb import open_box_db


def test_sub_hash_is_stable_and_hides_the_subject(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    database = open_box_db(tmp_path / "data")
    subject = "alice@example.com"
    with caplog.at_level(logging.INFO, logger="stdio_box.audit"):
        first = database.record("admin", sub=subject, outcome="ok")
        second = database.record("admin", sub=subject, outcome="ok")
    assert first is not None
    assert first == second
    assert first != subject
    assert len(first) == 16
    assert subject not in caplog.text
    assert first in caplog.text
    database.close()


def test_detail_rejects_provider_field_names(tmp_path: Path) -> None:
    database = open_box_db(tmp_path / "data")
    database.field_names = {"JIRA_API_TOKEN", "JIRA_URL"}
    with pytest.raises(ValueError, match="provider field name"):
        database.record("admin", outcome="ok", detail={"JIRA_API_TOKEN": "not-stored"})
    dumped = json.dumps(database.list_audit())
    assert "JIRA_API_TOKEN" not in dumped
    assert "not-stored" not in dumped
    database.close()
