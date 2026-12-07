"""Shape checks on the ``.trivyignore`` exception list."""

from __future__ import annotations

import datetime
import re
from pathlib import Path

TRIVYIGNORE_PATH = Path(__file__).resolve().parent.parent / ".trivyignore"

_IDENTIFIER_RE = re.compile(r"^(CVE-\d{4}-\d+|GHSA-[0-9a-z-]+)$")
_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")


def _lines() -> list[str]:
    return TRIVYIGNORE_PATH.read_text(encoding="utf-8").splitlines()


def test_trivyignore_file_exists():
    assert TRIVYIGNORE_PATH.is_file(), ".trivyignore must exist at the repository root"


def test_no_review_date_is_overdue():
    today = datetime.date.today()
    lines = _lines()
    for index, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        reason_line = lines[index - 1].strip() if index > 0 else ""
        match = _DATE_RE.search(reason_line)
        assert match, (
            f"'{stripped}' has no dated reason comment above it to check a review date against"
        )
        review_date = datetime.date.fromisoformat(match.group())
        assert review_date >= today, (
            f"'{stripped}': review date {review_date.isoformat()} is overdue "
            f"(today is {today.isoformat()}); re-review this exception"
        )


def test_every_identifier_line_is_a_known_vulnerability_id_format():
    for line in _lines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        assert _IDENTIFIER_RE.match(stripped), (
            f"'{stripped}' is not a CVE-YYYY-NNNN or GHSA-... identifier"
        )


def test_every_identifier_has_a_dated_reason_comment_directly_above_it():
    lines = _lines()
    for index, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        assert _IDENTIFIER_RE.match(stripped), f"'{stripped}' is not a valid identifier"
        assert index > 0, f"'{stripped}' has no comment line above it"
        reason_line = lines[index - 1].strip()
        assert reason_line.startswith("#"), (
            f"the line directly above '{stripped}' must be a '#' comment with reason and review date"
        )
        assert _DATE_RE.search(reason_line), (
            f"the reason comment above '{stripped}' must contain a review date in YYYY-MM-DD form"
        )