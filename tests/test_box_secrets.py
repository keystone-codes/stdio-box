"""BoxSecrets on local-sqlite and remote-http backends."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from tests.support.routing import ECHO_DIR, STORE_KEY, person
from tests.support.secrets_service import SecretsService, open_secrets_service

from stdio_box.provider import load_provider
from stdio_box.secrets import (
    BoxPurpose,
    BoxSecrets,
    profile_ref,
)
from stdio_box.store.errors import (
    BindingExists,
    ProfileExists,
    ProfileInUse,
    SecretUnreadable,
)

PUBLIC = {"ECHO_URL": "https://echo.invalid"}
TOKEN = "token-value-aaaa"

_backend = pytest.mark.parametrize("backend", ["local-sqlite", "remote-http"])


@pytest.fixture
async def remote_service(tmp_path: Path, backend: str) -> SecretsService | None:
    if backend != "remote-http":
        yield None
        return
    service = await open_secrets_service(tmp_path / "remote-svc")
    try:
        yield service
    finally:
        await service.close()


class _Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now


async def _open(
    tmp_path: Path,
    backend: str,
    remote_service: SecretsService | None,
    *,
    key: str = STORE_KEY,
    clock: _Clock | None = None,
) -> BoxSecrets:
    provider = load_provider(ECHO_DIR)
    data_dir = tmp_path / "data"
    tick = None if clock is None else clock
    if backend == "local-sqlite":
        return await BoxSecrets.open(
            provider=provider,
            data_dir=data_dir,
            store_key=key,
            secrets_backend=backend,
            clock=tick,
        )
    assert remote_service is not None
    return await BoxSecrets.open(
        provider=provider,
        data_dir=data_dir,
        secrets_backend=backend,
        secrets_url="http://secrets.test",
        secrets_token=remote_service.token,
        transport=remote_service.transport,
        clock=tick,
    )


async def test_profile_ref_mapping() -> None:
    ref = profile_ref("atlassian", "atlassian/main")
    assert ref.namespace == "stdio-box/atlassian"
    assert ref.scope.value == "platform"
    assert ref.scope_id == ""
    assert ref.name == "main"
    with pytest.raises(ValueError):
        profile_ref("atlassian", "other/main")
    with pytest.raises(ValueError):
        profile_ref("atlassian", "atlassian/Main")
    with pytest.raises(ValueError):
        profile_ref("atlassian", "atlassian/")


@_backend
async def test_put_profile_roundtrip(
    tmp_path: Path, backend: str, remote_service: SecretsService | None
) -> None:
    secrets = await _open(tmp_path, backend, remote_service)
    created = await secrets.put_profile(
        "echo/main",
        variant="token",
        public_fields=PUBLIC,
        secrets={"ECHO_TOKEN": TOKEN},
        description="primary",
        managed_by=None,
        by="ann@example.com",
        identity=person(),
    )
    assert created.version == 1
    assert created.public_fields == PUBLIC
    assert created.variant == "token"
    assert created.description == "primary"
    assert created.created_by == "ann@example.com"
    rotated = await secrets.put_profile(
        "echo/main",
        variant="token",
        public_fields=PUBLIC,
        secrets={"ECHO_TOKEN": "token-value-bbbb"},
        description="primary",
        managed_by=None,
        by="bea@example.com",
        identity=None,
    )
    assert rotated.version == 2
    assert rotated.rotated_by == "bea@example.com"
    assert rotated.created_by == "ann@example.com"
    with pytest.raises(ProfileExists):
        await secrets.put_profile(
            "echo/main",
            variant="token",
            public_fields=PUBLIC,
            secrets={"ECHO_TOKEN": TOKEN},
            description=None,
            managed_by=None,
            by="ann@example.com",
            identity=None,
            create_only=True,
        )
    await secrets.close()


@_backend
async def test_set_profile_meta_keeps_version(
    tmp_path: Path, backend: str, remote_service: SecretsService | None
) -> None:
    secrets = await _open(tmp_path, backend, remote_service)
    created = await secrets.put_profile(
        "echo/main",
        variant="token",
        public_fields=PUBLIC,
        secrets={"ECHO_TOKEN": TOKEN},
        description="first",
        managed_by=None,
        by="ann@example.com",
        identity=None,
    )
    await secrets.set_profile_meta(
        "echo/main", description="second", managed_by="desk", identity=None
    )
    profile = await secrets.get_profile("echo/main")
    assert profile is not None
    assert profile.version == created.version
    assert profile.description == "second"
    assert profile.managed_by == "desk"
    values = await secrets.use_profile(profile, BoxPurpose.CHECK, None)
    assert values == {"ECHO_TOKEN": TOKEN}
    await secrets.close()


@_backend
async def test_use_profile_purpose_and_person(
    tmp_path: Path, backend: str, remote_service: SecretsService | None
) -> None:
    from keystone_secrets.protocol import AuditFilter

    secrets = await _open(tmp_path, backend, remote_service)
    profile = await secrets.put_profile(
        "echo/main",
        variant="token",
        public_fields=PUBLIC,
        secrets={"ECHO_TOKEN": TOKEN},
        description=None,
        managed_by=None,
        by="tester",
        identity=None,
    )
    identity = person("ann@example.com")
    if backend == "remote-http":
        from tests.support.facade import make_token

        values = await secrets.use_profile(
            profile,
            BoxPurpose.LAUNCH,
            identity,
            assertion=make_token(tool="who", jti="use-person"),
        )
    else:
        values = await secrets.use_profile(profile, BoxPurpose.LAUNCH, identity)
    assert values == {"ECHO_TOKEN": TOKEN}
    plain = await secrets.use_profile(profile, BoxPurpose.LAUNCH, None)
    assert plain == {"ECHO_TOKEN": TOKEN}
    if backend == "remote-http":
        await secrets.close()
        return
    events = await secrets.audit(AuditFilter(event="use"))
    assert len(events) == 2
    assert events[0].purpose == "box.launch"
    assert events[0].person_verified is True
    assert events[0].person_hash is not None
    assert events[0].person_hash != identity.sub
    assert events[1].person_verified is False
    assert events[1].person_hash is None
    await secrets.close()


def test_use_only_in_one_place() -> None:
    root = Path(__file__).resolve().parents[1] / "src" / "stdio_box"
    hits = []
    for path in root.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        if ".use(" in text:
            hits.append(path.name)
    assert hits == ["secrets.py"]


@_backend
async def test_no_secrets_variant(
    tmp_path: Path, backend: str, remote_service: SecretsService | None
) -> None:
    secrets = await _open(tmp_path, backend, remote_service)
    profile = await secrets.put_profile(
        "echo/open",
        variant="token",
        public_fields=PUBLIC,
        secrets={},
        description=None,
        managed_by=None,
        by="tester",
        identity=None,
    )
    values = await secrets.use_profile(profile, BoxPurpose.LAUNCH, None)
    assert values == {}
    assert "_none" not in values
    await secrets.close()


@_backend
async def test_bind_semantics_match_old_store(
    tmp_path: Path, backend: str, remote_service: SecretsService | None
) -> None:
    from keystone_secrets.protocol import AuditFilter

    secrets = await _open(tmp_path, backend, remote_service)
    profile_id = "echo/main"
    await secrets.put_profile(
        profile_id,
        variant="token",
        public_fields=PUBLIC,
        secrets={"ECHO_TOKEN": TOKEN},
        description=None,
        managed_by=None,
        by="tester",
        identity=None,
    )
    for name in ("a", "b", "c"):
        await secrets.bind(f"role:{name}", profile_id)
    roles = [(item.subject, item.position) for item in (await secrets.bindings()).role]
    assert roles == [("role:a", 1), ("role:b", 2), ("role:c", 3)]

    await secrets.bind("role:d", profile_id, position=1)
    roles = [(item.subject, item.position) for item in (await secrets.bindings()).role]
    assert roles == [("role:d", 1), ("role:a", 2), ("role:b", 3), ("role:c", 4)]

    past = await secrets.bind("role:e", profile_id, position=99)
    assert past.position == 5

    with pytest.raises(BindingExists):
        await secrets.bind("role:d", profile_id)

    if backend == "remote-http":
        await secrets.close()
        return

    before = await secrets.audit(AuditFilter(event="bind"))
    await secrets.bind("role:f", profile_id, position=2)
    after = await secrets.audit(AuditFilter(event="bind"))
    assert len(after) == len(before) + 1

    await secrets.unbind("role:a")
    roles = [(item.subject, item.position) for item in (await secrets.bindings()).role]
    assert roles == [
        ("role:d", 1),
        ("role:f", 2),
        ("role:b", 3),
        ("role:c", 4),
        ("role:e", 5),
    ]
    await secrets.close()


@_backend
async def test_lookup_order_and_not_used(
    tmp_path: Path, backend: str, remote_service: SecretsService | None
) -> None:
    secrets = await _open(tmp_path, backend, remote_service)
    user_id = "echo/user"
    role_id = "echo/role"
    other_id = "echo/other"
    for profile_id in (user_id, role_id, other_id):
        await secrets.put_profile(
            profile_id,
            variant="token",
            public_fields=PUBLIC,
            secrets={"ECHO_TOKEN": TOKEN},
            description=None,
            managed_by=None,
            by="tester",
            identity=None,
        )
    await secrets.bind("user:Ann@Example.com", user_id)
    await secrets.bind("role:writer", role_id, position=1)
    await secrets.bind("role:reader", other_id, position=2)
    await secrets.bind("default", role_id)

    user = await secrets.lookup("Ann@Example.com", ["writer"])
    assert user is not None
    assert user.tier == "user"
    assert user.binding.subject == "user:ann@example.com"
    assert user.profile.id == user_id

    role = await secrets.lookup("other@example.com", ["reader", "writer"])
    assert role is not None
    assert role.tier == "role"
    assert role.binding.subject == "role:writer"
    assert [item.subject for item in role.not_used] == ["role:reader"]

    default = await secrets.lookup("other@example.com", [])
    assert default is not None
    assert default.tier == "default"
    assert default.profile.id == role_id
    await secrets.close()


@_backend
async def test_delete_bound_profile_refused(
    tmp_path: Path, backend: str, remote_service: SecretsService | None
) -> None:
    secrets = await _open(tmp_path, backend, remote_service)
    profile_id = "echo/main"
    await secrets.put_profile(
        profile_id,
        variant="token",
        public_fields=PUBLIC,
        secrets={"ECHO_TOKEN": TOKEN},
        description=None,
        managed_by=None,
        by="tester",
        identity=None,
    )
    await secrets.set_check(profile_id, True, "checked", datetime(2026, 1, 2, tzinfo=timezone.utc))
    await secrets.bind("user:ann@example.com", profile_id)
    await secrets.bind("role:writer", profile_id)
    with pytest.raises(ProfileInUse) as raised:
        await secrets.delete_profile(profile_id)
    assert raised.value.subjects == ["role:writer", "user:ann@example.com"]
    await secrets.unbind("user:ann@example.com")
    await secrets.unbind("role:writer")
    await secrets.delete_profile(profile_id)
    assert await secrets.get_profile(profile_id) is None
    assert secrets.db is not None
    assert secrets.db.get_check(profile_id) is None
    await secrets.close()


@_backend
async def test_check_state(
    tmp_path: Path, backend: str, remote_service: SecretsService | None
) -> None:
    secrets = await _open(tmp_path, backend, remote_service)
    profile = await secrets.put_profile(
        "echo/main",
        variant="token",
        public_fields=PUBLIC,
        secrets={"ECHO_TOKEN": TOKEN},
        description=None,
        managed_by=None,
        by="tester",
        identity=None,
    )
    await secrets.set_check(profile.id, False, "checked", datetime(2026, 1, 2, tzinfo=timezone.utc))
    failed = await secrets.get_profile(profile.id)
    assert failed is not None
    assert failed.state == "check_failed"
    assert failed.last_check_ok is False
    again = await secrets.put_profile(
        profile.id,
        variant="token",
        public_fields=PUBLIC,
        secrets={"ECHO_TOKEN": "token-value-bbbb"},
        description=None,
        managed_by=None,
        by="tester",
        identity=None,
    )
    assert again.state == "ready"
    assert again.last_check_ok is False
    await secrets.close()


@_backend
async def test_key_mismatch(
    tmp_path: Path, backend: str, remote_service: SecretsService | None
) -> None:
    if backend == "remote-http":
        pytest.skip("remote-http does not use BOX_STORE_KEY on the box")
    secrets = await _open(tmp_path, backend, remote_service)
    profile = await secrets.put_profile(
        "echo/main",
        variant="token",
        public_fields=PUBLIC,
        secrets={"ECHO_TOKEN": TOKEN},
        description=None,
        managed_by=None,
        by="tester",
        identity=None,
    )
    await secrets.close()
    reopened = await _open(tmp_path, backend, remote_service, key="m" * 32)
    assert reopened.key_state == "key_mismatch"
    found = await reopened.get_profile(profile.id)
    assert found is not None
    assert found.state == "needs_reentry"
    with pytest.raises(SecretUnreadable):
        await reopened.use_profile(found, BoxPurpose.LAUNCH, None)
    await reopened.close()


@_backend
async def test_revision_bumps_on_writes_only(
    tmp_path: Path, backend: str, remote_service: SecretsService | None
) -> None:
    secrets = await _open(tmp_path, backend, remote_service)
    assert secrets.db is not None
    assert secrets.db.revision() == 0
    await secrets.put_profile(
        "echo/main",
        variant="token",
        public_fields=PUBLIC,
        secrets={"ECHO_TOKEN": TOKEN},
        description=None,
        managed_by=None,
        by="tester",
        identity=None,
    )
    assert secrets.db.revision() == 1
    await secrets.bind("role:writer", "echo/main")
    assert secrets.db.revision() == 2
    await secrets.unbind("role:writer")
    assert secrets.db.revision() == 3
    await secrets.set_profile_meta("echo/main", description="named")
    assert secrets.db.revision() == 4
    before = secrets.db.revision()
    secrets.db.record("admin", outcome="ok")
    secrets.db.write_status({"status": "ok"})
    secrets.db.put_tool_snapshot(
        "{}",
        sha256="a" * 64,
        taken_at="2026-01-01T00:00:00Z",
        profile="echo/main",
        variant="token",
        subject="default",
    )
    await secrets.set_check("echo/main", True, None, datetime(2026, 1, 2, tzinfo=timezone.utc))
    assert secrets.db.revision() == before
    await secrets.delete_profile("echo/main")
    assert secrets.db.revision() == before + 1
    await secrets.close()


@_backend
async def test_purge_both_journals(
    tmp_path: Path, backend: str, remote_service: SecretsService | None
) -> None:
    if backend == "remote-http":
        pytest.skip("remote-http keeps the service audit on the server")
    from keystone_secrets.protocol import AuditFilter

    clock = _Clock()
    secrets = await _open(tmp_path, backend, remote_service, clock=clock)
    assert secrets.db is not None
    await secrets.put_profile(
        "echo/main",
        variant="token",
        public_fields=PUBLIC,
        secrets={"ECHO_TOKEN": TOKEN},
        description=None,
        managed_by=None,
        by="tester",
        identity=None,
    )
    secrets.db.record("admin", outcome="ok", profile_id="echo/main")
    clock.now = clock.now + timedelta(days=40)
    removed = await secrets.purge()
    assert removed >= 2
    assert secrets.db.list_audit() == []
    assert await secrets.audit(AuditFilter()) == []
    await secrets.close()
