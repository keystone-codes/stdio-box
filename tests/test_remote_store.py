"""remote-http credentials backend integration tests."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import anyio
import httpx
import pytest
from tests.support.facade import (
    make_token,
)
from tests.support.routing import ECHO_DIR, load_echo, make_runtime, person, seed

PUBLIC = {"ECHO_URL": "https://echo.invalid"}
TOKEN = "token-value-aaaa"
from tests.support.secrets_service import open_secrets_service

from stdio_box.cli import credsctl_main
from stdio_box.config import load_config
from stdio_box.refusals import SECRETS_DENIED, SECRETS_UNAVAILABLE
from stdio_box.secrets import BoxPurpose, BoxSecrets
from stdio_box.store.errors import ProfileInUse
from stdio_box.store.health import healthz_body

_STORE_KEY = "k" * 32


class _DownTransport(httpx.AsyncBaseTransport):
    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down", request=request)


async def _open_remote(
    tmp_path: Path,
    *,
    service=None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[BoxSecrets, object]:
    if service is None:
        service = await open_secrets_service(tmp_path / "svc")
    secrets = await BoxSecrets.open(
        provider=load_echo()[0],
        data_dir=tmp_path / "data",
        secrets_backend="remote-http",
        secrets_url="http://secrets.test",
        secrets_token=service.token,
        transport=transport or service.transport,
    )
    return secrets, service


def _refusal_code(result: object) -> str:
    payload = json.loads(result.content[0].text)  # type: ignore[attr-defined]
    return payload["code"]


@pytest.mark.asyncio
async def test_launch_sends_verified_person(tmp_path: Path) -> None:
    service = await open_secrets_service(tmp_path / "svc")
    secrets, _service = await _open_remote(tmp_path, service=service)
    await seed(secrets, "ann", TOKEN, "user:ann@example.com")
    _provider, _catalog, manager, forwarder = make_runtime(tmp_path, secrets)
    identity = person("ann@example.com", tool="who", jti="launch-1")
    assertion = make_token(tool="who", jti="launch-1")
    async with manager.run():
        result = await forwarder.call(identity, "who", "who", {}, identity_token=assertion)
    assert not result.isError
    events = await service.read_audit()
    use_rows = [row for row in events if row.event == "use" and row.purpose == "box.launch"]
    assert use_rows
    assert use_rows[-1].person_verified is True
    assert use_rows[-1].person_hash is not None
    await secrets.close()
    await service.close()


@pytest.mark.asyncio
async def test_restart_without_person_is_allowed(tmp_path: Path) -> None:
    service = await open_secrets_service(tmp_path / "svc")
    secrets, _service = await _open_remote(tmp_path, service=service)
    profile_id = await seed(secrets, "ann", TOKEN, "user:ann@example.com")
    _provider, _catalog, manager, _forwarder = make_runtime(tmp_path, secrets)
    profile = await secrets.get_profile(profile_id)
    assert profile is not None
    async with manager.run():
        inst = await manager.ensure_running(profile)
        assert inst.state == "running"
        await manager.restart_profile(profile_id)
        again = await manager.ensure_running(profile)
        assert again.state == "running"
    events = await service.read_audit()
    use_rows = [row for row in events if row.event == "use"]
    assert use_rows
    assert all(row.person_verified is False for row in use_rows)
    await secrets.close()
    await service.close()


@pytest.mark.asyncio
async def test_foreign_audience_is_refused_by_service(tmp_path: Path) -> None:
    service = await open_secrets_service(tmp_path / "svc-other", token_name="other")
    secrets, _service = await _open_remote(tmp_path, service=service)
    await seed(secrets, "ann", TOKEN, "user:ann@example.com")
    _provider, _catalog, manager, forwarder = make_runtime(tmp_path, secrets)
    identity = person("ann@example.com", tool="who", jti="foreign-1")
    assertion = make_token(tool="who", jti="foreign-1")
    async with manager.run():
        result = await forwarder.call(identity, "who", "who", {}, identity_token=assertion)
    assert result.isError
    assert _refusal_code(result) == SECRETS_DENIED
    events = await service.read_audit()
    assert any(row.event == "denied" for row in events)
    await secrets.close()
    await service.close()


@pytest.mark.asyncio
async def test_expired_assertion_is_refused_by_service(tmp_path: Path) -> None:
    service = await open_secrets_service(tmp_path / "svc")
    secrets, _service = await _open_remote(tmp_path, service=service)
    profile_id = await seed(secrets, "ann", TOKEN, "user:ann@example.com")
    profile = await secrets.get_profile(profile_id)
    assert profile is not None
    _provider, _catalog, manager, _forwarder = make_runtime(tmp_path, secrets)
    expired = make_token(tool="who", jti="expired-1", exp=1)
    identity = person("ann@example.com", tool="who", jti="expired-1")
    from stdio_box.instances import InstanceError

    async with manager.run():
        with pytest.raises(InstanceError) as exc:
            await manager.ensure_running(profile, identity=identity, assertion=expired)
        assert exc.value.refusal.code == SECRETS_DENIED
    await secrets.close()
    await service.close()


@pytest.mark.asyncio
async def test_creds_write_carries_person(tmp_path: Path) -> None:
    service = await open_secrets_service(tmp_path / "svc")
    secrets, _service = await _open_remote(tmp_path, service=service)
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
    assertion = make_token(tool="creds_profile_rotate", jti="rotate-1")
    await secrets.use_profile(profile, BoxPurpose.ROTATE, identity, assertion=assertion)
    await secrets.put_profile(
        profile.id,
        variant="token",
        public_fields=PUBLIC,
        secrets={"ECHO_TOKEN": "token-value-bbbb"},
        description=None,
        managed_by=None,
        by=identity.sub,
        identity=identity,
        assertion=assertion,
    )
    events = await service.read_audit()
    assert any(
        row.event == "use" and row.purpose == "box.rotate" and row.person_verified for row in events
    )
    assert any(row.event == "put" and row.person_verified for row in events)
    await secrets.close()
    await service.close()


@pytest.mark.asyncio
async def test_form_save_without_person(tmp_path: Path) -> None:
    service = await open_secrets_service(tmp_path / "svc")
    secrets, _service = await _open_remote(tmp_path, service=service)
    await secrets.put_profile(
        "echo/main",
        variant="token",
        public_fields=PUBLIC,
        secrets={"ECHO_TOKEN": TOKEN},
        description=None,
        managed_by=None,
        by="form",
        identity=None,
        assertion=None,
    )
    events = await service.read_audit()
    put_rows = [row for row in events if row.event == "put"]
    assert put_rows
    assert put_rows[-1].person_verified is False
    await secrets.close()
    await service.close()


@pytest.mark.asyncio
async def test_delete_in_use_lists_subjects(tmp_path: Path) -> None:
    service = await open_secrets_service(tmp_path / "svc")
    secrets, _service = await _open_remote(tmp_path, service=service)
    profile_id = await seed(secrets, "ann", TOKEN, "default")
    identity = person()
    assertion = make_token(tool="creds_profile_delete", jti="delete-1")
    with pytest.raises(ProfileInUse) as exc:
        await secrets.delete_profile(profile_id, identity=identity, assertion=assertion)
    assert exc.value.subjects == ["default"]
    await secrets.close()
    await service.close()


@pytest.mark.asyncio
async def test_service_unreachable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    service = await open_secrets_service(tmp_path / "svc")
    token = service.token
    secrets_up, _service = await _open_remote(tmp_path, service=service)
    await seed(secrets_up, "ann", TOKEN, "user:ann@example.com")
    await secrets_up.close()
    secrets = await BoxSecrets.open(
        provider=load_echo()[0],
        data_dir=tmp_path / "data",
        secrets_backend="remote-http",
        secrets_url="http://secrets.test",
        secrets_token=token,
        transport=_DownTransport(),
    )
    _provider, _catalog, manager, forwarder = make_runtime(tmp_path, secrets)
    identity = person("ann@example.com", tool="who", jti="down-1")
    async with manager.run():
        result = await forwarder.call(
            identity, "who", "who", {}, identity_token=make_token(tool="who", jti="down-1")
        )
    assert result.isError
    assert _refusal_code(result) == SECRETS_UNAVAILABLE
    code, payload = healthz_body(secrets)
    assert code == 200
    assert payload["status"] == "degraded"
    assert payload["store"] == "unreachable"
    monkeypatch.setenv("BOX_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("SECRETS_URL", "http://secrets.test")
    monkeypatch.setenv("SECRETS_TOKEN", token)
    monkeypatch.delenv("BOX_STORE_KEY", raising=False)
    monkeypatch.setenv("BOX_PROVIDER", "echo")
    monkeypatch.setenv("BOX_PROVIDER_DIR", str(ECHO_DIR))

    def _run() -> int:
        with pytest.raises(SystemExit) as raised:
            credsctl_main(["store", "status"])
        code_exit = raised.value.code
        assert isinstance(code_exit, int)
        return code_exit

    assert await anyio.to_thread.run_sync(_run) == 5
    await secrets.close()
    await service.close()


def _touch_provider(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "provider.yaml").write_text("name: echo\n", encoding="utf-8")
    (directory / "tools.snapshot.json").write_text("{}\n", encoding="utf-8")


def test_no_store_key_needed(tmp_path: Path) -> None:
    _touch_provider(tmp_path)
    environ = {
        "BOX_BEARER_TOKEN": "b" * 32,
        "BOX_IDENTITY_JWKS_URL": "http://keystone-mcp:8080/.well-known/jwks.json",
        "BOX_IDENTITY_ISSUER": "http://localhost:8080",
        "BOX_IDENTITY_AUDIENCE": "echo",
        "BOX_PUBLIC_BASE_URL": "https://echo.example",
        "BOX_PROVIDER": "echo",
        "BOX_PROVIDER_DIR": str(tmp_path),
        "BOX_COMMAND": "uvx echo-server==0.0.0.0",
        "SECRETS_URL": "http://secrets:8080/api/secrets",
        "SECRETS_TOKEN": "sst_0123456789ab_secret-token-value",
    }
    config = load_config(environ)
    assert config.secrets_backend == "remote-http"
    assert config.store_key is None


def test_config_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _touch_provider(tmp_path)
    base = {
        "BOX_BEARER_TOKEN": "b" * 32,
        "BOX_IDENTITY_JWKS_URL": "http://keystone-mcp:8080/.well-known/jwks.json",
        "BOX_IDENTITY_ISSUER": "http://localhost:8080",
        "BOX_IDENTITY_AUDIENCE": "echo",
        "BOX_PUBLIC_BASE_URL": "https://echo.example",
        "BOX_PROVIDER": "echo",
        "BOX_PROVIDER_DIR": str(tmp_path),
        "BOX_COMMAND": "uvx echo-server==0.0.0.0",
        "SECRETS_BACKEND": "remote-http",
    }
    secret = "sst_0123456789ab_top-secret-value-here"
    cases = [
        ({**base}, ["SECRETS_URL", "SECRETS_TOKEN"]),
        ({**base, "SECRETS_URL": "http://secrets/api", "SECRETS_TOKEN": "bad"}, ["SECRETS_TOKEN"]),
        ({**base, "SECRETS_URL": "ftp://secrets/api", "SECRETS_TOKEN": secret}, ["SECRETS_URL"]),
        ({**base, "SECRETS_BACKEND": "vault"}, ["SECRETS_BACKEND"]),
    ]
    for environ, expected in cases:
        with pytest.raises(SystemExit):
            load_config(environ)
        text = capsys.readouterr().err
        for name in expected:
            assert f"config error: {name} is required" in text
        assert secret not in text


@pytest.mark.asyncio
async def test_switch_mode_starts_empty(tmp_path: Path) -> None:
    local = await BoxSecrets.open(
        provider=load_echo()[0],
        data_dir=tmp_path / "data",
        store_key=_STORE_KEY,
        secrets_backend="local-sqlite",
    )
    await local.put_profile(
        "echo/main",
        variant="token",
        public_fields=PUBLIC,
        secrets={"ECHO_TOKEN": TOKEN},
        description=None,
        managed_by=None,
        by="tester",
        identity=None,
    )
    await local.close()
    secrets_path = tmp_path / "data" / "secrets.sqlite3"
    assert secrets_path.is_file()
    service = await open_secrets_service(tmp_path / "svc")
    remote, _service = await _open_remote(tmp_path, service=service)
    assert await remote.list_profiles() == []
    assert secrets_path.is_file()
    await remote.close()
    await service.close()


@pytest.mark.asyncio
async def test_token_and_assertion_not_logged(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    service = await open_secrets_service(tmp_path / "svc")
    secrets, _service = await _open_remote(tmp_path, service=service)
    await seed(secrets, "ann", TOKEN, "user:ann@example.com")
    _provider, _catalog, manager, forwarder = make_runtime(tmp_path, secrets)
    assertion = make_token(tool="who", jti="log-1")
    async with manager.run():
        await forwarder.call(
            person("ann@example.com", tool="who", jti="log-1"),
            "who",
            "who",
            {},
            identity_token=assertion,
        )
    await secrets.close()
    await service.close()
    blob = caplog.text
    assert service.token not in blob
    assert assertion not in blob
