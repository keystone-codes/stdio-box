"""BOX_* settings: one stderr line and exit 2 for each problem."""

import os
from pathlib import Path

import pytest

from stdio_box.cli import main
from stdio_box.config import Config, load_config

_REQUIRED = (
    "BOX_BEARER_TOKEN",
    "BOX_IDENTITY_JWKS_URL",
    "BOX_IDENTITY_ISSUER",
    "BOX_IDENTITY_AUDIENCE",
    "BOX_PUBLIC_BASE_URL",
    "BOX_STORE_KEY",
    "BOX_PROVIDER",
    "BOX_COMMAND",
)


def _touch(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "provider.yaml").write_text("name: echo\n", encoding="utf-8")
    (directory / "tools.snapshot.json").write_text("{}\n", encoding="utf-8")


def _environ(directory: Path, **overrides: str) -> dict[str, str]:
    values = {
        "BOX_BEARER_TOKEN": "b" * 32,
        "BOX_IDENTITY_JWKS_URL": (
            "http://keystone-mcp:8080/.well-known/keystone-identity-jwks.json"
        ),
        "BOX_IDENTITY_ISSUER": "http://localhost:8080",
        "BOX_IDENTITY_AUDIENCE": "echo",
        "BOX_PUBLIC_BASE_URL": "https://echo.example",
        "BOX_STORE_KEY": "k" * 32,
        "BOX_PROVIDER": "echo",
        "BOX_PROVIDER_DIR": str(directory),
        "BOX_COMMAND": "uvx echo-server==0.0.0",
    }
    values.update(overrides)
    return values


def test_each_missing_setting_is_its_own_line(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        load_config({})
    assert exc.value.code == 2
    lines = capsys.readouterr().err.splitlines()
    assert lines == [f"config error: {name} is required" for name in _REQUIRED]


def test_invalid_values_use_the_same_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _touch(tmp_path)
    environ = _environ(
        tmp_path,
        BOX_BEARER_TOKEN="b" * 31,
        BOX_PUBLIC_BASE_URL="http://echo.example",
        BOX_PROVIDER="Echo",
        BOX_PORT="no",
        BOX_LOG_LEVEL="loud",
    )
    with pytest.raises(SystemExit) as exc:
        load_config(environ)
    assert exc.value.code == 2
    text = capsys.readouterr().err
    for name in (
        "BOX_BEARER_TOKEN",
        "BOX_PUBLIC_BASE_URL",
        "BOX_PROVIDER",
        "BOX_PORT",
        "BOX_LOG_LEVEL",
    ):
        assert f"config error: {name} is required" in text
    assert "b" * 31 not in text


def test_pending_public_domain_and_defaults(tmp_path: Path) -> None:
    _touch(tmp_path)
    config = load_config(
        _environ(tmp_path, BOX_PUBLIC_BASE_URL="https://public-domain-pending.invalid")
    )
    assert config.public_base_url == "https://public-domain-pending.invalid"
    assert config.port == 8081
    assert config.data_dir == "/data"
    assert config.log_level == "INFO"
    assert config.allowed_hosts == ()
    assert config.allow_http_urls is False
    assert config.allow_private_urls is False
    assert config.allowed_url_hosts == ()
    assert config.form_ttl_seconds == 900
    assert config.provider_dir == str(tmp_path)

    hosts = load_config(_environ(tmp_path, BOX_ALLOWED_HOSTS=" a.example, ,b.example "))
    assert hosts.allowed_hosts == ("a.example", "b.example")
    assert hosts.log_level == "INFO"


def test_instance_limit_defaults_and_rejection(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _touch(tmp_path)
    config = load_config(_environ(tmp_path))
    assert config.max_instances == 8
    assert config.idle_seconds == 600
    assert config.start_timeout_seconds == 60
    assert config.call_timeout_seconds == 120
    assert config.audit_retention_days == 30

    narrowed = load_config(_environ(tmp_path, BOX_MAX_INSTANCES="1", BOX_IDLE_SECONDS="1"))
    assert narrowed.max_instances == 1
    assert narrowed.idle_seconds == 1

    with pytest.raises(SystemExit) as exc:
        load_config(_environ(tmp_path, BOX_MAX_INSTANCES="33"))
    assert exc.value.code == 2
    assert "config error: BOX_MAX_INSTANCES is required" in capsys.readouterr().err


def test_url_and_form_settings(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _touch(tmp_path)
    config = load_config(
        _environ(
            tmp_path,
            BOX_ALLOW_HTTP_URLS="true",
            BOX_ALLOW_PRIVATE_URLS="TRUE",
            BOX_ALLOWED_URL_HOSTS=" *.atlassian.net, ,example.com ",
            BOX_FORM_TTL_SECONDS="60",
        )
    )
    assert config.allow_http_urls is True
    assert config.allow_private_urls is True
    assert config.allowed_url_hosts == ("*.atlassian.net", "example.com")
    assert config.form_ttl_seconds == 60

    with pytest.raises(SystemExit) as exc:
        load_config(_environ(tmp_path, BOX_FORM_TTL_SECONDS="59"))
    assert exc.value.code == 2
    assert "config error: BOX_FORM_TTL_SECONDS is required" in capsys.readouterr().err


def test_missing_provider_directory(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    environ = _environ(tmp_path)
    del environ["BOX_PROVIDER_DIR"]
    with pytest.raises(SystemExit) as exc:
        load_config(environ)
    assert exc.value.code == 2
    assert "config error: BOX_PROVIDER_DIR is required" in capsys.readouterr().err


def test_jwks_url_must_be_http_or_https(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _touch(tmp_path)
    for bad in ("ftp://keys.example/jwks.json", "keystone-mcp:8080", ""):
        with pytest.raises(SystemExit) as exc:
            load_config(_environ(tmp_path, BOX_IDENTITY_JWKS_URL=bad))
        assert exc.value.code == 2
        assert "config error: BOX_IDENTITY_JWKS_URL is required" in capsys.readouterr().err


def test_issuer_stored_without_trailing_slash(tmp_path: Path) -> None:
    _touch(tmp_path)
    config = load_config(_environ(tmp_path, BOX_IDENTITY_ISSUER="http://localhost:8080/"))
    assert config.identity_issuer == "http://localhost:8080"


def test_identity_secret_is_not_read(tmp_path: Path) -> None:
    _touch(tmp_path)
    plain = load_config(_environ(tmp_path))
    with_secret = load_config(_environ(tmp_path, BOX_IDENTITY_SECRET="s" * 48))
    assert plain == with_secret
    assert "identity_secret" not in Config.__dataclass_fields__


def test_backend_defaults_to_remote_when_url_set(tmp_path: Path) -> None:
    _touch(tmp_path)
    config = load_config(
        _environ(
            tmp_path,
            SECRETS_URL="http://secrets:8080",
            SECRETS_TOKEN="sst_0123456789ab_example-token-value",
            BOX_STORE_KEY="",
        )
    )
    assert config.secrets_backend == "remote-http"


def test_backend_defaults_to_local_without_url(tmp_path: Path) -> None:
    _touch(tmp_path)
    config = load_config(_environ(tmp_path))
    assert config.secrets_backend == "local-sqlite"


def test_explicit_local_with_url_is_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _touch(tmp_path)
    with pytest.raises(SystemExit) as exc:
        load_config(
            _environ(
                tmp_path,
                SECRETS_BACKEND="local-sqlite",
                SECRETS_URL="http://secrets:8080",
            )
        )
    assert exc.value.code == 2
    assert (
        "config error: SECRETS_URL is set but SECRETS_BACKEND is local-sqlite"
        in capsys.readouterr().err
    )


def test_secrets_backend_defaults_and_remote_requirements(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _touch(tmp_path)
    local = load_config(_environ(tmp_path))
    assert local.secrets_backend == "local-sqlite"
    assert local.store_key == "k" * 32

    remote_default = load_config(
        _environ(
            tmp_path,
            SECRETS_URL="http://secrets:8080/api/secrets",
            SECRETS_TOKEN="sst_0123456789ab_example-token-value",
            BOX_STORE_KEY="",
        )
    )
    assert remote_default.secrets_backend == "remote-http"
    assert remote_default.store_key is None

    with pytest.raises(SystemExit) as exc:
        load_config(
            _environ(
                tmp_path,
                SECRETS_BACKEND="remote-http",
                SECRETS_URL="http://secrets/api",
            )
        )
    assert exc.value.code == 2
    text = capsys.readouterr().err
    assert "config error: SECRETS_TOKEN is required" in text
    assert "sst_" not in text


def test_serve_exits_on_config_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for key in list(os.environ):
        if key.startswith("BOX_"):
            monkeypatch.delenv(key, raising=False)
    with pytest.raises(SystemExit) as exc:
        main(["serve"])
    assert exc.value.code == 2
    assert "config error: BOX_BEARER_TOKEN is required" in capsys.readouterr().err
