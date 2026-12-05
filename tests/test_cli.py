"""CLI exit codes for the commands this revision implements."""

import shutil
from pathlib import Path

import pytest
import uvicorn
from starlette.testclient import TestClient

from stdio_box.cli import credsctl_main, main

ECHO_DIR = Path(__file__).resolve().parent / "data" / "packages" / "echo"


def test_validate_provider_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as good:
        main(["validate-provider", str(ECHO_DIR)])
    assert good.value.code == 0
    assert capsys.readouterr().out == ""

    dest = tmp_path / "echo"
    shutil.copytree(ECHO_DIR, dest)
    text = (
        (dest / "provider.yaml").read_text(encoding="utf-8").replace("name: echo", "name: other", 1)
    )
    (dest / "provider.yaml").write_text(text, encoding="utf-8")
    with pytest.raises(SystemExit) as bad:
        main(["validate-provider", str(dest)])
    assert bad.value.code == 1
    captured = capsys.readouterr()
    assert "name: must equal directory name 'echo'" in captured.out


def test_launch_requires_a_command(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("BOX_COMMAND", raising=False)
    monkeypatch.delenv("BOX_PROVIDER", raising=False)
    monkeypatch.delenv("BOX_PROVIDER_DIR", raising=False)
    monkeypatch.delenv("BOX_DEBUG", raising=False)
    monkeypatch.delenv("BOX_CHILD_ARGV_OVERRIDE", raising=False)
    with pytest.raises(SystemExit) as exc:
        main(["launch"])
    assert exc.value.code == 2
    assert "config error: BOX_COMMAND is required" in capsys.readouterr().err


def test_serve_answers_healthz(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = tmp_path / "data"
    data.mkdir()
    monkeypatch.setenv("BOX_BEARER_TOKEN", "box-test-bearer-token-aaaaaaaaaa")
    monkeypatch.setenv("BOX_IDENTITY_JWKS_URL", "http://keystone-mcp.test/jwks")
    monkeypatch.setenv("BOX_IDENTITY_ISSUER", "http://keystone-mcp.test")
    monkeypatch.setenv("BOX_IDENTITY_AUDIENCE", "echo")
    monkeypatch.setenv("BOX_PUBLIC_BASE_URL", "https://echo.example")
    monkeypatch.setenv("BOX_STORE_KEY", "k" * 32)
    monkeypatch.setenv("BOX_PROVIDER", "echo")
    monkeypatch.setenv("BOX_PROVIDER_DIR", str(ECHO_DIR))
    monkeypatch.setenv("BOX_COMMAND", "uvx echo-server==0.0.0")
    monkeypatch.setenv("BOX_DATA_DIR", str(data))
    monkeypatch.setenv("BOX_PORT", "18081")
    captured: dict = {}

    def _run(app: object, *_args: object, **_kwargs: object) -> None:
        captured["app"] = app

    monkeypatch.setattr(uvicorn, "run", _run)
    main(["serve"])
    with TestClient(captured["app"], base_url="http://echo") as client:
        response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert response.json()["store"] == "ok"


def test_credsctl_prints_usage(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        credsctl_main([])
    assert exc.value.code == 2
    assert capsys.readouterr().err.startswith("usage: credsctl")
