"""creds_whoami reports the choice and never refuses."""

import sqlite3
from pathlib import Path

from tests.support.routing import ECHO_DIR, body, open_secrets, person, seed

from stdio_box.forward import render_whoami
from stdio_box.provider import load_provider
from stdio_box.resolver import resolve


async def _who(secrets: object, provider: object, identity: object) -> dict:
    resolution = await resolve(secrets, provider, identity)  # type: ignore[arg-type]
    result = render_whoami(provider, identity, resolution)  # type: ignore[arg-type]
    assert result.isError is False
    return body(result)


async def test_each_tier_and_refusals(tmp_path: Path) -> None:
    provider = load_provider(ECHO_DIR)
    secrets = await open_secrets(tmp_path)
    user_profile = await seed(secrets, "user", "token-user-aaaa", "user:ann@example.com")
    role_profile = await seed(secrets, "role", "token-role-aaaa", None)
    other_profile = await seed(secrets, "other", "token-other-aaa", None)
    default_profile = await seed(secrets, "shared", "token-shared-aa", "default")
    await secrets.bind("role:writer", role_profile, position=1)
    await secrets.bind("role:reader", other_profile, position=2)
    await secrets.bind("user:svc:backend", user_profile)

    user = await _who(secrets, provider, person("ann@example.com", roles=("writer", "reader")))
    assert user["tier"] == "user"
    assert user["profile"] == user_profile
    assert user["sub_type"] == "human"
    assert user["not_used"] == []
    assert user["would_refuse"] is None
    assert user["hint"] is None
    assert user["rbac"] == "enforce"
    assert "who" in user["tools"]

    role = await _who(secrets, provider, person("other@example.com", roles=("writer", "reader")))
    assert role["tier"] == "role"
    assert role["profile"] == role_profile
    assert role["binding"]["subject"] == "role:writer"
    assert role["not_used"][0]["subject"] == "role:reader"
    assert role["not_used"][0]["profile"] == other_profile
    assert role["would_refuse"] is None
    assert role["hint"] is not None
    assert "role:writer" in role["hint"]
    assert "creds_bind role:reader" in role["hint"]
    assert "--replace --position 1" in role["hint"]

    shared = await _who(secrets, provider, person("nobody@example.com", roles=()))
    assert shared["tier"] == "default"
    assert shared["profile"] == default_profile
    assert shared["not_used"] == []
    assert shared["hint"] is None

    service = await _who(
        secrets,
        provider,
        person("svc:backend", roles=("writer",), sub_type="service"),
    )
    assert service["sub"] == "svc:backend"
    assert service["sub_type"] == "service"
    assert service["tier"] == "user"
    assert service["profile"] == user_profile

    await secrets.unbind("default")
    missing = await _who(secrets, provider, person("stranger@example.com", roles=()))
    assert missing["profile"] is None
    assert missing["would_refuse"] == "no_credentials_profile"
    assert missing["tools"] is None

    await seed(secrets, "empty", "token-empty-aaaa", "user:empty@example.com")
    raw = sqlite3.connect(tmp_path / "data" / "secrets.sqlite3")
    raw.execute("UPDATE secret_values SET key_id = ? WHERE name = ?", ("spoiled", "empty"))
    raw.commit()
    raw.close()
    waiting = await _who(secrets, provider, person("empty@example.com", roles=()))
    assert waiting["profile"] == "echo/empty"
    assert waiting["would_refuse"] == "profile_needs_reentry"
    assert waiting["tier"] == "user"
    await secrets.close()
