"""Profile choice: user, ordered roles, default. Nothing is cached."""

import sqlite3
from pathlib import Path

from tests.support.routing import ECHO_DIR, open_secrets, person, seed

from stdio_box.provider import load_provider
from stdio_box.refusals import NO_CREDENTIALS_PROFILE, PROFILE_NEEDS_REENTRY
from stdio_box.resolver import reentry_refusal, resolve
from stdio_box.secrets import Profile


async def test_user_role_and_default_table(tmp_path: Path) -> None:
    provider = load_provider(ECHO_DIR)
    secrets = await open_secrets(tmp_path)
    user_profile = await seed(secrets, "user", "token-user-aaaa", "user:Ann@Example.com")
    role_profile = await seed(secrets, "role", "token-role-aaaa", None)
    other_profile = await seed(secrets, "other", "token-other-aaa", None)
    default_profile = await seed(secrets, "shared", "token-shared-aa", "default")
    await secrets.bind("role:writer", role_profile, position=1)
    await secrets.bind("role:reader", role_profile, position=2)

    only_user = await resolve(secrets, provider, person("Ann@Example.com", roles=("writer",)))
    assert only_user.profile_id == user_profile
    assert only_user.tier == "user"
    assert only_user.binding is not None
    assert only_user.binding.subject == "user:ann@example.com"
    assert only_user.refusal is None

    service = await resolve(
        secrets,
        provider,
        person("svc:backend", roles=(), sub_type="service", rbac="enforce"),
    )
    # No user:svc:backend binding yet: fall through. Bind it and resolve again.
    assert service.tier == "default"
    await secrets.bind("user:svc:backend", user_profile, replace=True)
    service = await resolve(
        secrets,
        provider,
        person("svc:backend", roles=("writer",), sub_type="service"),
    )
    assert service.tier == "user"
    assert service.profile_id == user_profile
    assert service.binding is not None
    assert service.binding.subject == "user:svc:backend"

    only_role = await resolve(secrets, provider, person("other@example.com", roles=("reader",)))
    assert only_role.tier == "role"
    assert only_role.profile_id == role_profile
    assert only_role.binding is not None
    assert only_role.binding.subject == "role:reader"
    assert only_role.not_used == ()

    two_roles_one_profile = await resolve(
        secrets, provider, person("other@example.com", roles=("reader", "writer"))
    )
    assert two_roles_one_profile.profile_id == role_profile
    assert two_roles_one_profile.binding is not None
    assert two_roles_one_profile.binding.subject == "role:writer"
    assert [item.subject for item in two_roles_one_profile.not_used] == ["role:reader"]
    assert two_roles_one_profile.refusal is None

    await secrets.bind("role:reader", other_profile, replace=True, position=2)
    two_profiles = await resolve(
        secrets, provider, person("other@example.com", roles=("reader", "writer"))
    )
    assert two_profiles.profile_id == role_profile
    assert two_profiles.binding is not None
    assert two_profiles.binding.position == 1
    assert [(item.subject, item.profile_id) for item in two_profiles.not_used] == [
        ("role:reader", other_profile)
    ]

    await secrets.bind("role:reader", other_profile, replace=True, position=1)
    reordered = await resolve(
        secrets, provider, person("other@example.com", roles=("reader", "writer"))
    )
    assert reordered.profile_id == other_profile
    assert reordered.binding is not None
    assert reordered.binding.subject == "role:reader"
    assert [item.subject for item in reordered.not_used] == ["role:writer"]

    off = await resolve(
        secrets,
        provider,
        person("nobody@example.com", roles=("writer", "reader"), rbac="off"),
    )
    assert off.tier == "default"
    assert off.profile_id == default_profile
    assert off.refusal is None

    await secrets.close()


async def test_needs_reentry_does_not_fall_through(tmp_path: Path) -> None:
    provider = load_provider(ECHO_DIR)
    secrets = await open_secrets(tmp_path)
    first = await seed(secrets, "first", "token-first-aaa", None)
    second = await seed(secrets, "second", "token-second-aa", None)
    await secrets.bind("role:first", first, position=1)
    await secrets.bind("role:second", second, position=2)
    raw = sqlite3.connect(tmp_path / "data" / "secrets.sqlite3")
    raw.execute("UPDATE secret_values SET key_id = ? WHERE name = ?", ("spoiled", "first"))
    raw.commit()
    raw.close()

    resolution = await resolve(
        secrets, provider, person("person@example.com", roles=("first", "second"))
    )
    assert resolution.profile_id == first
    assert resolution.refusal is not None
    assert resolution.refusal.code == PROFILE_NEEDS_REENTRY
    assert second not in (resolution.profile_id or "")
    assert [item.profile_id for item in resolution.not_used] == [second]
    await secrets.close()


async def test_awaiting_secrets_message_and_no_account(tmp_path: Path) -> None:
    provider = load_provider(ECHO_DIR)
    secrets = await open_secrets(tmp_path)
    empty = Profile(
        id="echo/empty",
        provider="echo",
        name="empty",
        variant="token",
        description=None,
        state="awaiting_secrets",
        public_fields={},
        version=0,
        created_at="2026-01-01T00:00:00Z",
        created_by="tester",
        rotated_at=None,
        rotated_by=None,
        last_check_at=None,
        last_check_ok=None,
        last_check_identity=None,
    )
    refusal = reentry_refusal(empty)
    assert refusal.code == PROFILE_NEEDS_REENTRY
    assert refusal.message == "The account echo/empty has no secrets yet."

    missing = await resolve(secrets, provider, person("stranger@example.com", roles=()))
    assert missing.profile_id is None
    assert missing.refusal is not None
    assert missing.refusal.code == NO_CREDENTIALS_PROFILE
    assert missing.refusal.message == (
        "There is no Echo test server account for you in this box. "
        "Ask an administrator to bind one to you or to your role."
    )
    await secrets.close()
