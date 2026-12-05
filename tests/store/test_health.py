from pathlib import Path

from tests.support.routing import ECHO_DIR

from stdio_box.provider import load_provider
from stdio_box.secrets import BoxSecrets
from stdio_box.store.health import healthz_body


async def test_key_mismatch_is_degraded_for_internal_callers_and_empty_in_public(
    tmp_path: Path,
) -> None:
    data = tmp_path / "data"
    provider = load_provider(ECHO_DIR)
    original = await BoxSecrets.open(provider=provider, data_dir=data, store_key="k" * 32)
    await original.put_profile(
        "echo/main",
        variant="token",
        public_fields={"ECHO_URL": "https://echo.invalid"},
        secrets={"ECHO_TOKEN": "token-value-aaaa"},
        description=None,
        managed_by=None,
        by="tester",
        identity=None,
    )
    await original.close()
    store = await BoxSecrets.open(provider=provider, data_dir=data, store_key="m" * 32)
    assert store.key_state == "key_mismatch"

    code, body = healthz_body(store)
    assert code == 200
    assert body["status"] == "degraded"
    assert body["store"] == "key_mismatch"
    assert body["isolation"] == "unknown"
    assert body["install"] == "unknown"

    public_code, public_body = healthz_body(store, forwarded_host="box.example")
    assert public_code == 200
    assert public_body == {}
    await store.close()


def test_schema_newer_is_unavailable() -> None:
    code, body = healthz_body(None, schema_newer=True)
    assert code == 503
    assert body["status"] == "unavailable"
    assert body["store"] == "schema_newer"
    public_code, public_body = healthz_body(None, schema_newer=True, forwarded_host="box.example")
    assert public_code == 503
    assert public_body == {}
