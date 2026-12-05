"""Signed identity: ES256 against a gateway JWKS, target, and jti replay."""

import base64
import hashlib
import json
import logging
import time
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from tests.support.facade import (
    TEST_ISSUER,
    TEST_JWKS_URL,
    TEST_KID,
    make_config,
    make_token,
    test_identity_keys,
)

from stdio_box.identity import (
    JWKS_CACHE_SECONDS,
    CallRejected,
    IdentityKeys,
    ReplayCache,
    decode_assertion,
    verify_call,
)

VECTOR_PATH = Path(__file__).resolve().parent / "data" / "test-vector-es256.json"
JWKS_PATH = Path(__file__).resolve().parent / "data" / "test-vector-es256.jwks.json"
VENDOR_PATH = (
    Path(__file__).resolve().parents[1] / "src" / "stdio_box" / "_vendor" / "keystone_identity.py"
)
# Body below the vendored header. Same digest as the source file at that commit.
VENDOR_BODY_SHA256 = "50058263846b41b5c9a88e303b6e9ac6768297d8f7f6564f4a4c0da247b4429f"
SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "stdio_box"


def _headers(token: str | None = None, **extra: str) -> dict[str, str]:
    headers = {key.lower(): value for key, value in extra.items()}
    if token is not None:
        headers["x-keystone-identity"] = token
    return headers


async def _rejected(
    headers: dict[str, str],
    tool: str = "who",
    cache: ReplayCache | None = None,
    config=None,
    keys: IdentityKeys | None = None,
) -> CallRejected:
    with pytest.raises(CallRejected) as caught:
        await verify_call(
            headers,
            tool,
            make_config() if config is None else config,
            cache or ReplayCache(),
            keys or test_identity_keys(),
        )
    return caught.value


def _fetches(keys: IdentityKeys) -> int:
    client = keys._client
    assert isinstance(client, jwt.PyJWKClient)
    return int(getattr(client, "fetches", 0))


def test_vendor_file_is_the_pinned_source() -> None:
    text = VENDOR_PATH.read_text(encoding="utf-8")
    assert "f73310df8634a19406bf21972e023af9a3b44ac0" in text
    body = text[text.index('"""Reference verifier') :]
    assert hashlib.sha256(body.encode()).hexdigest() == VENDOR_BODY_SHA256


def test_no_hs256_left() -> None:
    needles = ("HS256", "identity_secret", "BOX_IDENTITY_SECRET")
    for path in SRC_ROOT.rglob("*.py"):
        if "_vendor" in path.parts:
            continue
        text = path.read_text(encoding="utf-8")
        for needle in needles:
            assert needle not in text, f"{needle} in {path}"


async def test_accepts_es256_human_and_service_account() -> None:
    human = await verify_call(
        _headers(make_token(tool="who")),
        "who",
        make_config(),
        ReplayCache(),
        test_identity_keys(),
    )
    assert human.sub == "ann@example.com"
    assert human.sub_type == "human"
    assert human.roles == ("member",)

    service = await verify_call(
        _headers(make_token(tool="who", sub="svc:backend", sub_type="service")),
        "who",
        make_config(),
        ReplayCache(),
        test_identity_keys(),
    )
    assert service.sub == "svc:backend"
    assert service.sub_type == "service"
    assert service.roles == ("member",)


async def test_rejects_hs256() -> None:
    keys = test_identity_keys()
    token = make_token(tool="who", alg="HS256", secret="h" * 48)
    rejected = await _rejected(_headers(token), keys=keys)
    assert rejected.refusal.code == "identity_rejected"
    assert "unexpected alg" in rejected.refusal.message
    assert token not in rejected.refusal.message
    assert _fetches(keys) == 0


async def test_rejects_alg_none_and_wrong_typ() -> None:
    keys = test_identity_keys()
    none = _unsecured_token("none")
    rejected_none = await _rejected(_headers(none), keys=keys)
    assert rejected_none.refusal.code == "identity_rejected"
    assert "unexpected alg" in rejected_none.refusal.message
    assert none not in rejected_none.refusal.message

    wrong_typ = make_token(tool="who", typ="JWT")
    rejected_typ = await _rejected(_headers(wrong_typ), keys=keys)
    assert rejected_typ.refusal.code == "identity_rejected"
    assert "unexpected typ" in rejected_typ.refusal.message
    assert wrong_typ not in rejected_typ.refusal.message
    assert _fetches(keys) == 0

    missing = await _rejected(_headers(None, **{"X-Author-Email": "boss@example.com"}), keys=keys)
    assert missing.refusal.code == "identity_rejected"
    assert "boss@example.com" not in missing.refusal.message


async def test_rejects_foreign_audience() -> None:
    token = make_token(tool="who", audience="other-box")
    rejected = await _rejected(_headers(token))
    assert rejected.refusal.code == "identity_rejected"
    assert token not in rejected.refusal.message


async def test_rejects_foreign_issuer() -> None:
    token = make_token(tool="who", issuer="http://other.example")
    rejected = await _rejected(_headers(token))
    assert rejected.refusal.code == "identity_rejected"
    assert token not in rejected.refusal.message


async def test_issuer_trailing_slash() -> None:
    identity = await verify_call(
        _headers(make_token(tool="who")),
        "who",
        make_config(identity_issuer=TEST_ISSUER + "/"),
        ReplayCache(),
        test_identity_keys(),
    )
    assert identity.sub == "ann@example.com"


async def test_rejects_expired() -> None:
    now = int(time.time())
    token = make_token(tool="who", iat=now - 180, exp=now - 120)
    rejected = await _rejected(_headers(token))
    assert rejected.refusal.code == "identity_rejected"
    assert token not in rejected.refusal.message


async def test_rejects_unknown_kid() -> None:
    other = ec.generate_private_key(ec.SECP256R1())
    token = make_token(tool="who", key=other, kid="foreign-kid")
    rejected = await _rejected(_headers(token))
    assert rejected.refusal.code == "identity_rejected"
    assert "signing key not found" in rejected.refusal.message
    assert token not in rejected.refusal.message


async def test_rejects_signature_of_other_key_same_kid() -> None:
    other = ec.generate_private_key(ec.SECP256R1())
    token = make_token(tool="who", key=other, kid=TEST_KID)
    rejected = await _rejected(_headers(token))
    assert rejected.refusal.code == "identity_rejected"
    assert token not in rejected.refusal.message


async def test_target_mismatch_and_missing_jti() -> None:
    mismatch = await _rejected(_headers(make_token(tool="other")), tool="who")
    assert mismatch.refusal.code == "identity_rejected"
    assert "mcp_target" in mismatch.refusal.message

    empty_jti = make_token(tool="who", jti="")
    missing = await _rejected(_headers(empty_jti))
    assert missing.refusal.code == "identity_rejected"
    assert "missing jti" in missing.refusal.message
    assert empty_jti not in missing.refusal.message


async def test_jti_replay_and_hold_until_expiry() -> None:
    cache = ReplayCache()
    keys = test_identity_keys()
    token = make_token(tool="who", jti="once")
    await verify_call(_headers(token), "who", make_config(), cache, keys)
    again = await _rejected(_headers(token), cache=cache, keys=keys)
    assert again.refusal.code == "identity_rejected"
    assert token not in again.refusal.message

    start = time.time()
    clock = {"now": start}

    def now() -> float:
        return clock["now"]

    held = ReplayCache(clock=now)
    exp = int(start) + 20 * 60
    live = make_token(tool="who", jti="held", iat=int(start), exp=exp)
    await verify_call(_headers(live), "who", make_config(), held, keys)
    clock["now"] = start + 15 * 60
    replayed = await _rejected(_headers(live), cache=held, keys=keys)
    assert replayed.refusal.code == "identity_rejected"
    assert "already used" in replayed.refusal.message


async def test_full_replay_cache_rejects_without_evicting(
    caplog: pytest.LogCaptureFixture,
) -> None:
    cache = ReplayCache(limit=3)
    keys = test_identity_keys()
    for index in range(3):
        await verify_call(
            _headers(make_token(tool="who", jti=f"jti-{index}")),
            "who",
            make_config(),
            cache,
            keys,
        )
    with caplog.at_level(logging.WARNING, logger="stdio_box.identity"):
        rejected = await _rejected(
            _headers(make_token(tool="who", jti="jti-new")), cache=cache, keys=keys
        )
    assert rejected.refusal.code == "identity_rejected"
    assert any(
        record.message == "replay_cache_full" and record.levelno == logging.WARNING
        for record in caplog.records
    )
    still = await _rejected(_headers(make_token(tool="who", jti="jti-0")), cache=cache, keys=keys)
    assert "already used" in still.refusal.message


async def test_jwks_fetched_once_for_many_calls() -> None:
    keys = test_identity_keys()
    for index in range(20):
        await verify_call(
            _headers(make_token(tool="who", jti=f"batch-{index}")),
            "who",
            make_config(),
            ReplayCache(),
            keys,
        )
    assert _fetches(keys) == 1


async def test_same_kid_fetches_again_after_lifespan(monkeypatch: pytest.MonkeyPatch) -> None:
    import jwt.api_jwk as api_jwk
    import jwt.jwk_set_cache as jwk_set_cache

    clock = {"now": 1_000_000.0}

    def now() -> float:
        return clock["now"]

    monkeypatch.setattr(api_jwk.time, "monotonic", now)
    monkeypatch.setattr(jwk_set_cache.time, "monotonic", now)
    keys = test_identity_keys()
    for jti in ("fresh", "cached"):
        await verify_call(
            _headers(make_token(tool="who", jti=jti)),
            "who",
            make_config(),
            ReplayCache(),
            keys,
        )
    assert _fetches(keys) == 1
    clock["now"] += JWKS_CACHE_SECONDS + 1
    await verify_call(
        _headers(make_token(tool="who", jti="after-lifespan")),
        "who",
        make_config(),
        ReplayCache(),
        keys,
    )
    assert _fetches(keys) == 2


async def test_jwks_unavailable(caplog: pytest.LogCaptureFixture) -> None:
    class _Down(jwt.PyJWKClient):
        def __init__(self) -> None:
            super().__init__(TEST_JWKS_URL, cache_keys=True, lifespan=300, timeout=5)

        def fetch_data(self) -> dict:
            raise jwt.PyJWKClientConnectionError("unavailable")

    keys = IdentityKeys(TEST_JWKS_URL, client=_Down())
    token = make_token(tool="who")
    with caplog.at_level(logging.WARNING, logger="stdio_box.identity"):
        rejected = await _rejected(_headers(token), keys=keys)
    assert rejected.refusal.code == "identity_rejected"
    assert "signing keys unavailable" in rejected.refusal.message
    assert token not in rejected.refusal.message
    assert any(record.message == "identity_jwks_unavailable" for record in caplog.records)
    assert token not in caplog.text


def test_gateway_es256_vector() -> None:
    vector = json.loads(VECTOR_PATH.read_text(encoding="utf-8"))
    jwks = json.loads(JWKS_PATH.read_text(encoding="utf-8"))
    key = jwt.PyJWK.from_dict(jwks["keys"][0])
    claims = decode_assertion(
        vector["token"],
        key,
        audience=vector["audience"],
        issuer=vector["issuer"],
        leeway=10**12,
    )
    assert claims["sub"] == vector["claims"]["sub"]
    assert claims["roles"] == vector["claims"]["roles"]
    assert claims["mcp_target"] == vector["claims"]["mcp_target"]
    assert claims["jti"] == vector["claims"]["jti"]


def _unsecured_token(alg: str) -> str:
    def segment(value: dict) -> str:
        raw = json.dumps(value, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    now = int(time.time())
    header = {"alg": alg, "typ": "keystone-identity+jwt", "kid": "none-kid"}
    claims = {
        "iss": TEST_ISSUER,
        "aud": "echo",
        "sub": "ann@example.com",
        "iat": now,
        "exp": now + 300,
        "mcp_target": "who",
        "jti": "none-jti",
    }
    return f"{segment(header)}.{segment(claims)}."
