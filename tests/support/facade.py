"""Shared fixtures for the HTTP facade tests."""

import json
import time
import uuid
from pathlib import Path
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import ec

from stdio_box.catalog import build_catalog
from stdio_box.config import Config
from stdio_box.http_app import UnavailableForwarder, build_app
from stdio_box.identity import JWKS_CACHE_SECONDS, IdentityKeys
from stdio_box.provider import load_provider

ECHO_DIR = Path(__file__).resolve().parents[1] / "data" / "packages" / "echo"
TEST_BEARER = "box-test-bearer-token-aaaaaaaaaa"
TEST_STORE_KEY = "box-test-store-key-cccccccccccccc"
TEST_AUDIENCE = "echo"
TEST_SIGNING_KEY = ec.generate_private_key(ec.SECP256R1())
TEST_KID = "stdio-box-test-es256"
TEST_ISSUER = "http://localhost:8080"
TEST_JWKS_URL = "http://keystone-mcp.test/.well-known/keystone-identity-jwks.json"


def _public_jwk(key: ec.EllipticCurvePrivateKey, kid: str) -> dict[str, Any]:
    public = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(key.public_key()))
    public.pop("d", None)
    public["kid"] = kid
    public["alg"] = "ES256"
    public["use"] = "sig"
    return public


TEST_JWKS = {"keys": [_public_jwk(TEST_SIGNING_KEY, TEST_KID)]}


class StaticJWKClient(jwt.PyJWKClient):
    """Serves one JWKS and counts ``fetch_data`` calls. No network."""

    def __init__(self, jwks: dict[str, Any]) -> None:
        super().__init__(TEST_JWKS_URL, cache_keys=False, lifespan=JWKS_CACHE_SECONDS, timeout=5)
        self._jwks = jwks
        self.fetches = 0

    def fetch_data(self) -> dict[str, Any]:
        self.fetches += 1
        return self._jwks


def test_identity_keys(jwks: dict[str, Any] | None = None) -> IdentityKeys:
    client = StaticJWKClient(TEST_JWKS if jwks is None else jwks)
    return IdentityKeys(TEST_JWKS_URL, client=client)


# Pytest collects imported test_* names. This is a fixture helper, not a test.
test_identity_keys.__test__ = False


def make_config(directory: Path = ECHO_DIR, **overrides: Any) -> Config:
    values: dict[str, Any] = {
        "bearer_token": TEST_BEARER,
        "identity_audience": TEST_AUDIENCE,
        "identity_jwks_url": TEST_JWKS_URL,
        "identity_issuer": TEST_ISSUER,
        "public_base_url": "https://echo.example",
        "store_key": TEST_STORE_KEY,
        "provider": "echo",
        "provider_dir": str(directory),
        "command": "uvx echo-server==0.0.0",
        "port": 8081,
        "data_dir": "/data",
        "log_level": "INFO",
        "allowed_hosts": (),
    }
    values.update(overrides)
    return Config(**values)


def build_echo_app(**config_overrides: Any):
    provider = load_provider(ECHO_DIR)
    snapshot = json.loads((ECHO_DIR / "tools.snapshot.json").read_text(encoding="utf-8"))
    catalog = build_catalog(snapshot, provider)
    config = make_config(**config_overrides)
    return build_app(
        config,
        provider,
        catalog,
        UnavailableForwarder(),
        identity_keys=test_identity_keys(),
    )


def make_token(
    *,
    secret: str | None = None,
    audience: str = TEST_AUDIENCE,
    tool: str,
    sub: str = "ann@example.com",
    sub_type: str = "human",
    roles: list[str] | None = None,
    exp: int | None = None,
    iat: int | None = None,
    jti: str | None = None,
    alg: str = "ES256",
    key: ec.EllipticCurvePrivateKey = TEST_SIGNING_KEY,
    kid: str = TEST_KID,
    issuer: str = TEST_ISSUER,
    typ: str = "keystone-identity+jwt",
) -> str:
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": issuer,
        "aud": audience,
        "sub": sub,
        "sub_type": sub_type,
        "roles": ["member"] if roles is None else list(roles),
        "rbac": "enforce",
        "auth_method": "google" if sub_type == "human" else "api_key",
        "interactive": sub_type == "human",
        "task_id": "t_test",
        "mcp_method": "tools/call",
        "mcp_target": tool,
        "iat": now if iat is None else iat,
        "exp": now + 300 if exp is None else exp,
        "jti": uuid.uuid4().hex if jti is None else jti,
    }
    if sub_type == "human":
        claims["email"] = sub
    headers = {"typ": typ}
    signing_key: object
    if alg == "HS256":
        signing_key = "" if secret is None else secret
    else:
        signing_key = key
        headers["kid"] = kid
    return jwt.encode(claims, signing_key, algorithm=alg, headers=headers)
