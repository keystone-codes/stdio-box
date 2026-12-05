"""Signed caller identity for one tool call, including a one-use ``jti`` cache.

The vendored ``verify_keystone_identity`` is not called; its shared-secret branch
remains dead code of that upstream reference.
"""

import logging
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any, NoReturn

import anyio
import jwt

from stdio_box._vendor.keystone_identity import (
    IDENTITY_TYP,
    KeystoneIdentity,
    _identity_from_claims,  # vendored unchanged, pinned by test_vendor_file_is_the_pinned_source
)
from stdio_box.config import Config
from stdio_box.refusals import IDENTITY_REJECTED, Refusal

_LOG = logging.getLogger("stdio_box.identity")
_REPLAY_GRACE_SECONDS = 30
_DEFAULT_REPLAY_LIMIT = 100_000
JWKS_CACHE_SECONDS = 300  # same window as the gateway and its reference verifier
IDENTITY_LEEWAY_SECONDS = 30


class CallRejected(Exception):
    """The tool call stops here. ``refusal`` is the client-facing result."""

    def __init__(self, refusal: Refusal) -> None:
        self.refusal = refusal
        super().__init__(refusal.message)


class ReplayCache:
    """Remember each ``jti`` until its ``exp`` plus 30 seconds.

    When the cache is full, older entries stay. The new call is rejected.
    Evicting the oldest entry would let a caller replay it.
    """

    def __init__(
        self,
        *,
        limit: int = _DEFAULT_REPLAY_LIMIT,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if limit < 1:
            raise ValueError("replay cache limit must be at least 1")
        self._limit = limit
        self._clock = time.time if clock is None else clock
        self._until: dict[str, float] = {}
        self._lock = threading.Lock()

    def remember(self, jti: str, exp: int) -> str:
        """Return ``ok``, ``replay``, or ``full``. Only ``ok`` stores ``jti``."""
        now = self._clock()
        deadline = float(exp) + _REPLAY_GRACE_SECONDS
        with self._lock:
            self._drop_expired(now)
            until = self._until.get(jti)
            if until is not None and until > now:
                return "replay"
            if len(self._until) >= self._limit:
                return "full"
            self._until[jti] = deadline
            return "ok"

    def _drop_expired(self, now: float) -> None:
        expired = [key for key, until in self._until.items() if until <= now]
        for key in expired:
            del self._until[key]


class IdentityKeys:
    """Gateway public keys for ``X-Keystone-Identity``. One object per process."""

    def __init__(self, jwks_url: str, *, client: jwt.PyJWKClient | None = None) -> None:
        # ``client`` is only for tests: a subclass whose fetch_data stays off the network.
        # cache_keys is a per-kid LRU with no expiry. Leave it off: lifespan on the
        # JWKS set is the only bound, so a rotated key drops with the set.
        self._client = client or jwt.PyJWKClient(
            jwks_url, cache_keys=False, lifespan=JWKS_CACHE_SECONDS, timeout=5
        )

    async def key_for(self, token: str) -> jwt.PyJWK:
        # PyJWKClient performs a synchronous network fetch; keep it off the event loop.
        return await anyio.to_thread.run_sync(self._client.get_signing_key_from_jwt, token)


def decode_assertion(
    token: str,
    key: jwt.PyJWK,
    *,
    audience: str,
    issuer: str,
    leeway: int = IDENTITY_LEEWAY_SECONDS,
) -> dict[str, Any]:
    """Check one ES256 assertion. The algorithm is pinned here, not read from the token.

    ``iss`` is compared after stripping a trailing ``/`` on both sides. The gateway
    writes ``iss`` without one, and ``BOX_IDENTITY_ISSUER`` is stored the same way.
    """
    expected = issuer.rstrip("/")
    claims = jwt.decode(
        token,
        key.key,
        algorithms=["ES256"],
        audience=audience,
        leeway=leeway,
        options={
            "require": ["exp", "iat", "aud", "sub", "iss"],
            "verify_iss": False,
        },
    )
    got = claims.get("iss")
    if not isinstance(got, str) or got.rstrip("/") != expected:
        raise jwt.InvalidIssuerError("Invalid issuer")
    return claims


async def verify_call(
    headers: Mapping[str, str],
    tool_name: str,
    config: Config,
    replay_cache: ReplayCache,
    keys: IdentityKeys,
) -> KeystoneIdentity:
    """Verify ``X-Keystone-Identity`` for this tool name. Raise :class:`CallRejected` otherwise."""
    raw = headers.get("x-keystone-identity")
    token = raw.strip() if isinstance(raw, str) else ""
    if not token:
        _reject("missing X-Keystone-Identity")
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        _reject(_safe_reason(str(exc), token))
    if header.get("typ") != IDENTITY_TYP:
        _reject("unexpected typ")
    if header.get("alg") != "ES256":
        _reject("unexpected alg")
    kid = header.get("kid")
    if not isinstance(kid, str) or kid == "":
        _reject("missing kid")
    try:
        signing_key = await keys.key_for(token)
    except jwt.PyJWKClientConnectionError:
        _LOG.warning("identity_jwks_unavailable")
        _reject("signing keys unavailable")
    except jwt.PyJWKClientError:
        _reject("signing key not found")
    except jwt.PyJWTError as exc:
        _reject(_safe_reason(str(exc), token))
    try:
        claims = decode_assertion(
            token,
            signing_key,
            audience=config.identity_audience,
            issuer=config.identity_issuer,
        )
        identity = _identity_from_claims(claims)
    except jwt.PyJWTError as exc:
        _reject(_safe_reason(str(exc), token))
    if identity.mcp_target != tool_name:
        _reject("mcp_target does not match this tool")
    if not identity.jti:
        _reject("missing jti")
    exp = claims.get("exp")
    if isinstance(exp, bool) or not isinstance(exp, int):
        _reject("missing exp")
    outcome = replay_cache.remember(identity.jti, exp)
    if outcome == "replay":
        _reject("assertion was already used")
    if outcome == "full":
        _LOG.warning("replay_cache_full")
        _reject("replay cache is full")
    return identity


def _safe_reason(reason: str, token: str | None) -> str:
    if token and token in reason:
        return reason.replace(token, "[redacted]")
    return reason


def _reject(reason: str) -> NoReturn:
    raise CallRejected(
        Refusal(
            IDENTITY_REJECTED,
            f"identity rejected: {reason}",
            "Send a fresh signed identity for this tool.",
        )
    )
