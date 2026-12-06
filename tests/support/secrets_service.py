"""In-process keystone-secrets server for remote-http box tests."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path

import httpx
from keystone_secrets.backends.local_sqlite import LocalSqliteStore
from keystone_secrets.protocol import AuditFilter, Permission
from keystone_secrets.server.app import create_app
from keystone_secrets.server.core import ProtocolCore
from keystone_secrets.server.identity import IdentityVerifier
from keystone_secrets.server.tokens import SqliteTokenRegistry
from tests.support.facade import TEST_ISSUER, TEST_JWKS, TEST_JWKS_URL, StaticJWKClient
from tests.support.routing import STORE_KEY

_ECHO_GRANTS = {
    "stdio-box/echo": frozenset(
        {Permission.USE, Permission.READ_META, Permission.BIND, Permission.WRITE}
    ),
}


@dataclass
class SecretsService:
    transport: httpx.ASGITransport
    token: str
    store: LocalSqliteStore
    registry: SqliteTokenRegistry
    read_audit: Callable[[], Awaitable[list]]

    async def close(self) -> None:
        await self.store.close()


async def open_secrets_service(
    tmp_path: Path,
    *,
    token_name: str = "echo",
) -> SecretsService:
    db_path = tmp_path / "secrets.sqlite3"
    store = await LocalSqliteStore.open(master_key=STORE_KEY, path=db_path)
    registry = SqliteTokenRegistry.open(db_path)
    _token_row, raw = await registry.issue(
        name=token_name,
        grants=_ECHO_GRANTS,
        created_by="test",
        require_identity=True,
    )
    verifier = IdentityVerifier(
        jwks_url=TEST_JWKS_URL,
        issuer=TEST_ISSUER,
        jwks_client=StaticJWKClient(TEST_JWKS),
    )
    core = ProtocolCore(store, registry, identity=verifier)
    app = create_app(core)
    transport = httpx.ASGITransport(app=app)

    async def read_audit() -> list:
        return await store.audit(AuditFilter())

    return SecretsService(
        transport=transport,
        token=raw,
        store=store,
        registry=registry,
        read_audit=read_audit,
    )
