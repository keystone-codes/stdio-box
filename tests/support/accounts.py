"""Synchronous handle tests use to open BoxSecrets and the form-link table.

The product API is async. Tests call this from sync functions and from async
tests, so each operation runs on its own loop.
"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Awaitable, Callable
from datetime import datetime
from pathlib import Path
from typing import TypeVar

import anyio
from keystone_secrets.forms import SqliteFormLinks

from stdio_box.provider import Provider
from stdio_box.secrets import NO_SECRETS_FIELD, BoxPurpose, BoxSecrets, Profile
from stdio_box.store.boxdb import BoxDb, DesiredVersion, ToolSnapshot
from stdio_box.store.errors import ProfileNotFound, SecretUnreadable

_T = TypeVar("_T")


class Accounts:
    """One opened box: secrets, the link table, and a few sync helpers."""

    def __init__(self, secrets: BoxSecrets) -> None:
        self.secrets = secrets
        self._staged: dict[str, dict] = {}
        self._known: dict[str, dict] = {}
        self._portal = None
        self._owned_portal = None

    def use_portal(self, portal) -> None:
        """Run later calls on the app's loop. The secret store's lock is bound to it."""
        self._portal = portal

    @classmethod
    def open(
        cls,
        data_dir: Path | str,
        store_key: str,
        provider: Provider,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> Accounts:
        directory = Path(data_dir)

        async def _open() -> BoxSecrets:
            opened = await BoxSecrets.open(
                provider=provider,
                data_dir=directory,
                store_key=store_key,
                clock=clock,
            )
            links = await SqliteFormLinks.open(directory / "box.sqlite3", clock=clock)
            opened.attach_links(links)
            return opened

        return cls(_run(_open()))

    def _run(self, awaitable: Awaitable[_T]) -> _T:
        async def _go() -> _T:
            return await awaitable

        portal = self._portal
        if portal is None:
            from anyio.from_thread import start_blocking_portal

            owned = start_blocking_portal()
            portal = owned.__enter__()
            self._portal = portal
            self._owned_portal = owned
        return portal.call(_go)

    @property
    def db(self) -> BoxDb:
        database = self.secrets.db
        if database is None:
            raise RuntimeError("box database is not open")
        return database

    def close(self) -> None:
        pending = list(self._staged.items())
        self._staged.clear()
        for profile_id, staged in pending:
            self._write(profile_id, {}, staged)
        self._run(self.secrets.close())
        owned = self._owned_portal
        self._owned_portal = None
        self._portal = None
        if owned is not None:
            owned.__exit__(None, None, None)

    def create_profile(
        self,
        profile_id: str,
        _provider: str,
        variant: str,
        public: dict,
        description: str | None,
        by: str,
        managed_by: str | None = None,
    ) -> None:
        staged = {
            "variant": variant,
            "public": dict(public),
            "description": description,
            "by": by,
            "managed_by": managed_by,
        }
        self._staged[profile_id] = staged
        self._known[profile_id] = staged

    def put_secrets(self, profile_id: str, secrets: dict, by: str, version: int = 1) -> None:
        del version
        staged = self._staged.pop(profile_id, None)
        if staged is None:
            current = self.get_profile(profile_id, include_pending=False)
            if current is None:
                raise ProfileNotFound(profile_id)
            staged = {
                "variant": current.variant,
                "public": dict(current.public_fields),
                "description": current.description,
                "by": by,
                "managed_by": current.managed_by,
            }
        self._write(profile_id, secrets, staged)

    def set_check(
        self,
        profile_id: str,
        ok: bool | None,
        check_identity: str | None,
        at: datetime,
    ) -> None:
        self._run(self.secrets.set_check(profile_id, ok, check_identity, at))

    def get_profile(self, profile_id: str, *, include_pending: bool = True) -> Profile | None:
        return self._run(self.secrets.get_profile(profile_id, include_pending=include_pending))

    def list_profiles(self, provider: str | None = None) -> list[Profile]:
        rows = self._run(self.secrets.list_profiles(include_pending=True))
        if provider is None:
            return list(rows)
        return [row for row in rows if row.provider == provider]

    def read_secrets(self, profile_id: str) -> dict[str, str]:
        profile = self.get_profile(profile_id, include_pending=False)
        if profile is None:
            raise SecretUnreadable()
        try:
            return self._run(self.secrets.use_profile(profile, BoxPurpose.CHECK, None))
        except SecretUnreadable:
            raise
        except ProfileNotFound as exc:
            raise SecretUnreadable() from exc

    def bind(self, _provider: str, subject: str, profile_id: str, _by: str) -> None:
        self._run(self.secrets.bind(subject, profile_id, identity=None))

    def bindings(self, _provider: str | None = None):
        return self._run(self.secrets.bindings())

    def create_link(
        self,
        profile_id: str,
        purpose: str,
        ttl: int,
        by: str,
        pending: dict | None = None,
    ) -> str:
        staged = self._staged.pop(profile_id, None) or self._known.get(profile_id)
        current = self.get_profile(profile_id, include_pending=False)
        if current is not None:
            variant = current.variant
            description = current.description
            managed_by = current.managed_by
            public = dict(current.public_fields if pending is None else pending)
        elif staged is not None:
            variant = staged["variant"]
            description = staged["description"]
            managed_by = staged["managed_by"]
            public = dict(staged["public"] if pending is None else pending)
        else:
            raise ProfileNotFound(profile_id)
        if purpose == "rotate" and pending is None:
            public = {}
        draft = {
            "profile": profile_id,
            "purpose": purpose,
            "variant": variant,
            "public_fields": public,
            "description": description,
            "managed_by": managed_by,
            "bindings": [],
        }
        issued = self._run(
            self.secrets.issue_link(profile_id, purpose, draft=draft, by=by, ttl=ttl)
        )
        return issued.token

    def peek_link(self, token: str):
        if self.secrets.links is None:
            return None
        return self._run(self.secrets.links.peek(token))

    def consume_link(self, token: str) -> None:
        if self.secrets.links is None:
            raise RuntimeError("form links are not open")
        self._run(self.secrets.links.consume(token))

    def list_audit(self, **kwargs) -> list[dict]:
        return self.db.list_audit(**kwargs)

    def revision(self) -> int:
        return self.db.revision()

    def get_desired(self, provider: str, version: int | None = None) -> DesiredVersion | None:
        return self.db.get_desired(provider, version)

    def get_tool_snapshot(self, snapshot_id: int) -> ToolSnapshot | None:
        return self.db.get_tool_snapshot(snapshot_id)

    def list_tool_snapshots(self) -> list[ToolSnapshot]:
        return self.db.list_tool_snapshots()

    def _write(self, profile_id: str, secrets: dict, staged: dict) -> None:
        fields = dict(secrets)
        if not fields:
            fields = {NO_SECRETS_FIELD: "1"}
        self._run(
            self.secrets.put_profile(
                profile_id,
                variant=staged["variant"],
                public_fields=staged["public"],
                secrets=fields,
                description=staged["description"],
                managed_by=staged["managed_by"],
                by=staged["by"],
                identity=None,
            )
        )


def _run(awaitable: Awaitable[_T]) -> _T:
    async def _go() -> _T:
        return await awaitable

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return anyio.run(_go)
    box: dict[str, object] = {}

    def _worker() -> None:
        try:
            box["value"] = anyio.run(_go)
        except BaseException as exc:
            box["error"] = exc

    thread = threading.Thread(target=_worker)
    thread.start()
    thread.join()
    if "error" in box:
        raise box["error"]  # type: ignore[misc]
    return box["value"]  # type: ignore[return-value]
