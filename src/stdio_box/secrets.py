"""Profile secrets and bindings, stored in keystone-secrets.

``use_profile`` is the only call to ``SecretStore.use``. Decrypted values are
not cached and are not written to the log.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from pathlib import Path
from typing import Any

import anyio
import httpx
from keystone_secrets import factory
from keystone_secrets.backends.local_sqlite import LocalSqliteStore, SchemaNewer
from keystone_secrets.backends.remote_http import RemoteHttpStore
from keystone_secrets.forms import FormLinkStore, link_id
from keystone_secrets.protocol import (
    Actor,
    AuditFilter,
    Caller,
    Health,
    Permission,
    PermissionDenied,
    Scope,
    SecretInUse,
    SecretMeta,
    SecretNotFound,
    SecretRef,
    SecretStore,
    StoreUnavailable,
    Subject,
)
from keystone_secrets.protocol import (
    Binding as LibraryBinding,
)
from keystone_secrets.protocol import (
    SecretUnreadable as LibrarySecretUnreadable,
)

from stdio_box._vendor.keystone_identity import KeystoneIdentity
from stdio_box.provider import Provider
from stdio_box.store.boxdb import BoxDb, ProfileLink, open_box_db, retention_days
from stdio_box.store.errors import (
    BindingExists,
    BindingNotFound,
    ProfileExists,
    ProfileInUse,
    ProfileNotFound,
    SecretUnreadable,
    StoreSchemaNewer,
)

SERVICE = "stdio-box"
NO_SECRETS_FIELD = "_none"
_PROFILE_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
_ROLE_SUBJECT = re.compile(r"^role:[A-Za-z0-9_.-]{1,64}$")
_SECRETS_DB = "secrets.sqlite3"


class BoxPurpose(StrEnum):
    LAUNCH = "box.launch"
    ROTATE = "box.rotate"
    CHECK = "box.check"
    SNAPSHOT = "box.snapshot"
    SYNC = "box.sync"


@dataclass(frozen=True)
class Profile:
    id: str
    provider: str
    name: str
    variant: str
    description: str | None
    state: str
    public_fields: dict
    version: int
    created_at: str
    created_by: str
    rotated_at: str | None
    rotated_by: str | None
    last_check_at: str | None
    last_check_ok: bool | None
    last_check_identity: str | None
    managed_by: str | None = None


@dataclass(frozen=True)
class Binding:
    provider: str
    subject: str
    profile_id: str
    position: int | None
    created_at: str
    created_by: str


@dataclass(frozen=True)
class Bindings:
    user: list[Binding]
    role: list[Binding]
    default: Binding | None


@dataclass(frozen=True)
class BindResult:
    replaced: bool
    position: int | None


@dataclass(frozen=True)
class Match:
    profile: Profile
    tier: str
    binding: Binding
    not_used: list[Binding]


@dataclass(frozen=True)
class IssuedLink:
    token: str
    link_id: str
    expires_at: str


class SecretsServiceUnavailable(Exception):
    """The remote credentials service could not be reached."""


class SecretsServiceDenied(Exception):
    def __init__(self, code: str | None) -> None:
        self.code = code
        super().__init__(code or "permission")


@dataclass(frozen=True)
class _StoreOpen:
    data_dir: Path
    secrets_backend: str
    store_key: str | None
    secrets_url: str | None
    secrets_token: str | None
    transport: httpx.AsyncBaseTransport | None = None
    clock: Callable[[], datetime] | None = None


async def open_secret_store(config_like: Any) -> SecretStore:
    """Open the secret store for this box."""
    if isinstance(config_like, _StoreOpen):
        opened = config_like
    else:
        opened = _StoreOpen(
            data_dir=Path(config_like.data_dir),
            secrets_backend=getattr(config_like, "secrets_backend", "local-sqlite"),
            store_key=getattr(config_like, "store_key", None),
            secrets_url=getattr(config_like, "secrets_url", None),
            secrets_token=getattr(config_like, "secrets_token", None),
            transport=getattr(config_like, "transport", None),
            clock=getattr(config_like, "clock", None),
        )
    if opened.secrets_backend == "local-sqlite":
        sqlite_path = opened.data_dir / _SECRETS_DB
        kwargs: dict[str, Any] = {
            "master_key": opened.store_key or "",
            "path": sqlite_path,
        }
        if opened.clock is not None:
            kwargs["clock"] = opened.clock
            return await LocalSqliteStore.open(**kwargs)
        return await factory.open_store(
            "local-sqlite",
            master_key=opened.store_key or "",
            sqlite_path=str(sqlite_path),
        )
    if opened.transport is not None:
        return RemoteHttpStore(
            opened.secrets_url or "",
            opened.secrets_token or "",
            transport=opened.transport,
        )
    return await factory.open_store(
        "remote-http",
        url=opened.secrets_url,
        token=opened.secrets_token,
    )


def profile_namespace(provider: str) -> str:
    return f"stdio-box/{provider}"


def profile_ref(provider: str, profile_id: str) -> SecretRef:
    name = split_profile_id(profile_id, provider)
    return SecretRef(profile_namespace(provider), Scope.PLATFORM, "", name)


def split_profile_id(profile_id: str, provider: str) -> str:
    prefix, separator, name = profile_id.partition("/")
    if separator != "/" or prefix != provider or not _PROFILE_NAME.fullmatch(name):
        raise ValueError("invalid profile id")
    return name


class BoxSecrets:
    """One process-wide handle: the library store plus this box's SQLite."""

    def __init__(
        self,
        provider: Provider,
        database: BoxDb | None,
        store: SecretStore | None,
        clock: Callable[[], datetime],
        *,
        schema_newer: bool,
    ) -> None:
        self._provider = provider
        self.db = database
        self._store = store
        self._clock = clock
        self.schema_newer = schema_newer
        self.key_state = "ok"
        self.store_state = "ok"
        self.remote = False
        self.links: FormLinkStore | None = None
        self._namespace = profile_namespace(provider.name)
        self._caller = Caller(
            service=SERVICE,
            grants={self._namespace: frozenset(Permission)},
        )

    @classmethod
    async def open(
        cls,
        *,
        provider: Provider,
        data_dir: Path | str,
        store_key: str | None = None,
        secrets_backend: str = "local-sqlite",
        secrets_url: str | None = None,
        secrets_token: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> BoxSecrets:
        tick = clock or (lambda: datetime.now(timezone.utc))
        directory = Path(data_dir)
        schema_newer = False
        database: BoxDb | None = None
        store: SecretStore | None = None
        try:
            database = await anyio.to_thread.run_sync(lambda: open_box_db(directory, tick))
        except StoreSchemaNewer:
            schema_newer = True
        if database is not None:
            database.field_names = {field.name for field in provider.fields}
        if not schema_newer:
            try:
                store = await open_secret_store(
                    _StoreOpen(
                        data_dir=directory,
                        secrets_backend=secrets_backend,
                        store_key=store_key,
                        secrets_url=secrets_url,
                        secrets_token=secrets_token,
                        transport=transport,
                        clock=tick,
                    )
                )
            except SchemaNewer:
                schema_newer = True
                store = None
        opened = cls(provider, database, store, tick, schema_newer=schema_newer)
        opened.remote = secrets_backend == "remote-http"
        if store is not None:
            try:
                report = await store.health()
            except StoreUnavailable:
                opened.store_state = "unreachable"
            else:
                opened.key_state = report.key
                opened.store_state = "ok"
        return opened

    def attach_links(self, links: FormLinkStore) -> None:
        """Remember the form-link store opened on this box's SQLite file."""
        self.links = links

    async def close(self) -> None:
        if self._store is not None:
            await self._store.close()
            self._store = None
        if self.db is not None:
            await anyio.to_thread.run_sync(self.db.close)
            self.db = None

    async def health(self) -> Health:
        if self._store is None:
            return Health(
                status="unavailable",
                key=self.key_state,
                backend="local-sqlite",
                schema_version=0,
            )
        try:
            report = await self._store.health()
        except StoreUnavailable:
            self.store_state = "unreachable"
            return Health(
                status="unavailable",
                key=self.key_state,
                backend="remote-http" if self.remote else "local-sqlite",
                schema_version=0,
            )
        self.key_state = report.key
        self.store_state = "ok"
        return report

    async def get_profile(
        self, profile_id: str, *, include_pending: bool = False
    ) -> Profile | None:
        store = self._require_store()
        try:
            ref = profile_ref(self._provider.name, profile_id)
        except ValueError:
            return None
        meta = await self._translate(store.meta(ref))
        if meta is not None:
            return await self._to_profile(meta)
        if not include_pending:
            return None
        return await self._pending_profile(profile_id)

    async def list_profiles(self, *, include_pending: bool = False) -> list[Profile]:
        store = self._require_store()
        metas = await self._translate(store.list(self._namespace, Scope.PLATFORM, ""))
        profiles = [await self._to_profile(meta) for meta in metas]
        if include_pending:
            known = {item.id for item in profiles}
            for link in await self._live_links():
                if link.purpose != "create" or link.profile_id in known:
                    continue
                pending = _profile_from_link(self._provider.name, link)
                if pending is not None:
                    profiles.append(pending)
        profiles.sort(key=lambda item: item.id)
        return profiles

    async def put_profile(
        self,
        profile_id: str,
        *,
        variant: str,
        public_fields: dict,
        secrets: dict,
        description: str | None,
        managed_by: str | None,
        by: str,
        identity: KeystoneIdentity | None,
        assertion: str | None = None,
        create_only: bool = False,
    ) -> Profile:
        store = self._require_store()
        ref = profile_ref(self._provider.name, profile_id)
        existing = await self._translate(store.meta(ref))
        if create_only and (
            existing is not None or await self._live_create(profile_id) is not None
        ):
            raise ProfileExists(profile_id)
        created_by = by
        if existing is not None:
            header = _profile_header(existing.public)
            previous = header.get("created_by")
            if isinstance(previous, str) and previous:
                created_by = previous
        now = _iso(self._clock())
        fields = dict(secrets)
        if not fields:
            fields = {NO_SECRETS_FIELD: "1"}
        public = _public_document(
            name=ref.name,
            variant=variant,
            description=description,
            managed_by=managed_by,
            created_by=created_by,
            rotated_by=by,
            rotated_at=now,
            fields=public_fields,
        )
        meta = await self._translate(
            store.put(
                ref,
                fields,
                actor=self._actor(identity),
                public=public,
                **self._identity_kw(assertion),
            )
        )
        await self._bump()
        return await self._to_profile(meta)

    async def set_profile_meta(
        self,
        profile_id: str,
        *,
        description: str | None = None,
        managed_by: str | None = None,
        identity: KeystoneIdentity | None = None,
        assertion: str | None = None,
    ) -> None:
        if description is None and managed_by is None:
            return
        store = self._require_store()
        ref = profile_ref(self._provider.name, profile_id)
        existing = await self._translate(store.meta(ref))
        if existing is None:
            raise ProfileNotFound(profile_id)
        public = _copy_public(existing.public)
        header = public.setdefault("profile", {})
        if description is not None:
            header["description"] = description
        if managed_by is not None:
            header["managed_by"] = managed_by
        await self._translate(
            store.update_public(
                ref,
                public,
                actor=self._actor(identity),
                **self._identity_kw(assertion),
            )
        )
        await self._bump()

    async def delete_profile(
        self,
        profile_id: str,
        *,
        identity: KeystoneIdentity | None = None,
        assertion: str | None = None,
    ) -> None:
        store = self._require_store()
        ref = profile_ref(self._provider.name, profile_id)
        draft = await self._link_row(profile_id)
        meta = await self._translate(store.meta(ref))
        if meta is None and draft is None:
            raise ProfileNotFound(profile_id)
        if meta is not None:
            try:
                await self._translate(
                    store.delete(
                        ref,
                        actor=self._actor(identity),
                        **self._identity_kw(assertion),
                    )
                )
            except SecretInUse as exc:
                subjects = sorted(exc.subjects)
                if self.remote and not subjects:
                    bindings = await self.bindings_for(profile_id)
                    subjects = sorted(item.subject for item in bindings)
                raise ProfileInUse(subjects) from exc
            except SecretNotFound as exc:
                raise ProfileNotFound(profile_id) from exc
            if self.db is not None:
                await anyio.to_thread.run_sync(self.db.delete_check, profile_id)
        if draft is not None and self.db is not None:
            await anyio.to_thread.run_sync(self.db.delete_profile_link, profile_id)
        await self._bump()

    async def set_check(
        self,
        profile_id: str,
        ok: bool | None,
        check_identity: str | None,
        at: datetime,
    ) -> None:
        store = self._require_store()
        ref = profile_ref(self._provider.name, profile_id)
        meta = await self._translate(store.meta(ref))
        if meta is None:
            raise ProfileNotFound(profile_id)
        if self.db is None:
            raise StoreSchemaNewer(0, 0)

        def _write() -> None:
            assert self.db is not None
            self.db.set_check(profile_id, ok, check_identity, at, version=meta.version)

        await anyio.to_thread.run_sync(_write)

    async def use_profile(
        self,
        profile: Profile,
        purpose: BoxPurpose,
        identity: KeystoneIdentity | None,
        *,
        assertion: str | None = None,
    ) -> dict[str, str]:
        """Read one profile. This is the only ``store.use`` call in the process."""
        store = self._require_store()
        ref = profile_ref(self._provider.name, profile.id)
        on_behalf = None if identity is None else identity.sub
        try:
            values = await self._translate(
                store.use(
                    ref,
                    purpose=purpose.value,
                    caller=self._caller,
                    on_behalf_of=on_behalf,
                    on_behalf_verified=self._person_verified(identity),
                    **self._identity_kw(assertion),
                )
            )
        except LibrarySecretUnreadable as exc:
            raise SecretUnreadable from exc
        except SecretNotFound as exc:
            raise ProfileNotFound(profile.id) from exc
        return {key: value for key, value in values.items() if key != NO_SECRETS_FIELD}

    async def bind(
        self,
        subject: str,
        profile_id: str,
        *,
        replace: bool = False,
        position: int | None = None,
        identity: KeystoneIdentity | None = None,
        assertion: str | None = None,
    ) -> BindResult:
        store = self._require_store()
        normalized = normalize_subject(subject)
        if position is not None and (normalized == "default" or normalized.startswith("user:")):
            raise ValueError("position is only valid for a role binding")
        if position is not None and position < 1:
            raise ValueError("position must be 1 or greater")
        ref = profile_ref(self._provider.name, profile_id)
        if await self._translate(store.meta(ref)) is None:
            raise ProfileNotFound(profile_id)
        current = await self.bindings()
        actor = self._actor(identity)
        if normalized.startswith("role:"):
            ordered, result = _place_role(current.role, normalized, profile_id, replace, position)
            await self._translate(
                store.bind_roles(
                    self._namespace,
                    [
                        (item_subject, profile_ref(self._provider.name, item_id))
                        for item_subject, item_id in ordered
                    ],
                    actor=actor,
                    **self._identity_kw(assertion),
                )
            )
        else:
            existed = _find_subject(current, normalized)
            if existed is not None and not replace:
                raise BindingExists(existed.profile_id)
            await self._translate(
                store.bind(
                    self._namespace,
                    Subject.parse(normalized),
                    ref,
                    actor=actor,
                    **self._identity_kw(assertion),
                )
            )
            result = BindResult(existed is not None, None)
        await self._bump()
        return result

    async def set_roles(
        self,
        ordered: list[tuple[str, str]],
        *,
        identity: KeystoneIdentity | None = None,
        assertion: str | None = None,
    ) -> None:
        store = self._require_store()
        pairs: list[tuple[str, SecretRef]] = []
        for subject, profile_id in ordered:
            if not subject.startswith("role:") or normalize_subject(subject) != subject:
                raise ValueError("invalid subject")
            ref = profile_ref(self._provider.name, profile_id)
            if await self._translate(store.meta(ref)) is None:
                raise ProfileNotFound(profile_id)
            pairs.append((subject, ref))
        await self._translate(
            store.bind_roles(
                self._namespace,
                pairs,
                actor=self._actor(identity),
                **self._identity_kw(assertion),
            )
        )
        await self._bump()

    async def unbind(
        self,
        subject: str,
        *,
        identity: KeystoneIdentity | None = None,
        assertion: str | None = None,
    ) -> str:
        store = self._require_store()
        normalized = normalize_subject(subject)
        found = await self._translate(store.bindings(self._namespace))
        match = next((item for item in found if item.subject == normalized), None)
        if match is None:
            raise BindingNotFound(normalized)
        profile_id = f"{self._provider.name}/{match.ref.name}"
        actor = self._actor(identity)
        if normalized.startswith("role:"):
            remaining = [
                (item.subject, item.ref)
                for item in sorted(
                    (
                        item
                        for item in found
                        if item.position is not None and item.subject != normalized
                    ),
                    key=lambda item: item.position or 0,
                )
            ]
            await self._translate(
                store.bind_roles(
                    self._namespace,
                    remaining,
                    actor=actor,
                    **self._identity_kw(assertion),
                )
            )
        else:
            await self._translate(
                store.unbind(
                    self._namespace,
                    Subject.parse(normalized),
                    actor=actor,
                    **self._identity_kw(assertion),
                )
            )
        await self._bump()
        return profile_id

    async def bindings(self) -> Bindings:
        store = self._require_store()
        rows = [
            self._binding(item) for item in await self._translate(store.bindings(self._namespace))
        ]
        users = sorted(
            (item for item in rows if item.subject.startswith("user:")),
            key=lambda item: item.subject,
        )
        roles = sorted(
            (item for item in rows if item.position is not None),
            key=lambda item: item.position or 0,
        )
        default = next((item for item in rows if item.subject == "default"), None)
        return Bindings(user=users, role=roles, default=default)

    async def bindings_for(self, profile_id: str) -> list[Binding]:
        split_profile_id(profile_id, self._provider.name)
        found = await self.bindings()
        rows = [*found.user, *found.role]
        if found.default is not None:
            rows.append(found.default)
        return sorted(
            (item for item in rows if item.profile_id == profile_id),
            key=lambda item: item.subject,
        )

    async def lookup(self, sub: str, roles: Collection[str]) -> Match | None:
        """First match: ``user:<sub>``, then the earliest matching role, then default."""
        role_names = {_role_name(role) for role in roles}
        user_subject = "user:" + sub.lower()
        found = await self.bindings()
        user = next((item for item in found.user if item.subject == user_subject), None)
        if user is not None:
            profile = await self.get_profile(user.profile_id)
            if profile is None:
                return None
            return Match(profile, "user", user, [])
        matched: Binding | None = None
        not_used: list[Binding] = []
        for binding in found.role:
            if _role_name(binding.subject) not in role_names:
                continue
            if matched is None:
                matched = binding
            else:
                not_used.append(binding)
        if matched is not None:
            profile = await self.get_profile(matched.profile_id)
            if profile is None:
                return None
            return Match(profile, "role", matched, not_used)
        if found.default is None:
            return None
        profile = await self.get_profile(found.default.profile_id)
        if profile is None:
            return None
        return Match(profile, "default", found.default, [])

    async def revision(self) -> int:
        if self.db is None:
            raise StoreSchemaNewer(0, 0)
        return await anyio.to_thread.run_sync(self.db.revision)

    async def purge(self, now: datetime | None = None) -> int:
        moment = self._clock() if now is None else now
        removed = 0
        if self.db is not None:
            removed += await anyio.to_thread.run_sync(lambda: self.db.purge(moment))
            removed += await anyio.to_thread.run_sync(lambda: self.db.purge_profile_links(moment))
        if self.links is not None:
            removed += await self.links.purge(moment)
        if self._store is not None and not self.remote:
            cutoff = moment - timedelta(days=retention_days())
            removed += await self._store.purge_audit(cutoff)
        return removed

    async def issue_link(
        self,
        profile_id: str,
        purpose: str,
        *,
        draft: dict,
        by: str,
        ttl: int,
    ) -> IssuedLink:
        """Issue one form link and index it. A new link on the same target replaces the old one."""
        if purpose not in {"create", "rotate"}:
            raise ValueError("purpose must be create or rotate")
        if self.links is None or self.db is None:
            raise StoreSchemaNewer(0, 0)
        split_profile_id(profile_id, self._provider.name)
        secret_names = _secret_names(self._provider, str(draft.get("variant") or ""))
        token = await self.links.create(
            f"profile:{profile_id}",
            str(draft.get("variant") or ""),
            issued_for=None,
            context=draft,
            ttl=ttl,
            created_by=by,
            secret_fields=secret_names,
        )
        now = self._clock()
        created_at = _iso(now)
        expires_at = _iso(now + timedelta(seconds=ttl))
        digest = link_id(token)
        database = self.db

        def _write() -> None:
            database.put_profile_link(
                profile_id,
                purpose,
                digest,
                expires_at,
                by,
                created_at,
                draft,
            )

        await anyio.to_thread.run_sync(_write)
        return IssuedLink(token=token, link_id=digest, expires_at=expires_at)

    async def live_link_expiry(self, profile_id: str) -> str | None:
        """Expiry of the live index row, or None when the draft is gone."""
        link = await self._live_link(profile_id)
        if link is None:
            return None
        return link.expires_at

    async def drop_link_index(self, profile_id: str) -> None:
        if self.db is None:
            return
        await anyio.to_thread.run_sync(self.db.delete_profile_link, profile_id)

    async def audit(self, audit_filter: AuditFilter) -> list:
        store = self._require_store()
        return await store.audit(audit_filter)

    def _require_store(self) -> SecretStore:
        if self.schema_newer or self._store is None:
            raise StoreSchemaNewer(0, 0)
        return self._store

    def _identity_kw(self, assertion: str | None) -> dict[str, str]:
        if self.remote and assertion:
            return {"identity": assertion}
        return {}

    def _person_verified(self, identity: KeystoneIdentity | None) -> bool:
        if self.remote:
            return False
        return identity is not None

    async def _translate(self, awaitable: Any):
        try:
            return await awaitable
        except StoreUnavailable as exc:
            raise SecretsServiceUnavailable() from exc
        except PermissionDenied as exc:
            raise SecretsServiceDenied(exc.code) from exc

    def _actor(self, identity: KeystoneIdentity | None) -> Actor:
        if identity is None:
            return Actor(service=SERVICE, person=None, person_verified=False, via="cli")
        return Actor(
            service=SERVICE,
            person=identity.sub,
            person_verified=True,
            via="tool",
        )

    async def _bump(self) -> None:
        if self.db is None:
            return
        await anyio.to_thread.run_sync(self.db.bump_revision)

    async def _pending_profile(self, profile_id: str) -> Profile | None:
        link = await self._live_link(profile_id)
        if link is None or link.purpose != "create":
            return None
        return _profile_from_link(self._provider.name, link)

    async def _live_create(self, profile_id: str) -> ProfileLink | None:
        link = await self._live_link(profile_id)
        if link is None or link.purpose != "create":
            return None
        return link

    async def _live_link(self, profile_id: str) -> ProfileLink | None:
        link = await self._link_row(profile_id)
        if link is None or link.expires_at <= _iso(self._clock()):
            return None
        return link

    async def _live_links(self) -> list[ProfileLink]:
        if self.db is None:
            return []
        rows = await anyio.to_thread.run_sync(self.db.list_profile_links)
        now = _iso(self._clock())
        return [row for row in rows if row.expires_at > now]

    async def _link_row(self, profile_id: str) -> ProfileLink | None:
        if self.db is None:
            return None
        return await anyio.to_thread.run_sync(self.db.get_profile_link, profile_id)

    async def _to_profile(self, meta: SecretMeta) -> Profile:
        header = _profile_header(meta.public)
        fields = meta.public.get("fields") if isinstance(meta.public, dict) else None
        if not isinstance(fields, dict):
            fields = {}
        profile_id = f"{self._provider.name}/{meta.ref.name}"
        check = None
        if self.db is not None:
            check = await anyio.to_thread.run_sync(self.db.get_check, profile_id)
        if meta.state == "needs_reentry":
            state = "needs_reentry"
        elif check is not None and check.version == meta.version and check.ok is False:
            state = "check_failed"
        else:
            state = "ready"
        variant = header.get("variant")
        description = header.get("description")
        managed_by = header.get("managed_by")
        created_by = header.get("created_by")
        rotated_by = header.get("rotated_by")
        rotated_at = header.get("rotated_at")
        return Profile(
            id=profile_id,
            provider=self._provider.name,
            name=meta.ref.name,
            variant=variant if isinstance(variant, str) else "",
            description=description
            if isinstance(description, str) or description is None
            else None,
            state=state,
            public_fields=dict(fields),
            version=meta.version,
            created_at=_iso(meta.created_at),
            created_by=created_by if isinstance(created_by, str) else "",
            rotated_at=rotated_at if isinstance(rotated_at, str) else None,
            rotated_by=rotated_by if isinstance(rotated_by, str) else None,
            last_check_at=None if check is None else check.at,
            last_check_ok=None if check is None else check.ok,
            last_check_identity=None if check is None else check.identity,
            managed_by=managed_by if isinstance(managed_by, str) else None,
        )

    def _binding(self, item: LibraryBinding) -> Binding:
        return Binding(
            provider=self._provider.name,
            subject=item.subject,
            profile_id=f"{self._provider.name}/{item.ref.name}",
            position=item.position,
            created_at=_iso(item.created_at),
            created_by=item.created_by,
        )


def _place_role(
    current: list[Binding],
    subject: str,
    profile_id: str,
    replace: bool,
    position: int | None,
) -> tuple[list[tuple[str, str]], BindResult]:
    existed = next((item for item in current if item.subject == subject), None)
    if existed is not None and not replace:
        raise BindingExists(existed.profile_id)
    remaining = [(item.subject, item.profile_id) for item in current if item.subject != subject]
    if position is None:
        if existed is not None:
            place = min(
                next(index for index, item in enumerate(current) if item.subject == subject),
                len(remaining),
            )
        else:
            place = len(remaining)
    elif position > len(remaining) + 1:
        place = len(remaining)
    else:
        place = position - 1
    remaining.insert(place, (subject, profile_id))
    return remaining, BindResult(existed is not None, place + 1)


def _find_subject(found: Bindings, subject: str) -> Binding | None:
    if subject == "default":
        return found.default
    return next((item for item in found.user if item.subject == subject), None)


def _profile_header(public: dict) -> dict:
    if not isinstance(public, dict):
        return {}
    header = public.get("profile")
    if isinstance(header, dict):
        return header
    return {}


def _copy_public(public: dict) -> dict:
    header = dict(_profile_header(public))
    fields = public.get("fields") if isinstance(public, dict) else None
    if not isinstance(fields, dict):
        fields = {}
    return {"profile": header, "fields": dict(fields)}


def _public_document(
    *,
    name: str,
    variant: str,
    description: str | None,
    managed_by: str | None,
    created_by: str,
    rotated_by: str,
    rotated_at: str,
    fields: dict,
) -> dict:
    return {
        "profile": {
            "name": name,
            "variant": variant,
            "description": description,
            "managed_by": managed_by,
            "created_by": created_by,
            "rotated_by": rotated_by,
            "rotated_at": rotated_at,
        },
        "fields": dict(fields),
    }


def normalize_subject(subject: str) -> str:
    """`user:` is lowercased. `role:` must match the role pattern. `default` is itself."""
    if subject.lower().startswith("user:"):
        rest = subject.split(":", 1)[1].lower()
        if not rest or any(character.isspace() for character in rest):
            raise ValueError("invalid subject")
        return "user:" + rest
    if subject == "default":
        return subject
    if _ROLE_SUBJECT.fullmatch(subject):
        return subject
    raise ValueError("invalid subject")


def _profile_from_link(provider: str, link: ProfileLink) -> Profile | None:
    draft = link.draft
    profile_id = draft.get("profile")
    if not isinstance(profile_id, str) or profile_id != link.profile_id:
        profile_id = link.profile_id
    try:
        name = split_profile_id(profile_id, provider)
    except ValueError:
        return None
    variant = draft.get("variant")
    description = draft.get("description")
    managed_by = draft.get("managed_by")
    public = draft.get("public_fields")
    if not isinstance(public, dict):
        public = {}
    return Profile(
        id=profile_id,
        provider=provider,
        name=name,
        variant=variant if isinstance(variant, str) else "",
        description=description if isinstance(description, str) or description is None else None,
        state="awaiting_secrets",
        public_fields={key: value for key, value in public.items() if isinstance(value, str)},
        version=0,
        created_at=link.created_at,
        created_by=link.created_by,
        rotated_at=None,
        rotated_by=None,
        last_check_at=None,
        last_check_ok=None,
        last_check_identity=None,
        managed_by=managed_by if isinstance(managed_by, str) else None,
    )


def _secret_names(provider: Provider, variant_name: str) -> tuple[str, ...]:
    variant = next((item for item in provider.variants if item.name == variant_name), None)
    if variant is None:
        return ()
    known = {field.name: field for field in provider.fields}
    return tuple(name for name in variant.fields if known[name].secret)


def _role_name(subject: str) -> str:
    if subject.startswith("role:"):
        return subject[5:]
    return subject


def _iso(moment: datetime) -> str:
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    else:
        moment = moment.astimezone(timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")
