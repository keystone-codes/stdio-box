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
from keystone_secrets.backends.local_sqlite import LocalSqliteStore, SchemaNewer
from keystone_secrets.protocol import (
    Actor,
    AuditFilter,
    Caller,
    Health,
    Permission,
    Scope,
    SecretInUse,
    SecretMeta,
    SecretNotFound,
    SecretRef,
    SecretStore,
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
from stdio_box.store.boxdb import BoxDb, open_box_db, retention_days
from stdio_box.store.errors import (
    BindingExists,
    BindingNotFound,
    ProfileExists,
    ProfileInUse,
    ProfileNotFound,
    SecretUnreadable,
    StoreSchemaNewer,
)
from stdio_box.store.repo import normalize_subject

SERVICE = "stdio-box"
NO_SECRETS_FIELD = "_none"
_PROFILE_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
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


class _OpenRequest:
    def __init__(
        self,
        data_dir: Path,
        store_key: str,
        clock: Callable[[], datetime] | None,
    ) -> None:
        self.data_dir = data_dir
        self.store_key = store_key
        self.clock = clock


async def open_secret_store(config_like: Any) -> SecretStore:
    """Open the secret store. This build always uses local SQLite."""
    data_dir = Path(config_like.data_dir)
    clock = getattr(config_like, "clock", None)
    kwargs: dict[str, Any] = {
        "master_key": config_like.store_key,
        "path": data_dir / _SECRETS_DB,
    }
    if clock is not None:
        kwargs["clock"] = clock
    return await LocalSqliteStore.open(**kwargs)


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
        store_key: str,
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
                store = await open_secret_store(_OpenRequest(directory, store_key, tick))
            except SchemaNewer:
                schema_newer = True
                store = None
        opened = cls(provider, database, store, tick, schema_newer=schema_newer)
        if store is not None:
            report = await store.health()
            opened.key_state = report.key
        return opened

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
        report = await self._store.health()
        self.key_state = report.key
        return report

    async def get_profile(self, profile_id: str) -> Profile | None:
        store = self._require_store()
        try:
            ref = profile_ref(self._provider.name, profile_id)
        except ValueError:
            return None
        meta = await store.meta(ref)
        if meta is None:
            return None
        return await self._to_profile(meta)

    async def list_profiles(self) -> list[Profile]:
        store = self._require_store()
        metas = await store.list(self._namespace, Scope.PLATFORM, "")
        profiles = [await self._to_profile(meta) for meta in metas]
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
        del assertion
        store = self._require_store()
        ref = profile_ref(self._provider.name, profile_id)
        existing = await store.meta(ref)
        if create_only and existing is not None:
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
        meta = await store.put(ref, fields, actor=self._actor(identity), public=public)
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
        del assertion
        if description is None and managed_by is None:
            return
        store = self._require_store()
        ref = profile_ref(self._provider.name, profile_id)
        existing = await store.meta(ref)
        if existing is None:
            raise ProfileNotFound(profile_id)
        public = _copy_public(existing.public)
        header = public.setdefault("profile", {})
        if description is not None:
            header["description"] = description
        if managed_by is not None:
            header["managed_by"] = managed_by
        await store.update_public(ref, public, actor=self._actor(identity))
        await self._bump()

    async def delete_profile(
        self,
        profile_id: str,
        *,
        identity: KeystoneIdentity | None = None,
        assertion: str | None = None,
    ) -> None:
        del assertion
        store = self._require_store()
        ref = profile_ref(self._provider.name, profile_id)
        try:
            await store.delete(ref, actor=self._actor(identity))
        except SecretInUse as exc:
            raise ProfileInUse(sorted(exc.subjects)) from exc
        except SecretNotFound as exc:
            raise ProfileNotFound(profile_id) from exc
        if self.db is not None:
            await anyio.to_thread.run_sync(self.db.delete_check, profile_id)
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
        meta = await store.meta(ref)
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
        del assertion
        store = self._require_store()
        ref = profile_ref(self._provider.name, profile.id)
        on_behalf = None if identity is None else identity.sub
        try:
            values = await store.use(
                ref,
                purpose=purpose.value,
                caller=self._caller,
                on_behalf_of=on_behalf,
                on_behalf_verified=identity is not None,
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
        del assertion
        store = self._require_store()
        normalized = normalize_subject(subject)
        if position is not None and (normalized == "default" or normalized.startswith("user:")):
            raise ValueError("position is only valid for a role binding")
        if position is not None and position < 1:
            raise ValueError("position must be 1 or greater")
        ref = profile_ref(self._provider.name, profile_id)
        if await store.meta(ref) is None:
            raise ProfileNotFound(profile_id)
        current = await self.bindings()
        actor = self._actor(identity)
        if normalized.startswith("role:"):
            ordered, result = _place_role(current.role, normalized, profile_id, replace, position)
            await store.bind_roles(
                self._namespace,
                [
                    (item_subject, profile_ref(self._provider.name, item_id))
                    for item_subject, item_id in ordered
                ],
                actor=actor,
            )
        else:
            existed = _find_subject(current, normalized)
            if existed is not None and not replace:
                raise BindingExists(existed.profile_id)
            await store.bind(
                self._namespace,
                Subject.parse(normalized),
                ref,
                actor=actor,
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
        del assertion
        store = self._require_store()
        pairs: list[tuple[str, SecretRef]] = []
        for subject, profile_id in ordered:
            if not subject.startswith("role:") or normalize_subject(subject) != subject:
                raise ValueError("invalid subject")
            ref = profile_ref(self._provider.name, profile_id)
            if await store.meta(ref) is None:
                raise ProfileNotFound(profile_id)
            pairs.append((subject, ref))
        await store.bind_roles(self._namespace, pairs, actor=self._actor(identity))
        await self._bump()

    async def unbind(
        self,
        subject: str,
        *,
        identity: KeystoneIdentity | None = None,
        assertion: str | None = None,
    ) -> str:
        del assertion
        store = self._require_store()
        normalized = normalize_subject(subject)
        found = await store.bindings(self._namespace)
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
            await store.bind_roles(self._namespace, remaining, actor=actor)
        else:
            await store.unbind(self._namespace, Subject.parse(normalized), actor=actor)
        await self._bump()
        return profile_id

    async def bindings(self) -> Bindings:
        store = self._require_store()
        rows = [self._binding(item) for item in await store.bindings(self._namespace)]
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
        if self._store is not None:
            cutoff = moment - timedelta(days=retention_days())
            removed += await self._store.purge_audit(cutoff)
        return removed

    async def audit(self, audit_filter: AuditFilter) -> list:
        store = self._require_store()
        return await store.audit(audit_filter)

    def _require_store(self) -> SecretStore:
        if self.schema_newer or self._store is None:
            raise StoreSchemaNewer(0, 0)
        return self._store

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
