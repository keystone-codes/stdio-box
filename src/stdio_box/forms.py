"""``/creds/{token}``: a thin wrapper around ``keystone_secrets.forms``.

The page, CSRF cookie, and host check belong to the library. This module
turns a saved form into a profile: provider check, secret write, bindings
from the link context, and the call-log row.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Protocol

import anyio
from keystone_secrets.forms import (
    SECURITY_HEADERS,
    FormField,
    FormHandler,
    FormLink,
    FormLinkStore,
    FormRequest,
    FormSpec,
    Rejected,
    Saved,
    link_id,
)
from keystone_secrets.forms.page import pick_lang, render_message, render_page
from starlette.requests import Request
from starlette.responses import HTMLResponse, Response
from starlette.routing import Route

from stdio_box.checks import run_checks, variant_title
from stdio_box.config import Config
from stdio_box.provider import Provider
from stdio_box.secrets import BoxSecrets
from stdio_box.url_policy import UrlPolicy

_BODY_LIMIT = 16 * 1024 + 1
_REMOVED_RU = "Учётка удалена или уже сохранена. Попросите администратора выдать новую ссылку."
_REMOVED_EN = "The account was removed or already saved. Ask the administrator for a new link."
_DOWN_RU = "Сохранить не удалось, откройте ссылку позже."
_DOWN_EN = "Could not save. Open the link again later."


class FormStats(Protocol):
    """Counters the instance manager already publishes in its status snapshot."""

    def note_form_issued(self) -> None: ...

    def note_form_submitted(self, outcome: str) -> None: ...

    def reset_failed(self, profile_id: str) -> None: ...


class BoxForms:
    """Route adapter: one ``FormSpec`` per variant that has a secret field."""

    def __init__(
        self,
        *,
        config: Config,
        provider: Provider,
        secrets: BoxSecrets,
        manager: FormStats | None,
        links: FormLinkStore,
        csrf_key: bytes,
    ) -> None:
        self._config = config
        self._provider = provider
        self._secrets = secrets
        self._manager = manager
        self._links = links
        self._handler = FormHandler(
            links=links,
            specs=self.specs(),
            csrf_key=csrf_key,
            public_base_url=config.public_base_url,
            path_prefix="/creds/",
            cookie_name="__Host-box_form",
            extra_hosts=("127.0.0.1", "localhost"),
        )

    def specs(self) -> dict[str, FormSpec]:
        known = {field.name: field for field in self._provider.fields}
        account = FormField(name="_profile", label_ru="Учётка", label_en="Account", secret=False)
        built: dict[str, FormSpec] = {}
        for variant in self._provider.variants:
            if not any(known[name].secret for name in variant.fields):
                continue
            fields = [account]
            for name in variant.fields:
                field = known[name]
                fields.append(
                    FormField(
                        name=field.name,
                        label_ru=field.hint,
                        label_en=field.hint,
                        secret=field.secret,
                        max_length=field.max_length,
                    )
                )
            title = f"{self._provider.title} — {variant_title(variant)}"
            built[variant.name] = FormSpec(
                title_ru=title,
                title_en=title,
                fields=tuple(fields),
            )
        return built

    async def handle_request(self, request: Request) -> HTMLResponse:
        token = str(request.path_params.get("token", ""))
        link = await self._links.peek(token)
        shown = await self._shown(link)

        async def save(found: FormLink, values: dict[str, str]) -> Saved | Rejected:
            return await self.save(found, values, token=token)

        try:
            outcome = await self._handler.handle(
                token,
                FormRequest(
                    method=request.method,
                    headers={key.lower(): value for key, value in request.headers.items()},
                    cookies=dict(request.cookies),
                    body=await _read_body(request),
                ),
                viewer=None,
                shown=shown,
                save=save,
                lang=None,
            )
        except Exception:
            return _down_page(request.headers.get("accept-language"))
        if request.method.upper() == "GET" and outcome.status == 200 and self._manager is not None:
            self._manager.note_form_issued()
        return _html(outcome)

    async def save(
        self, link: FormLink, values: dict[str, str], *, token: str = ""
    ) -> Saved | Rejected:
        draft = link.context if isinstance(link.context, dict) else {}
        profile_id = draft.get("profile")
        purpose = draft.get("purpose")
        variant_name = draft.get("variant")
        if (
            not isinstance(profile_id, str)
            or purpose not in {"create", "rotate"}
            or not isinstance(variant_name, str)
        ):
            return Rejected(_REMOVED_RU, _REMOVED_EN)
        variant = _variant(self._provider, variant_name)
        if variant is None:
            return Rejected(_REMOVED_RU, _REMOVED_EN)
        existing = await self._secrets.get_profile(profile_id)
        indexed = await self._secrets.live_link_expiry(profile_id)
        if purpose == "create":
            if indexed is None or existing is not None:
                return Rejected(_REMOVED_RU, _REMOVED_EN)
        elif existing is None:
            return Rejected(_REMOVED_RU, _REMOVED_EN)
        public = _public_for_check(draft, existing)
        result = await run_checks(
            self._provider,
            variant,
            {**public, **values},
            instances=self._manager,
            config=_url_policy(self._config),
        )
        if result.ok is False:
            if self._manager is not None:
                self._manager.note_form_submitted("rejected")
            await self._audit(token, profile_id, purpose, "rejected", link.attempts + 1)
            notice_ru, notice_en = _failure_notice(variant_title(variant), result)
            return Rejected(notice_ru, notice_en)
        description = draft.get("description")
        managed_by = draft.get("managed_by")
        await self._secrets.put_profile(
            profile_id,
            variant=variant_name,
            public_fields=public,
            secrets=values,
            description=description if isinstance(description, str) else None,
            managed_by=managed_by if isinstance(managed_by, str) else None,
            by=link.created_by,
            identity=None,
        )
        await self._secrets.set_check(
            profile_id,
            result.ok,
            result.identity,
            datetime.now(timezone.utc),
        )
        note_ru, note_en = await self._apply_bindings(draft, profile_id)
        await self._secrets.drop_link_index(profile_id)
        if self._manager is not None:
            self._manager.reset_failed(profile_id)
            self._manager.note_form_submitted("saved")
        await self._audit(token, profile_id, purpose, "saved", link.attempts)
        return _saved(variant_title(variant), result.ok, result.identity, note_ru, note_en)

    async def _shown(self, link: FormLink | None) -> dict[str, str]:
        if link is None:
            return {}
        draft = link.context if isinstance(link.context, dict) else {}
        profile_id = draft.get("profile")
        if not isinstance(profile_id, str):
            profile_id = ""
        pending = draft.get("public_fields")
        if not isinstance(pending, dict):
            pending = {}
        shown: dict[str, str] = {"_profile": profile_id}
        if draft.get("purpose") == "rotate" and profile_id:
            profile = await self._secrets.get_profile(profile_id)
            if profile is not None:
                for key, value in profile.public_fields.items():
                    if isinstance(value, str):
                        shown[key] = value
        for key, value in pending.items():
            if isinstance(key, str) and isinstance(value, str):
                shown[key] = value
        shown["_profile"] = profile_id
        return shown

    async def _apply_bindings(
        self, draft: Mapping[str, object], profile_id: str
    ) -> tuple[str, str]:
        raw = draft.get("bindings")
        if not isinstance(raw, list):
            return "", ""
        failed: list[str] = []
        for item in raw:
            if not isinstance(item, dict):
                continue
            subject = item.get("subject")
            if not isinstance(subject, str) or not subject:
                continue
            position = item.get("position")
            if not isinstance(position, int):
                position = None
            try:
                await self._secrets.bind(
                    subject,
                    profile_id,
                    replace=True,
                    position=position,
                    identity=None,
                )
            except Exception:
                failed.append(subject)
                await self._audit_binding(profile_id, subject)
        if not failed:
            return "", ""
        return " Некоторые привязки не сохранились.", " Some bindings were not saved."

    async def _audit(
        self, token: str, profile_id: str, purpose: str, outcome: str, attempts: int
    ) -> None:
        database = self._secrets.db
        if database is None:
            return
        digest = link_id(token) if token else ""

        def _write() -> None:
            database.record(
                "form",
                profile_id=profile_id,
                outcome=outcome,
                detail={"link": digest, "purpose": purpose, "attempts": attempts},
            )

        await anyio.to_thread.run_sync(_write)

    async def _audit_binding(self, profile_id: str, subject: str) -> None:
        database = self._secrets.db
        if database is None:
            return

        def _write() -> None:
            database.record(
                "form",
                profile_id=profile_id,
                outcome="binding_failed",
                detail={"subject": subject},
            )

        await anyio.to_thread.run_sync(_write)


def creds_route(forms: BoxForms | None) -> Route:
    """``/creds/{token}`` on the facade. No bearer check."""

    async def endpoint(request: Request) -> Response:
        if forms is None:
            return _down_page(request.headers.get("accept-language"))
        return await forms.handle_request(request)

    return Route(
        "/creds/{token}",
        endpoint=endpoint,
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
    )


def _html(outcome: object) -> HTMLResponse:
    from keystone_secrets.forms import FormResponse

    if not isinstance(outcome, FormResponse):
        raise TypeError("form handler must return FormResponse")
    return HTMLResponse(outcome.html, status_code=outcome.status, headers=dict(outcome.headers))


def _down_page(accept_language: str | None) -> HTMLResponse:
    lang = pick_lang(None, accept_language)
    message = _DOWN_RU if lang == "ru" else _DOWN_EN
    html = render_page(
        render_message(message),
        title="Ввод секрета" if lang == "ru" else "Credential entry",
        tone="tone-stop",
        lang=lang,
    )
    return HTMLResponse(html, status_code=503, headers=dict(SECURITY_HEADERS))


def _public_for_check(draft: Mapping[str, object], existing: object) -> dict[str, str]:
    public: dict[str, str] = {}
    if draft.get("purpose") == "rotate" and existing is not None:
        fields = getattr(existing, "public_fields", {})
        if isinstance(fields, dict):
            public.update({key: value for key, value in fields.items() if isinstance(value, str)})
    pending = draft.get("public_fields")
    if isinstance(pending, dict):
        public.update({key: value for key, value in pending.items() if isinstance(value, str)})
    return public


def _failure_notice(title: str, result: object) -> tuple[str, str]:
    rows = getattr(result, "results", ())
    status = next((item.get("http_status") for item in rows if item.get("ok") is False), None)
    if isinstance(status, int):
        return (
            f"{title} не принял эти значения (HTTP {status}).",
            f"{title} did not accept these values (HTTP {status}).",
        )
    return (
        f"{title} не принял эти значения.",
        f"{title} did not accept these values.",
    )


def _saved(title: str, ok: bool | None, identity: str | None, note_ru: str, note_en: str) -> Saved:
    if ok is None:
        return Saved(
            message_ru=f"Сохранено, но проверить у {title} не удалось.{note_ru}",
            message_en=f"Saved, but {title} could not be reached to check them.{note_en}",
        )
    if identity:
        return Saved(
            message_ru=(
                f"Сохранено. {title} сообщает, что это учётка {identity}. "
                f"Страницу можно закрыть.{note_ru}"
            ),
            message_en=(
                f"Saved. {title} says this account is {identity}. You can close this page.{note_en}"
            ),
        )
    return Saved(
        message_ru=f"Сохранено. Страницу можно закрыть.{note_ru}",
        message_en=f"Saved. You can close this page.{note_en}",
    )


def _variant(provider: Provider, name: str):
    for variant in provider.variants:
        if variant.name == name:
            return variant
    return None


def _url_policy(config: Config) -> UrlPolicy:
    return UrlPolicy(
        allow_http_urls=config.allow_http_urls,
        allow_private_urls=config.allow_private_urls,
        allowed_url_hosts=config.allowed_url_hosts,
    )


async def _read_body(request: Request) -> bytes:
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        chunks.append(chunk)
        size += len(chunk)
        if size >= _BODY_LIMIT:
            break
    body = b"".join(chunks)
    if len(body) > _BODY_LIMIT:
        return body[:_BODY_LIMIT]
    return body
