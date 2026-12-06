"""HTTP facade: host check, bearer, MCP, and the open health route."""

import hmac
import re
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AbstractAsyncContextManager, AsyncExitStack, asynccontextmanager
from typing import Any, Protocol

import mcp.types as types
from keystone_secrets.backends.local_sqlite import SchemaNewer
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.types import Receive, Scope, Send

from stdio_box import __version__
from stdio_box._vendor.keystone_identity import KeystoneIdentity
from stdio_box.catalog import Catalog
from stdio_box.config import Config
from stdio_box.creds_tools import TOOLS, handler_for
from stdio_box.identity import CallRejected, IdentityKeys, ReplayCache, verify_call
from stdio_box.logs import RequestLogMiddleware
from stdio_box.provider import Provider
from stdio_box.refusals import INVALID_ARGUMENT, NOT_AVAILABLE, Refusal
from stdio_box.runtime import get_install, get_isolation
from stdio_box.store.errors import StoreSchemaNewer
from stdio_box.store.health import healthz_body

_PORT = re.compile(r":\d+\Z")


class Forwarder(Protocol):
    """Runs one published tool on the provider server."""

    async def call(
        self,
        identity: KeystoneIdentity,
        name: str,
        child_name: str,
        arguments: dict[str, Any],
        *,
        identity_token: str | None = None,
    ) -> types.CallToolResult: ...


class UnavailableForwarder:
    """Used until a child process can take the call."""

    async def call(
        self,
        _identity: KeystoneIdentity,
        _name: str,
        _child_name: str,
        _arguments: dict[str, Any],
        *,
        identity_token: str | None = None,
    ) -> types.CallToolResult:
        return Refusal(
            NOT_AVAILABLE,
            "server tool calls are not available yet",
            "The box accepted the call but cannot run the server tool in this build.",
        ).as_result()


def health_details() -> dict[str, object]:
    """Facade fields for an internal ``/healthz``.

    ``isolation`` is the wrapper value from :func:`get_isolation`: ``unknown``
    until a child starts, then ``per_slot_uid`` or ``shared_uid``. ``install``
    is ``unknown`` until launch records ``install_status``; then it is that
    object (``key``, ``at``, ``duration_ms``, ``from_cache``). ``store`` stays
    ``unknown`` until this process has opened the store. ``unknown`` is not a
    failure, so ``status`` is ``ok``.
    """
    return {
        "status": "ok",
        "store": "unknown",
        "isolation": get_isolation(),
        "install": get_install(),
    }


class _Runtime:
    """Mutable process state filled in before requests, or during lifespan."""

    def __init__(
        self,
        forwarder: Forwarder,
        store: object | None,
        schema_newer: bool,
        whoami: Callable[[KeystoneIdentity], Awaitable[types.CallToolResult]] | None,
        background: Callable[[], AbstractAsyncContextManager[None]] | None,
    ) -> None:
        self.forwarder = forwarder
        self.store = store
        self.schema_newer = schema_newer
        self.whoami = whoami
        self.background = background
        self.creds: object | None = None
        self.forms: object | None = None


def build_app(
    config: Config,
    provider: Provider,
    catalog: Catalog,
    forwarder: Forwarder,
    store: object | None = None,
    *,
    schema_newer: bool = False,
    whoami: Callable[[KeystoneIdentity], Awaitable[types.CallToolResult]] | None = None,
    background: Callable[[], AbstractAsyncContextManager[None]] | None = None,
    form_stats: object | None = None,
    creds: object | None = None,
    forms: object | None = None,
    identity_keys: IdentityKeys | None = None,
    open_secrets: Callable[[], Awaitable[object]] | None = None,
    wire: Callable[[object], tuple] | None = None,
) -> Starlette:
    """Starlette app for ``/mcp`` and ``/healthz``.

    ``open_secrets`` runs inside the request loop, before the instance manager.
    ``wire`` turns the opened store into the forwarder, ``creds_whoami``, and
    the background task. A longer tuple also sets ``creds`` and ``forms``.
    ``form_stats`` is accepted so existing callers keep the same signature.
    """
    runtime = _Runtime(forwarder, store, schema_newer, whoami, background)
    runtime.creds = creds
    runtime.forms = forms
    replay_cache = ReplayCache()
    # Keys are not fetched here: the gateway may start after this process.
    if identity_keys is None:
        identity_keys = IdentityKeys(config.identity_jwks_url)
    server = _build_server(config, provider, catalog, runtime, replay_cache, identity_keys)
    sessions = StreamableHTTPSessionManager(app=server, stateless=True, json_response=True)

    class _McpEndpoint:
        async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
            await sessions.handle_request(scope, receive, send)

    @asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        async with AsyncExitStack() as stack:
            opened: object | None = None
            if open_secrets is not None:
                try:
                    opened = await open_secrets()
                except (StoreSchemaNewer, SchemaNewer):
                    runtime.schema_newer = True
                    runtime.store = None
                else:
                    runtime.store = opened
                    runtime.schema_newer = bool(getattr(opened, "schema_newer", False))
                    if wire is not None and not runtime.schema_newer:
                        wired = wire(opened)
                        runtime.forwarder = wired[0]
                        runtime.whoami = wired[1]
                        runtime.background = wired[2]
                        if len(wired) > 3:
                            runtime.creds = wired[3]
                        if len(wired) > 4:
                            runtime.forms = wired[4]
                if opened is not None:
                    stack.push_async_callback(opened.close)
            if runtime.background is not None and not runtime.schema_newer:
                await stack.enter_async_context(runtime.background())
            await stack.enter_async_context(sessions.run())
            yield

    app = Starlette(
        routes=[
            Route(
                "/mcp",
                endpoint=_McpGate(_McpEndpoint(), config),
                methods=["GET", "POST", "DELETE"],
            ),
            Route("/healthz", endpoint=_healthz_route(runtime), methods=["GET"]),
            Route(
                "/creds/{token}",
                endpoint=_creds_endpoint(runtime),
                methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
            ),
        ],
        lifespan=lifespan,
    )
    app.add_middleware(RequestLogMiddleware)
    return app


def _build_server(
    config: Config,
    provider: Provider,
    catalog: Catalog,
    runtime: _Runtime,
    replay_cache: ReplayCache,
    identity_keys: IdentityKeys,
) -> Server:
    server: Server = Server("stdio-box", version=__version__)
    if not hasattr(server, "list_tools"):
        # mcp 1.28 registers tools through these decorators. An older constructor
        # that took on_list_tools is not available on this pin.
        raise RuntimeError("MCP server has no list_tools decorator")

    @server.list_tools()
    async def _list_tools() -> list[types.Tool]:
        return catalog.published_tools() + list(TOOLS)

    @server.call_tool(validate_input=False)
    async def _call_tool(name: str, arguments: dict[str, Any]) -> types.CallToolResult:
        try:
            request = server.request_context.request
        except LookupError:
            request = None
        headers = _headers_from_request(request)
        try:
            identity = await verify_call(headers, name, config, replay_cache, identity_keys)
        except CallRejected as exc:
            return exc.refusal.as_result()
        if name == "creds_whoami" and runtime.whoami is not None:
            return await runtime.whoami(identity)
        handler = handler_for(name)
        if handler is not None:
            return await handler(
                provider,
                identity,
                arguments,
                runtime.creds,
                assertion=headers.get("x-keystone-identity"),
            )
        child = catalog.child_name(name)
        if child is not None:
            token = headers.get("x-keystone-identity")
            return await runtime.forwarder.call(
                identity, name, child, arguments, identity_token=token
            )
        return Refusal(
            INVALID_ARGUMENT,
            "unknown tool",
            "The tool name is not published by this box.",
        ).as_result()

    return server


def _headers_from_request(request: Any) -> dict[str, str]:
    if request is None:
        return {}
    return {key.lower(): value for key, value in request.headers.items()}


def _creds_endpoint(runtime: _Runtime) -> Callable[[Request], Awaitable[object]]:
    """``/creds/{token}`` reads the forms built during lifespan. No bearer check."""

    async def endpoint(request: Request) -> object:
        forms = runtime.forms
        if forms is None or not hasattr(forms, "handle_request"):
            from stdio_box.forms import _down_page

            return _down_page(request.headers.get("accept-language"))
        return await forms.handle_request(request)

    return endpoint


class _McpGate:
    """Host check, then bearer, then the MCP session. Both run before MCP parsing."""

    def __init__(self, inner: Any, config: Config) -> None:
        self._inner = inner
        self._config = config

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            host = _header(scope, b"host")
            if not _host_allowed(host, self._config):
                response = JSONResponse({"error": "misdirected_request"}, status_code=421)
                await response(scope, receive, send)
                return
            if not _bearer_ok(_header(scope, b"authorization"), self._config.bearer_token):
                response = JSONResponse(
                    {"error": "unauthorized"},
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer"},
                )
                await response(scope, receive, send)
                return
        await self._inner(scope, receive, send)


def _host_allowed(host_header: str | None, config: Config) -> bool:
    if host_header is None:
        return False
    name = _hostname(host_header)
    if name is None:
        return False
    audience = config.identity_audience.lower()
    allowed = {
        audience,
        f"{audience}-mcp",
        "localhost",
        "127.0.0.1",
        *(item.lower() for item in config.allowed_hosts),
    }
    return name in allowed


def _hostname(host_header: str) -> str | None:
    value = host_header.strip().lower()
    if not value:
        return None
    if value.startswith("["):
        end = value.find("]")
        if end <= 1:
            return None
        rest = value[end + 1 :]
        if rest and _PORT.fullmatch(rest) is None:
            return None
        return value[1:end]
    if value.count(":") > 1:
        return None
    if ":" in value:
        name, _port = value.rsplit(":", 1)
        if not name or not _port.isdigit():
            return None
        return name
    return value


def _bearer_ok(authorization: str | None, expected: str) -> bool:
    expected_b = expected.encode("utf-8")
    if authorization is None:
        hmac.compare_digest(expected_b, expected_b)
        return False
    scheme, separator, token = authorization.partition(" ")
    if separator != " " or scheme.lower() != "bearer" or token == "" or token != token.strip():
        hmac.compare_digest(expected_b, expected_b)
        return False
    got = token.encode("utf-8")
    if len(got) != len(expected_b):
        hmac.compare_digest(expected_b, expected_b)
        return False
    return hmac.compare_digest(got, expected_b)


def _header(scope: Scope, name: bytes) -> str | None:
    for key, value in scope.get("headers") or ():
        if key.lower() == name:
            return value.decode("latin-1")
    return None


def _healthz_route(runtime: _Runtime):
    async def healthz(request: Request) -> JSONResponse:
        return _healthz(request, runtime.store, schema_newer=runtime.schema_newer)

    return healthz


def _healthz(
    request: Request,
    store: object | None = None,
    *,
    schema_newer: bool = False,
) -> JSONResponse:
    """Internal callers see status and store. The public proxy sees the code and ``{}``.

    ``X-Forwarded-Host`` keeps the status code the store would have returned and
    replaces the body with ``{}``. Until the store is opened, the facade body
    stays as it is: ``store`` is ``unknown`` and that is not a failure.
    ``isolation`` comes from the wrapper. ``install`` comes from
    ``install_status`` once launch has passed ``--installed``, and is
    ``unknown`` until then.
    """
    forwarded = _forwarded_host(request)
    details = health_details()
    if store is None and not schema_newer:
        if forwarded is not None:
            return JSONResponse({})
        return JSONResponse(details)
    status_code, body = healthz_body(
        store,
        schema_newer=schema_newer,
        forwarded_host=forwarded,
        isolation=details["isolation"],
        install=details["install"],
    )
    return JSONResponse(body, status_code=status_code)


def _forwarded_host(request: Request) -> str | None:
    """The public proxy sets ``X-Forwarded-Host``. An empty value still counts."""
    if "x-forwarded-host" not in request.headers:
        return None
    return request.headers["x-forwarded-host"] or "-"
