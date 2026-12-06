"""Tool errors returned to the client as one JSON text block."""

import json
import logging
from dataclasses import dataclass
from typing import Any

import mcp.types as types

_LOG = logging.getLogger("stdio_box.secrets")

IDENTITY_REJECTED = "identity_rejected"
NO_CREDENTIALS_PROFILE = "no_credentials_profile"
TOOL_NOT_IN_PROFILE = "tool_not_in_profile"
PROFILE_NEEDS_REENTRY = "profile_needs_reentry"
INSTANCE_UNAVAILABLE = "instance_unavailable"
INSTANCE_FAILED = "instance_failed"
INSTANCES_EXHAUSTED = "instances_exhausted"
INSTANCE_BUSY = "instance_busy"
UPSTREAM_TIMEOUT = "upstream_timeout"
NOT_AVAILABLE = "not_available"
INVALID_ARGUMENT = "invalid_argument"
UNKNOWN_PROVIDER = "unknown_provider"
PROFILE_EXISTS = "profile_exists"
PROFILE_NOT_FOUND = "profile_not_found"
PROFILE_IN_USE = "profile_in_use"
BINDING_EXISTS = "binding_exists"
BINDING_NOT_FOUND = "binding_not_found"
SECRET_FIELD_IN_CHAT = "secret_field_in_chat"
SECRET_REENTRY_REQUIRED = "secret_reentry_required"
MISSING_FIELDS = "missing_fields"
FORM_UNAVAILABLE = "form_unavailable"
CHECK_FAILED = "check_failed"
SNAPSHOT_INVALID = "snapshot_invalid"
DESIRED_NOT_FOUND = "desired_not_found"
DESIRED_INVALID = "desired_invalid"
SYNC_PLAN_STALE = "sync_plan_stale"
SECRETS_UNAVAILABLE = "secrets_unavailable"
SECRETS_DENIED = "secrets_denied"


@dataclass(frozen=True)
class Refusal:
    """A failed tool call. ``retryable`` stays on the object and is not serialized."""

    code: str
    message: str
    hint: str
    retryable: bool = False
    data: dict[str, Any] | None = None

    def as_result(self) -> types.CallToolResult:
        payload: dict[str, Any] = {
            "code": self.code,
            "message": self.message,
            "hint": self.hint,
        }
        if self.data:
            payload.update(self.data)
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=json.dumps(payload))],
            isError=True,
        )


def secrets_unavailable_refusal() -> Refusal:
    return Refusal(
        SECRETS_UNAVAILABLE,
        "The credentials service is not reachable. Try again later.",
        "Ask an administrator to check the secrets service.",
        retryable=True,
    )


def secrets_denied_refusal(code: str | None) -> Refusal:
    token = code or "permission"
    _LOG.warning("secrets_denied code=%s", token)
    return Refusal(
        SECRETS_DENIED,
        f"The credentials service refused this box: {token}.",
        (
            "Check SECRETS_TOKEN: its name must be this box's registry entry name and it must "
            "grant use, read-meta, bind and write on stdio-box/<provider>."
        ),
    )
