"""Per-request context shared by logs, envelopes and audit records."""

import uuid
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any

correlation_id: ContextVar[str] = ContextVar("correlation_id", default="")
log_org_id: ContextVar[str] = ContextVar("log_org_id", default="")
client_ip: ContextVar[str | None] = ContextVar("client_ip", default=None)


def utcnow() -> datetime:
    return datetime.now(UTC)


def current_correlation_id() -> str:
    value = correlation_id.get()
    if not value:
        value = str(uuid.uuid4())
        correlation_id.set(value)
    return value


def meta(**extra: Any) -> dict[str, Any]:
    return {"request_id": current_correlation_id(), "timestamp": utcnow().isoformat().replace("+00:00", "Z"), **extra}


def envelope(data: Any, pagination: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"data": data, "meta": meta(**({"pagination": pagination} if pagination else {})), "error": None}
