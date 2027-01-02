"""Pure ASGI middleware: correlation id, client address, body limits, security headers and latency metrics."""

import hashlib
import re
import time
import uuid
from typing import Any

from opentelemetry import trace
from starlette.datastructures import MutableHeaders
from starlette.responses import JSONResponse

from app.core.config import get_settings
from app.core.context import client_ip, correlation_id, log_org_id, meta
from app.core.metrics import HTTP_LATENCY
from app.core.request_signing import BODY_DIGEST, HEADER

UPLOADS = re.compile(r"^/api/v1/(incidents/[^/]+/evidence|auditor/jobs|api-guardian/endpoints|agents/|intelligence/feeds/stix-import)")  # fmt: skip
JSON_LIMIT, UPLOAD_LIMIT = 2 * 1024 * 1024, 20 * 1024 * 1024
HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
    "Cache-Control": "no-store",
}
SAFE_ID = re.compile(r"^[A-Za-z0-9._-]{8,64}$")


class TooLarge(Exception):
    pass


def caller_ip(scope: dict[str, Any], headers: dict[bytes, bytes]) -> str | None:
    """Only as many X-Forwarded-For hops as we run proxies are believed; the rest is attacker-controlled."""
    direct = (scope.get("client") or (None,))[0]
    hops = get_settings().trusted_proxy_count
    if hops:
        chain = [p.strip() for p in headers.get(b"x-forwarded-for", b"").decode("latin-1").split(",") if p.strip()]
        if len(chain) >= hops:
            direct = chain[-hops]
    try:
        import ipaddress

        return str(ipaddress.ip_address(direct or ""))
    except ValueError:
        return "127.0.0.1" if direct == "testclient" else None


class PlatformMiddleware:
    def __init__(self, app: Any):
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        headers = dict(scope["headers"])
        given = headers.get(b"x-correlation-id", b"").decode("latin-1")
        request_id = given if SAFE_ID.fullmatch(given) else str(uuid.uuid4())
        correlation_id.set(request_id)
        trace.get_current_span().set_attribute("correlation_id", request_id)  # does nothing unless tracing is on
        log_org_id.set("")
        client_ip.set(caller_ip(scope, headers))
        if scope["type"] == "websocket":
            await self.app(scope, receive, send)
            return
        limit = UPLOAD_LIMIT if UPLOADS.match(scope["path"]) else JSON_LIMIT
        length = headers.get(b"content-length", b"0")
        started, status, sent = time.perf_counter(), 500, 0
        hasher = scope[BODY_DIGEST] = hashlib.sha256() if HEADER.encode() in headers else None

        async def capped_receive() -> Any:
            nonlocal sent
            message = await receive()
            if message["type"] == "http.request":
                sent += len(message.get("body", b""))
                if sent > limit:
                    raise TooLarge
                if hasher:
                    hasher.update(message.get("body", b""))
            return message

        started_response = False

        async def tagged_send(message: Any) -> None:
            nonlocal status, started_response
            if message["type"] == "http.response.start":
                status, started_response = message["status"], True
                out = MutableHeaders(scope=message)
                out["X-Correlation-ID"] = request_id
                for key, value in HEADERS.items():
                    if key not in out:
                        out[key] = value
                if get_settings().is_prod:
                    out["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
            await send(message)

        async def refuse() -> None:
            body = {"data": None, "meta": meta(), "error": {"code": "PAYLOAD_TOO_LARGE", "message": f"The request is larger than {limit // 1048576} MB.", "details": []}}  # fmt: skip
            await JSONResponse(body, 413)(scope, receive, tagged_send)

        try:
            if not length.isdigit() or int(length) > limit:
                await refuse()
            else:
                await self.app(scope, capped_receive, tagged_send)
        except TooLarge:
            if not started_response:
                await refuse()
        finally:
            route = scope.get("route")
            path = getattr(route, "path", "unmatched")
            HTTP_LATENCY.labels(scope["method"], path, str(status)).observe(time.perf_counter() - started)
