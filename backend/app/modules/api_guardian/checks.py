"""Bounded, read-only API checks mapped to the OWASP API Security Top 10 (2023).

Only GET, HEAD and OPTIONS are sent, except one malformed POST body per scan in the full profile, sent to an endpoint
that already refuses anonymous callers or that answers a validation error. Responses are measured, never stored.
"""

import asyncio
import base64
import hashlib
import json
import re
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpcore
import httpx

from app.core.ssrf_guard import GuardedClient, SsrfBlocked, read_capped
from app.modules.findings.service import Finding, severity_from_cvss

OWASP = {
    1: "API1:2023 Broken Object Level Authorization", 2: "API2:2023 Broken Authentication", 3: "API3:2023 Broken Object Property Level Authorization",
    4: "API4:2023 Unrestricted Resource Consumption", 5: "API5:2023 Broken Function Level Authorization", 6: "API6:2023 Unrestricted Access to Sensitive Business Flows",
    7: "API7:2023 Server Side Request Forgery", 8: "API8:2023 Security Misconfiguration", 9: "API9:2023 Improper Inventory Management", 10: "API10:2023 Unsafe Consumption of APIs",
}  # fmt: skip
LEAKS = re.compile(r"Traceback \(most recent call last\)|at [\w.$]+\([\w]+\.java:\d+\)|SQLSTATE\[|ORA-\d{5}|psycopg2?\.|sqlalchemy\.exc|SQL syntax.*MySQL|System\.\w+Exception|node_modules/|PG::\w+Error|Unhandled exception", re.I)  # fmt: skip
ADMIN = re.compile(r"/(admin|internal|manage|management|root|superuser|actuator|debug)(/|$)", re.I)
SENSITIVE_FIELDS = re.compile(r'"(password|password_hash|passwd|secret|api_key|private_key|cvv|pan|card_number|ssn|aadhaar)"\s*:', re.I)  # fmt: skip
OLD_PATHS = ("/swagger.json", "/openapi.json", "/actuator/env", "/debug/vars", "/.env", "/graphql")


class CircuitOpen(Exception):
    pass


@dataclass
class Target:
    base_url: str
    endpoints: list[Any]  # rows with id, method, path_pattern, auth_scheme
    rps: float
    profile: str
    tokens: dict[str, str] = field(default_factory=dict)  # "role_a", "role_b": Authorization header values
    objects: dict[str, str] = field(default_factory=dict)  # path parameter -> an object id that belongs to role A
    networks: list[str] | None = None  # agent mode only


@dataclass
class Reply:
    status: int
    headers: httpx.Headers
    body: bytes


class Prober:
    """One paced client. Ten failures in a row stop the scan, so a struggling server is left alone."""

    def __init__(self, target: Target):
        self.target, self.failures, self.sent, self._next = target, 0, 0, 0.0
        self.client = GuardedClient(timeout=8, networks=target.networks, headers={"User-Agent": "CyberShield-API-Guardian/1.0 (authorised scan)", "Accept": "application/json"})  # fmt: skip

    async def send(self, method: str, url: str, headers: dict[str, str] | None = None, content: bytes | None = None, paced: bool = True) -> Reply | None:  # fmt: skip
        if self.failures >= 10:
            raise CircuitOpen
        if paced:
            now = time.monotonic()
            await asyncio.sleep(max(0.0, self._next - now))
            self._next = max(now, self._next) + 1 / self.target.rps
        self.sent += 1
        try:
            async with self.client.stream(method, url, headers=headers or {}, content=content) as raw:
                reply = Reply(raw.status_code, raw.headers, await read_capped(raw, 65536))
        except SsrfBlocked:
            raise
        except (httpx.HTTPError, httpcore.NetworkError, httpcore.TimeoutException, httpcore.ProtocolError, OSError):
            self.failures += 1
            return None
        self.failures = self.failures + 1 if reply.status >= 500 else 0
        return reply


def finding(check: str, title: str, cvss: float, owasp: int, fix: str, endpoint: Any = None, **evidence: Any) -> Finding:  # fmt: skip
    where = f"{endpoint.method} {endpoint.path_pattern}" if endpoint else "host"
    return Finding("api", title if not endpoint else f"{title}: {where}", severity_from_cvss(cvss), round(min(100, cvss * 10), 1), fix, f"{check}|{where}", f"AG_{check}", owasp=OWASP[owasp], cvss=cvss, endpoint_id=getattr(endpoint, "id", None), evidence={"check": check, "auth_header": "[REDACTED]", **evidence})  # fmt: skip


def fill(path: str, objects: dict[str, str]) -> str:
    return re.sub(r"\{(\w+)\}", lambda m: objects.get(m[1], objects.get("*", "1")), path)


def headers_check(reply: Reply, https: bool) -> list[Finding]:
    out, h = [], reply.headers
    if https and "strict-transport-security" not in h:
        out.append(finding("HSTS_MISSING", "Strict-Transport-Security header is missing", 5.3, 8, "Send Strict-Transport-Security: max-age=31536000; includeSubDomains.", response_status=reply.status))  # fmt: skip
    if h.get("x-content-type-options", "").lower() != "nosniff":
        out.append(finding("NOSNIFF_MISSING", "X-Content-Type-Options header is missing", 3.1, 8, "Send X-Content-Type-Options: nosniff."))  # fmt: skip
    if "content-security-policy" not in h:
        out.append(finding("CSP_MISSING", "Content-Security-Policy header is missing", 3.1, 8, "Send Content-Security-Policy: default-src 'none'; frame-ancestors 'none' on API responses."))  # fmt: skip
    if "no-store" not in h.get("cache-control", ""):
        out.append(finding("CACHE_CONTROL", "Responses can be cached", 4.3, 8, "Send Cache-Control: no-store on responses with personal or account data."))  # fmt: skip
    banner = " ".join(filter(None, (h.get("server"), h.get("x-powered-by"))))
    if re.search(r"\d+\.\d+", banner):
        out.append(finding("VERSION_BANNER", "Server software version is disclosed", 3.1, 8, "Remove version numbers from the Server and X-Powered-By headers.", banner=banner[:80]))  # fmt: skip
    return out


def _jwt_none() -> str:
    def part(value: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()

    return f"Bearer {part({'alg': 'none', 'typ': 'JWT'})}.{part({'sub': 'cybershield-probe', 'exp': int(time.time()) + 600})}."  # fmt: skip


def _expired(token: str) -> bool:
    """True when a supplied token is a JWT that has already expired."""
    try:
        payload = token.split()[-1].split(".")[1]
        return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))["exp"] < time.time()
    except (IndexError, KeyError, ValueError, TypeError):
        return False


def _similar(a: Reply, b: Reply) -> bool:
    return hashlib.sha256(a.body).digest() == hashlib.sha256(b.body).digest() or bool(a.body and b.body and abs(len(a.body) - len(b.body)) <= max(16, len(a.body) // 20))  # fmt: skip


async def run_checks(target: Target, report: Callable[[int], Awaitable[None]]) -> tuple[list[Finding], bool, int]:
    """Return (findings, complete, requests sent). `complete` is False when the circuit breaker stopped the scan."""
    p, out, https = Prober(target), [], urlsplit(target.base_url).scheme == "https"
    base = target.base_url.rstrip("/")
    try:
        first = await p.send("GET", base + "/")
        if first is None:
            first = await p.send("GET", base + "/")
        if first is None:
            raise ConnectionError("The target did not answer.")
        out += headers_check(first, https)
        if not https:
            out.append(finding("NO_TLS", "The API is served without TLS", 7.4, 8, "Serve the API over HTTPS only."))
        await report(20)
        if target.profile != "passive_headers":
            await _cors(p, base, out)
            await report(35)
            readable = [e for e in target.endpoints if e.method in ("GET", "HEAD")][:60]
            for index, endpoint in enumerate(readable):
                await _auth(p, base, endpoint, target, out)
                await report(35 + round(35 * (index + 1) / len(readable)))
            if target.profile == "full_owasp_authorised":
                await _errors(p, base, target, out)
                await _inventory(p, base, out)
                await report(85)
                await _burst(p, base, readable, target, out)
        return out, True, p.sent
    except CircuitOpen:
        return out, False, p.sent
    finally:
        await p.client.aclose()


async def _cors(p: Prober, base: str, out: list[Finding]) -> None:
    probe = f"https://{uuid.uuid4().hex[:12]}.example"
    reply = await p.send("GET", base + "/", {"Origin": probe})
    if reply is None:
        return
    allowed, creds = reply.headers.get("access-control-allow-origin", ""), reply.headers.get("access-control-allow-credentials", "").lower() == "true"  # fmt: skip
    if allowed == probe and creds:
        out.append(finding("CORS_REFLECT", "CORS reflects any origin with credentials", 8.1, 8, "Compare Origin with a fixed allow-list. Never echo it back.", allow_origin="[probe origin]", allow_credentials=True))  # fmt: skip
    elif allowed == "*" and creds:
        out.append(finding("CORS_WILDCARD_CREDENTIALS", "CORS allows every origin with credentials", 7.4, 8, "Name the allowed origins, or drop Access-Control-Allow-Credentials.", allow_origin="*", allow_credentials=True))  # fmt: skip
    elif allowed == probe:
        out.append(finding("CORS_REFLECT_PUBLIC", "CORS reflects any origin", 4.3, 8, "Compare Origin with a fixed allow-list.", allow_origin="[probe origin]"))  # fmt: skip


async def _auth(p: Prober, base: str, endpoint: Any, target: Target, out: list[Finding]) -> None:
    path = fill(endpoint.path_pattern, target.objects)
    url, protected = base + path, endpoint.auth_scheme not in ("none",)
    evidence = {"request_path": endpoint.path_pattern}
    anonymous = await p.send(endpoint.method, url)
    if anonymous is None:
        return
    if LEAKS.search(anonymous.body.decode(errors="replace")):
        out.append(finding("ERROR_LEAK", "Error response reveals internals", 5.3, 8, "Return a generic error with a correlation id and log the detail on the server.", endpoint, response_status=anonymous.status, **evidence))  # fmt: skip
    is_open = 200 <= anonymous.status < 300
    if is_open and protected:
        cvss = 9.1 if ADMIN.search(path) or endpoint.auth_scheme != "unknown" else 6.5
        out.append(finding("AUTH_MISSING", "Endpoint answers without authentication", cvss, 2, "Require a valid token on this route and deny by default.", endpoint, response_status=anonymous.status, **evidence))  # fmt: skip
    if is_open and SENSITIVE_FIELDS.search(anonymous.body.decode(errors="replace")):
        out.append(finding("SENSITIVE_FIELDS", "Response includes sensitive field names", 7.5, 3, "Return only the fields the client needs, through an explicit response schema.", endpoint, response_status=anonymous.status, **evidence))  # fmt: skip
    if protected and not is_open:
        forged = await p.send(endpoint.method, url, {"Authorization": _jwt_none()})
        if forged and 200 <= forged.status < 300:
            out.append(finding("JWT_ALG_NONE", "Unsigned token (alg=none) is accepted", 9.1, 2, "Pin the accepted algorithm and reject tokens without a signature.", endpoint, response_status=forged.status, **evidence))  # fmt: skip
    role_a, role_b = target.tokens.get("role_a"), target.tokens.get("role_b")
    for token in filter(None, (target.tokens.get("expired"),)):
        if _expired(token):
            stale = await p.send(endpoint.method, url, {"Authorization": token})
            if stale and 200 <= stale.status < 300 and not is_open:
                out.append(finding("JWT_EXPIRED", "Expired token is accepted", 8.1, 2, "Check the exp claim on every request.", endpoint, response_status=stale.status, **evidence))  # fmt: skip
    if role_a and role_b and not is_open:
        own = await p.send(endpoint.method, url, {"Authorization": role_a})
        other = await p.send(endpoint.method, url, {"Authorization": role_b})
        if own and other and 200 <= own.status < 300 and 200 <= other.status < 300 and own.body:
            if ADMIN.search(path):
                out.append(finding("BFLA", "A lower role can call an administrative function", 8.8, 5, "Check the caller's role on the server for every administrative route.", endpoint, response_status=other.status, test_role="B", **evidence))  # fmt: skip
            elif "{" in endpoint.path_pattern and _similar(own, other):
                out.append(finding("BOLA", "Another user's object can be read", 8.1, 1, "Check that the authenticated subject owns the requested object before returning it.", endpoint, response_status=other.status, test_role="B", **evidence))  # fmt: skip


async def _errors(p: Prober, base: str, target: Target, out: list[Finding]) -> None:
    for endpoint in [e for e in target.endpoints if "{" in e.path_pattern and e.method == "GET"][:5]:
        path = re.sub(r"\{\w+\}", "%27%22cybershield-probe", endpoint.path_pattern)
        reply = await p.send("GET", base + path, {"Authorization": target.tokens["role_a"]} if "role_a" in target.tokens else {})  # fmt: skip
        if reply and (LEAKS.search(reply.body.decode(errors="replace")) or reply.status == 500):
            leak = bool(LEAKS.search(reply.body.decode(errors="replace")))
            out.append(finding("INPUT_ERROR_LEAK" if leak else "INPUT_UNHANDLED", "Malformed input reveals internals" if leak else "Malformed input causes a server error", 5.3 if leak else 4.3, 8, "Validate input against a schema and return a generic 4xx error.", endpoint, response_status=reply.status, request_path=endpoint.path_pattern))  # fmt: skip
    writable = next((e for e in target.endpoints if e.method == "POST" and "{" not in e.path_pattern), None)
    if writable:  # deliberately unparseable, so a correct server can only reject it
        reply = await p.send("POST", base + writable.path_pattern, {"Content-Type": "application/json"}, b'{"cybershield_probe": ')  # fmt: skip
        if reply and (LEAKS.search(reply.body.decode(errors="replace")) or reply.status >= 500):
            out.append(finding("JSON_ERROR_LEAK", "Broken JSON is not handled safely", 5.3, 8, "Catch parse errors and return HTTP 400 without internals.", writable, response_status=reply.status, request_path=writable.path_pattern))  # fmt: skip


async def _inventory(p: Prober, base: str, out: list[Finding]) -> None:
    for path in OLD_PATHS:
        reply = await p.send("GET", base + path)
        if reply is None or not 200 <= reply.status < 300 or not reply.body:
            continue
        text = reply.body.decode(errors="replace")
        if path == "/.env" and re.search(r"(?m)^[A-Z_]+=", text) and "<html" not in text.lower():
            out.append(finding("ENV_EXPOSED", "Environment file is public", 9.8, 8, "Remove the file from the web root and rotate every secret in it.", request_path=path, response_status=reply.status))  # fmt: skip
        elif path in ("/actuator/env", "/debug/vars") and text.lstrip().startswith("{"):
            out.append(finding("DEBUG_EXPOSED", f"Debug endpoint {path} is public", 7.5, 9, "Switch debug endpoints off or keep them on an internal port.", request_path=path, response_status=reply.status))  # fmt: skip
        elif path in ("/swagger.json", "/openapi.json") and ('"openapi"' in text or '"swagger"' in text):
            out.append(finding("SPEC_PUBLIC", "API documentation is public", 3.1, 9, "Publish documentation only where you intend to.", request_path=path, response_status=reply.status))  # fmt: skip


async def _burst(p: Prober, base: str, readable: list[Any], target: Target, out: list[Finding]) -> None:
    """25 requests at no more than 10 a second: enough to see a limiter, far below anything that hurts."""
    endpoint = next((e for e in readable if "{" not in e.path_pattern), readable[0] if readable else None)
    url = base + (fill(endpoint.path_pattern, target.objects) if endpoint else "/")
    headers = {"Authorization": target.tokens["role_a"]} if "role_a" in target.tokens else {}
    p._next, before = 0.0, target.rps
    target.rps = min(10.0, max(before, 5.0))
    seen = []
    for _ in range(25):
        reply = await p.send("GET", url, headers)
        if reply is None or reply.status >= 500:
            break
        seen.append(reply)
        if reply.status == 429:
            break
    target.rps = before
    advertised = any(h.lower().startswith(("x-ratelimit", "ratelimit")) for r in seen for h in r.headers)
    if len(seen) == 25 and not advertised and all(r.status != 429 for r in seen):
        out.append(finding("RATE_LIMIT", "No rate limit was seen", 5.3, 4, "Limit requests per user and per address, and answer HTTP 429 with Retry-After.", endpoint, burst_size=25, rate_rps=min(10.0, max(before, 5.0)), statuses=sorted({r.status for r in seen})))  # fmt: skip
