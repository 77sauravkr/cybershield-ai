"""Threat indicators from an organisation's own feeds: STIX 2.1 files and TAXII 2.1 collections (CERT-In, MISP and others).

They are kept for that organisation alone, so a wrong or hostile feed cannot affect anybody else."""

import ipaddress
import json
import re
import uuid
from datetime import UTC, datetime
from typing import Any

import httpcore
import httpx
from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.context import utcnow
from app.core.security import decrypt_secret
from app.core.ssrf_guard import GuardedClient, SsrfBlocked, is_public_ip, read_capped
from app.db.models import Integration, OrgThreatIndicator
from app.db.session import db_session

MAX_OBJECTS, MAX_PAGES, MAX_BYTES, DEFAULT_SCORE = 20_000, 20, 10_000_000, 75
ACCEPT = "application/taxii+json;version=2.1"
_TERM = re.compile(r"(ipv4-addr|ipv6-addr|domain-name|url|file):(value|hashes\.(?:'SHA-256'|\"SHA-256\"|MD5|'MD5'|'SHA-1'|\"SHA-1\"))\s*=\s*'((?:[^'\\]|\\.)*)'")  # fmt: skip
_TOO_COMPLEX = re.compile(r"\b(AND|FOLLOWEDBY|NOT|LIKE|MATCHES|ISSUBSET|ISSUPERSET)\b")


def terms(pattern: str) -> list[tuple[str, str]]:
    """Only plain "this or that" patterns. Half of an AND would raise false alarms, so those are left out."""
    if _TOO_COMPLEX.search(re.sub(r"'(?:[^'\\]|\\.)*'", "''", pattern)):
        return []
    out = []
    for kind, _, value in _TERM.findall(pattern):
        value = value.strip().lower()
        if kind in ("ipv4-addr", "ipv6-addr"):
            try:
                address = ipaddress.ip_network(value, strict=False)
            except ValueError:
                continue
            if address.num_addresses == 1 and is_public_ip(str(address.network_address)):  # private addresses exist in every office
                out.append(("ip", str(address.network_address)))
        elif kind == "domain-name" and re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", value):
            out.append(("domain", value[:255]))
        elif kind == "url" and (host := re.match(r"https?://([a-z0-9.-]+\.[a-z]{2,})", value)):
            out.append(("url_host", host[1][:255]))  # for display only: a file on a shared host must not blame the whole host
        elif kind == "file" and re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", value):
            out.append(("hash", value))
    return out


def _time(value: Any) -> datetime | None:
    try:
        at = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return at if at.tzinfo else at.replace(tzinfo=UTC)


def read_objects(objects: list[Any]) -> tuple[list[dict[str, Any]], int]:
    keep: dict[tuple[str, str], dict[str, Any]] = {}
    skipped, now = 0, utcnow()
    for o in objects[:MAX_OBJECTS]:
        if not isinstance(o, dict) or o.get("type") != "indicator":
            continue
        until = _time(o["valid_until"]) if o.get("valid_until") else None
        found = terms(str(o.get("pattern", ""))[:10_000]) if o.get("pattern_type", "stix") == "stix" else []
        if o.get("revoked") or until and until < now or not found:
            skipped += 1
            continue
        confidence = o.get("confidence")
        score = max(1, min(100, confidence)) if isinstance(confidence, int) and not isinstance(confidence, bool) else DEFAULT_SCORE
        tags = [str(t)[:48] for t in (o.get("indicator_types") or o.get("labels") or []) if isinstance(t, str)][:10]
        for kind, value in found:
            old = keep.get((kind, value))
            if old is None or score > old["reputation_score"]:
                keep[kind, value] = {"ioc_type": kind, "value": value, "reputation_score": score, "tags": tags, "valid_until": until}
    return list(keep.values()), skipped


async def store(db: AsyncSession, org: uuid.UUID, source: str, items: list[dict[str, Any]]) -> int:
    t = OrgThreatIndicator
    for at in range(0, len(items), 1000):
        row = insert(t).values([{**i, "organization_id": org, "source": source[:80], "updated_at": utcnow()} for i in items[at : at + 1000]])
        await db.execute(row.on_conflict_do_update(index_elements=["organization_id", "ioc_type", "value", "source"], set_={k: getattr(row.excluded, k) for k in ("reputation_score", "tags", "valid_until", "updated_at")}))  # fmt: skip
    await db.execute(delete(t).where(t.valid_until < utcnow()))
    return len(items)


async def count(db: AsyncSession) -> list[dict[str, Any]]:
    t = OrgThreatIndicator
    rows = await db.execute(select(t.source, t.ioc_type, func.count(), func.max(t.updated_at)).group_by(t.source, t.ioc_type).order_by(t.source, t.ioc_type))
    return [{"source": a, "ioc_type": b, "count": c, "updated_at": d} for a, b, c, d in rows]


def bundle(raw: bytes) -> list[Any]:
    data = json.loads(raw)
    if not isinstance(data, dict) or not isinstance(data.get("objects"), list):
        raise ValueError("not a STIX bundle")
    return data["objects"]


async def pull(org: uuid.UUID, integration_id: uuid.UUID) -> dict[str, Any]:
    async with db_session(org_id=org) as db:
        row = await db.get(Integration, integration_id)
    secrets = json.loads(decrypt_secret(row.encrypted_credentials, f"integrations:{row.id}")) if row.encrypted_credentials else {}
    url, since, started = row.config_json["collection_url"].rstrip("/") + "/objects/", row.config_json.get("added_after"), utcnow()
    params: dict[str, str] = {"match[type]": "indicator", "limit": "500", **({"added_after": since} if since else {})}
    auth = httpx.BasicAuth(secrets["username"], secrets["password"]) if secrets.get("username") and secrets.get("password") else None
    headers = {"Accept": ACCEPT, **({"Authorization": f"Bearer {secrets['api_key']}"} if secrets.get("api_key") and not auth else {})}
    objects: list[Any] = []
    error, newest = None, since
    try:
        async with GuardedClient(timeout=20, headers=headers, auth=auth) as client:
            for _ in range(MAX_PAGES):
                async with client.stream("GET", url, params=params) as reply:
                    if reply.status_code >= 300:
                        raise ValueError(f"the server answered HTTP {reply.status_code}")
                    newest = reply.headers.get("x-taxii-date-added-last") or newest
                    page = json.loads(await read_capped(reply, MAX_BYTES) or b"{}")
                objects += page.get("objects") or []
                if not page.get("more") or not page.get("next") or len(objects) >= MAX_OBJECTS:
                    break
                params["next"] = str(page["next"])
    except SsrfBlocked:
        error = "The address points to a private network and was blocked."
    except (httpx.HTTPError, httpcore.NetworkError, httpcore.TimeoutException, OSError, ValueError, AttributeError) as exc:
        error = f"The feed could not be read: {exc}"[:255] if isinstance(exc, ValueError) else f"No answer ({type(exc).__name__})"
    items, skipped = read_objects(objects)
    async with db_session(org_id=org) as db:
        row = await db.get(Integration, integration_id)
        stored = await store(db, org, row.display_name, items)
        row.last_health_check_at, row.last_error, row.status = started, error, "degraded" if error else "active"
        if error is None and newest:
            row.config_json = {**row.config_json, "added_after": newest}
    return {"stored": stored, "skipped": skipped, "error": error}


async def sweep(org: uuid.UUID) -> None:
    async with db_session(org_id=org) as db:
        rows = (await db.execute(select(Integration).where(Integration.provider_name == "taxii", Integration.status.in_(["active", "degraded"])))).scalars().all()
    for r in rows:
        every = int(r.config_json.get("sync_interval_minutes", 60))
        if r.last_health_check_at is None or (utcnow() - r.last_health_check_at).total_seconds() >= every * 60:
            await pull(org, r.id)
