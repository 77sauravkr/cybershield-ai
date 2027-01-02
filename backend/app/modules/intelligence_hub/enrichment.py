"""Threat-intelligence lookups: shared indicator table first, then the optional AbuseIPDB adapter, cached in Redis."""

import json
import logging
from typing import Any

import httpx
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.context import utcnow
from app.core.redis import get_redis
from app.core.ssrf_guard import is_public_ip
from app.db.models import KevEntry, OrgThreatIndicator, ThreatIndicator, VulnAdvisory

log = logging.getLogger("cybershield.intel")


async def _abuseipdb(ip: str) -> dict[str, Any] | None:
    key = get_settings().abuseipdb_api_key
    if not key or not is_public_ip(ip):
        return None
    try:
        async with httpx.AsyncClient(timeout=1.5) as client:
            reply = await client.get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": ip, "maxAgeInDays": 90}, headers={"Key": key, "Accept": "application/json"})  # fmt: skip
            reply.raise_for_status()
            data = reply.json()["data"]
        tags = ["tor_exit"] if data.get("isTor") else []
        return {"score": int(data["abuseConfidenceScore"]), "source": "abuseipdb", "tags": tags}
    except (httpx.HTTPError, KeyError, ValueError) as exc:
        log.warning("intel_lookup_failed", extra={"fields": {"source": "abuseipdb", "error": type(exc).__name__}})
        return None


async def _own(db: AsyncSession, kind: str, value: str) -> list[OrgThreatIndicator]:
    """This organisation's own feeds. Row security keeps every other organisation's out."""
    t = OrgThreatIndicator
    return list((await db.execute(select(t).where(t.ioc_type == kind, t.value == value, or_(t.valid_until.is_(None), t.valid_until > utcnow())))).scalars())  # fmt: skip


async def ip_reputation(db: AsyncSession, ip: str) -> dict[str, Any]:
    """Shared knowledge first, then the organisation's own feeds on top. The shared part never learns about the own part."""
    shared = await _shared_reputation(db, ip)
    own = await _own(db, "ip", ip)
    if not own:
        return shared
    return {
        "score": max([r.reputation_score for r in own] + [shared["score"] or 0]), "sources": shared["sources"] + sorted({r.source for r in own}),
        "tags": sorted(set(shared["tags"]) | {t for r in own for t in r.tags}),
    }  # fmt: skip


async def _shared_reputation(db: AsyncSession, ip: str) -> dict[str, Any]:
    """`score` is None when nothing is known: an outage never blocks the sign-in pipeline."""
    key = f"intel:ip:{ip}"
    if cached := await get_redis().get(key):
        return json.loads(cached)
    rows = (await db.execute(select(ThreatIndicator).where(ThreatIndicator.ioc_type == "ip", ThreatIndicator.value == ip))).scalars().all()  # fmt: skip
    found = [{"score": r.reputation_score, "source": r.source, "tags": r.tags} for r in rows]
    if external := await _abuseipdb(ip):
        found.append(external)
    result: dict[str, Any] = {
        "score": max((f["score"] for f in found), default=None),
        "sources": [f["source"] for f in found],
        "tags": sorted({t for f in found for t in f["tags"]}),
    }
    await get_redis().set(key, json.dumps(result), ex=3600)
    return result


async def lookup_ioc(db: AsyncSession, kind: str, value: str) -> dict[str, Any]:
    if kind == "ip":
        from app.core.geoip import lookup

        result = await ip_reputation(db, value)
        score = result["score"]
        return {
            "ioc_type": kind, "value": value, "verdict": "unknown" if score is None else "malicious" if score >= 75 else "suspicious" if score >= 40 else "low_risk",
            "reputation_score": score, "sources": result["sources"], "tags": result["tags"], "geo": lookup(value),
        }  # fmt: skip
    if kind in ("domain", "hash"):
        rows: list[Any] = list((await db.execute(select(ThreatIndicator).where(ThreatIndicator.ioc_type == kind, ThreatIndicator.value == value))).scalars())  # fmt: skip
        rows += await _own(db, kind, value)
        score = max((r.reputation_score for r in rows), default=None)
        return {"ioc_type": kind, "value": value, "verdict": "unknown" if score is None else "malicious" if score >= 75 else "suspicious", "reputation_score": score, "sources": [r.source for r in rows], "tags": sorted({t for r in rows for t in r.tags})}  # fmt: skip
    kev = await db.get(KevEntry, value)
    advisories = (await db.execute(select(VulnAdvisory).where(VulnAdvisory.cve_id == value))).scalars().all()
    scores = [a.cvss_score for a in advisories if a.cvss_score is not None]
    return {
        "ioc_type": kind, "value": value, "verdict": "actively_exploited" if kev else "known" if advisories else "unknown",
        "cvss_score": max(scores, default=None), "is_kev_listed": kev is not None, "sources": sorted({a.source for a in advisories} | ({"cisa_kev"} if kev else set())),
        "kev": {"name": kev.name, "vendor": kev.vendor, "product": kev.product, "date_added": kev.date_added, "due_date": kev.due_date, "known_ransomware": kev.known_ransomware} if kev else None,
        "summary": advisories[0].summary[:600] if advisories else None,
    }  # fmt: skip
