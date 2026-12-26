"""Known-vulnerability lookup: OSV first, then our stored advisories, enriched with NVD scores and CISA KEV."""

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any

import httpx
from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert

from app.core.config import get_settings
from app.core.context import utcnow
from app.core.redis import get_redis
from app.db.models import KevEntry, VulnAdvisory
from app.db.session import db_session
from app.modules.securebank_auditor.cvss import base_score
from app.modules.securebank_auditor.manifests import Package

LABEL_SCORE = {"CRITICAL": 9.3, "HIGH": 7.8, "MODERATE": 5.5, "MEDIUM": 5.5, "LOW": 3.1}
CACHE_S = 6 * 3600


@dataclass
class Advisory:
    id: str
    cve_id: str | None
    cvss: float
    vector: str | None
    summary: str
    fixed: str | None
    source: str
    aliases: list[str] = field(default_factory=list)


class Breaker:
    """Opens for a minute after five failures in a row, so one dead upstream cannot stall every scan."""

    def __init__(self) -> None:
        self.failures, self.opened = 0, 0.0

    @property
    def open(self) -> bool:
        return self.failures >= 5 and time.monotonic() - self.opened < 60

    def record(self, ok: bool) -> None:
        self.failures = 0 if ok else self.failures + 1
        if self.failures >= 5:
            self.opened = time.monotonic()


osv_breaker = Breaker()


def _parts(version: str) -> tuple:
    """Order versions well enough for range checks across ecosystems; pre-releases sort before the release."""
    cleaned = version.lower().lstrip("v").split("+")[0]
    out: list[tuple[int, Any]] = []
    for piece in re.findall(r"\d+|[a-z]+", cleaned):
        out.append((1, int(piece)) if piece.isdigit() else (-1, piece))
    while out and out[-1] == (1, 0):
        out.pop()
    return tuple([*out, (0, 0)])


def compare(a: str, b: str, ecosystem: str) -> int:
    if ecosystem == "PyPI":
        from packaging.version import InvalidVersion, Version

        try:
            x, y = Version(a), Version(b)
            return (x > y) - (x < y)
        except InvalidVersion:
            pass
    p, q = _parts(a), _parts(b)
    return (p > q) - (p < q)


def _name(value: str, ecosystem: str) -> str:
    return re.sub(r"[-_.]+", "-", value).lower() if ecosystem == "PyPI" else value


def affected(doc: dict[str, Any], package: Package) -> tuple[bool, str | None]:
    """Is this exact version in range, and which release fixes it?"""
    hit, fixes = False, []
    for item in doc.get("affected", []):
        target = item.get("package", {})
        if target.get("ecosystem", "").split(":")[0] != package.ecosystem or _name(target.get("name", ""), package.ecosystem) != _name(package.name, package.ecosystem):  # fmt: skip
            continue
        if package.version in (item.get("versions") or []):
            hit = True
        for span in item.get("ranges") or []:
            if span.get("type") == "GIT":
                continue
            inside = False
            for event in sorted(span.get("events", []), key=lambda e: _parts(next(iter(e.values())))):
                if "introduced" in event:
                    if event["introduced"] == "0" or compare(package.version, event["introduced"], package.ecosystem) >= 0:  # fmt: skip
                        inside = True
                elif "fixed" in event:
                    if compare(package.version, event["fixed"], package.ecosystem) >= 0:
                        inside = False
                    else:
                        fixes.append(event["fixed"])
                elif "last_affected" in event and compare(package.version, event["last_affected"], package.ecosystem) > 0:  # fmt: skip
                    inside = False
            hit = hit or inside
    # The nearest fix is the smallest upgrade that clears the range.
    best = None
    for fix in fixes:
        if best is None or compare(fix, best, package.ecosystem) < 0:
            best = fix
    return hit, best


def to_advisory(doc: dict[str, Any], package: Package, source: str) -> Advisory | None:
    if doc.get("withdrawn"):
        return None
    hit, fixed = affected(doc, package)
    if not hit:
        return None
    vector = next((s["score"] for s in doc.get("severity", []) if s.get("type") == "CVSS_V3"), None)
    score = base_score(vector) if vector else None
    if score is None:
        label = str((doc.get("database_specific") or {}).get("severity", "")).upper()
        score = LABEL_SCORE.get(label, 5.0)
    aliases = [doc["id"], *doc.get("aliases", [])]
    cve = next((a for a in aliases if a.startswith("CVE-")), None)
    return Advisory(doc["id"], cve, score, vector, (doc.get("summary") or doc.get("details") or doc["id"])[:500], fixed, source, aliases)  # fmt: skip


async def store_advisory(db: Any, doc: dict[str, Any], source: str) -> None:
    vector = next((s["score"] for s in doc.get("severity", []) if s.get("type") == "CVSS_V3"), None)
    slim: dict[str, Any] = {k: doc[k] for k in ("id", "aliases", "affected", "severity", "summary", "database_specific", "withdrawn", "published") if k in doc}  # fmt: skip
    for item in slim.get("affected", []):
        item.pop("database_specific", None)
        item.pop("ecosystem_specific", None)
    slim["packages"] = sorted({f"{a.get('package', {}).get('ecosystem', '').split(':')[0]}:{_name(a.get('package', {}).get('name', ''), a.get('package', {}).get('ecosystem', ''))}" for a in slim.get("affected", [])})  # fmt: skip
    cve = next((a for a in [doc["id"], *doc.get("aliases", [])] if a.startswith("CVE-")), None)
    values = {"cve_id": cve, "cvss_score": base_score(vector) if vector else None, "cvss_vector": (vector or "")[:120] or None, "summary": (doc.get("summary") or doc.get("details") or doc["id"])[:2000], "source": source, "details_json": slim, "fetched_at": utcnow()}  # fmt: skip
    await db.execute(insert(VulnAdvisory).values(id=doc["id"][:64], **values).on_conflict_do_update(index_elements=["id"], set_=values))  # fmt: skip


async def _osv_batch(client: httpx.AsyncClient, packages: list[Package]) -> dict[Package, list[str]]:
    base, found = get_settings().osv_api_url.rstrip("/"), {}
    for start in range(0, len(packages), 500):
        chunk = packages[start : start + 500]
        reply = await client.post(f"{base}/v1/querybatch", json={"queries": [{"package": {"ecosystem": p.ecosystem, "name": p.name}, "version": p.version} for p in chunk]})  # fmt: skip
        reply.raise_for_status()
        for package, result in zip(chunk, reply.json()["results"], strict=True):
            found[package] = [v["id"] for v in result.get("vulns", [])]
    return found


async def _osv_document(client: httpx.AsyncClient, advisory_id: str) -> dict[str, Any]:
    key = f"osv:{advisory_id}"
    if cached := await get_redis().get(key):
        return json.loads(cached)
    reply = await client.get(f"{get_settings().osv_api_url.rstrip('/')}/v1/vulns/{advisory_id}")
    reply.raise_for_status()
    doc = reply.json()
    await get_redis().set(key, json.dumps(doc), ex=CACHE_S)
    async with db_session() as db:
        await store_advisory(db, doc, "osv")
    return doc


async def lookup(packages: list[Package]) -> tuple[dict[Package, list[Advisory]], str]:
    """Return advisories by package and which source answered: `osv` or `local_mirror`."""
    if not osv_breaker.open:
        try:
            async with httpx.AsyncClient(timeout=20) as client:
                ids = await _osv_batch(client, packages)
                out: dict[Package, list[Advisory]] = {}
                for package, names in ids.items():
                    docs = [await _osv_document(client, n) for n in names]
                    out[package] = merge([a for d in docs if (a := to_advisory(d, package, "osv"))])
            osv_breaker.record(True)
            return out, "osv"
        except (httpx.HTTPError, KeyError, ValueError):
            osv_breaker.record(False)
    out = {}
    async with db_session() as db:
        for package in packages:
            key = f"{package.ecosystem}:{_name(package.name, package.ecosystem)}"
            rows = (await db.execute(select(VulnAdvisory).where(VulnAdvisory.details_json["packages"].contains([key])))).scalars()  # fmt: skip
            out[package] = merge([a for r in rows if (a := to_advisory(r.details_json, package, "local_mirror"))])
    return out, "local_mirror"


def merge(advisories: list[Advisory]) -> list[Advisory]:
    """GHSA, PYSEC and CVE records often describe the same flaw; keep one, with the best data from each."""
    out: list[Advisory] = []
    for item in sorted(advisories, key=lambda a: (a.vector is None, a.id)):
        twin = next((o for o in out if set(o.aliases) & set(item.aliases)), None)
        if twin is None:
            out.append(item)
        else:
            twin.aliases = sorted(set(twin.aliases) | set(item.aliases))
            twin.cve_id, twin.fixed = twin.cve_id or item.cve_id, twin.fixed or item.fixed
    return out


async def kev_set(cves: set[str]) -> set[str]:
    if not cves:
        return set()
    async with db_session() as db:
        return set((await db.execute(select(KevEntry.cve_id).where(KevEntry.cve_id.in_(cves)))).scalars())


async def mirror_size() -> int:
    async with db_session() as db:
        return (await db.execute(text("SELECT count(*) FROM vuln_advisories"))).scalar_one()
