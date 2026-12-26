"""Scheduled mirrors: CISA KEV, NVD scores and OSV ecosystem archives. Scans never wait on these sites."""

import io
import json
import logging
import tempfile
import zipfile
from datetime import date, timedelta
from typing import Any

import httpx
from sqlalchemy import delete, select, update
from sqlalchemy.dialects.postgresql import insert

from app.core.config import get_settings
from app.core.context import utcnow
from app.db.models import FeedStatus, KevEntry, VulnAdvisory, Vulnerability
from app.db.session import db_session
from app.modules.securebank_auditor.vulndb import store_advisory

log = logging.getLogger("cybershield.feeds")
KEV_MIRROR = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
OSV_ARCHIVE = "https://osv-vulnerabilities.storage.googleapis.com/{}/all.zip"


async def _status(feed: str, count: int | None, error: str | None = None) -> None:
    values: dict[str, Any] = {"last_attempt_at": utcnow(), "last_error": error}
    if count is not None:
        values |= {"last_success_at": utcnow(), "record_count": count}
    async with db_session() as db:
        await db.execute(insert(FeedStatus).values(feed=feed, **values).on_conflict_do_update(index_elements=["feed"], set_=values))  # fmt: skip


async def sync_kev() -> int:
    last: Exception | None = None
    for url in dict.fromkeys((get_settings().kev_feed_url, KEV_MIRROR)):  # CISA's own GitHub copy is the backup
        try:
            async with httpx.AsyncClient(timeout=30, follow_redirects=True) as client:
                reply = await client.get(url)
                reply.raise_for_status()
            entries = reply.json()["vulnerabilities"]
            if len(entries) < 100 and url.startswith("https://"):
                raise ValueError("the catalogue is suspiciously short")
            break
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            last = exc
    else:
        await _status("cisa_kev", None, f"{type(last).__name__}: could not download the catalogue")
        raise RuntimeError("KEV sync failed") from last
    rows = [
        {"cve_id": e["cveID"], "vendor": e["vendorProject"][:200], "product": e["product"][:200], "name": e["vulnerabilityName"][:300], "date_added": date.fromisoformat(e["dateAdded"]), "due_date": date.fromisoformat(e["dueDate"]) if e.get("dueDate") else None, "known_ransomware": e.get("knownRansomwareCampaignUse") == "Known"}
        for e in entries
    ]  # fmt: skip
    async with db_session() as db:
        for start in range(0, len(rows), 500):
            stmt = insert(KevEntry).values(rows[start : start + 500])
            await db.execute(stmt.on_conflict_do_update(index_elements=["cve_id"], set_={c: stmt.excluded[c] for c in ("vendor", "product", "name", "date_added", "due_date", "known_ransomware")}))  # fmt: skip
        await db.execute(delete(KevEntry).where(KevEntry.cve_id.not_in([r["cve_id"] for r in rows])))
    await _status("cisa_kev", len(rows))
    return len(rows)


async def sync_nvd(days: int = 7) -> int:
    """Recent NVD changes, used to fill in CVSS scores that OSV does not carry."""
    s, added, start = get_settings(), 0, 0
    end = utcnow()
    params: dict[str, Any] = {"lastModStartDate": (end - timedelta(days=days)).isoformat(timespec="milliseconds"), "lastModEndDate": end.isoformat(timespec="milliseconds"), "resultsPerPage": 2000}  # fmt: skip
    try:
        async with httpx.AsyncClient(timeout=60, headers={"apiKey": s.nvd_api_key} if s.nvd_api_key else {}) as client:
            while True:
                reply = await client.get(s.nvd_api_url, params={**params, "startIndex": start})
                reply.raise_for_status()
                page = reply.json()
                async with db_session() as db:
                    for item in page["vulnerabilities"]:
                        cve = item["cve"]
                        metric = next((m[0]["cvssData"] for k in ("cvssMetricV31", "cvssMetricV30") if (m := cve.get("metrics", {}).get(k))), None)  # fmt: skip
                        if not metric:
                            continue
                        summary = next((d["value"] for d in cve["descriptions"] if d["lang"] == "en"), "")[:2000]
                        values = {"cve_id": cve["id"], "cvss_score": metric["baseScore"], "cvss_vector": metric["vectorString"][:120], "summary": summary, "source": "nvd", "fetched_at": utcnow()}  # fmt: skip
                        await db.execute(insert(VulnAdvisory).values(id=cve["id"], **values).on_conflict_do_update(index_elements=["id"], set_=values))  # fmt: skip
                        added += 1
                start += page["resultsPerPage"]
                if start >= page["totalResults"]:
                    break
    except (httpx.HTTPError, KeyError, ValueError) as exc:
        await _status("nvd", None, f"{type(exc).__name__}: could not download changes")
        raise RuntimeError("NVD sync failed") from exc
    await _status("nvd", added)
    return added


async def sync_osv_archive(ecosystem: str = "PyPI") -> int:
    """Whole-ecosystem archive, so dependency scans keep working while api.osv.dev is unreachable."""
    count = 0
    try:
        with tempfile.SpooledTemporaryFile(max_size=64 * 1024 * 1024) as spool:
            async with httpx.AsyncClient(timeout=120) as client, client.stream("GET", OSV_ARCHIVE.format(ecosystem)) as reply:  # fmt: skip
                reply.raise_for_status()
                async for chunk in reply.aiter_bytes():
                    spool.write(chunk)
            spool.seek(0)
            archive = zipfile.ZipFile(io.BufferedReader(spool))  # type: ignore[arg-type]
            names = [n for n in archive.namelist() if n.endswith(".json") and not n.startswith("MAL-")]
            for start in range(0, len(names), 500):
                async with db_session() as db:
                    for name in names[start : start + 500]:
                        doc = json.loads(archive.read(name))
                        if not doc.get("withdrawn"):
                            await store_advisory(db, doc, "osv_archive")
                            count += 1
    except (httpx.HTTPError, zipfile.BadZipFile, ValueError, OSError) as exc:
        await _status(f"osv_{ecosystem}", None, f"{type(exc).__name__}: could not download the archive")
        raise RuntimeError("OSV sync failed") from exc
    await _status(f"osv_{ecosystem}", count)
    return count


async def refresh_known_findings(org_id: Any) -> int:
    """When CISA lists a CVE we already found, the finding must move up the queue without a new scan."""
    from app.db.models import Asset
    from app.modules.findings.service import patch_priority

    async with db_session(org_id=org_id) as db:
        listed = select(KevEntry.cve_id)
        rows = (await db.execute(select(Vulnerability, Asset.exposure).join(Asset, Asset.id == Vulnerability.asset_id).where(Vulnerability.is_kev_listed.is_(False), Vulnerability.cve_id.in_(listed), Vulnerability.status.in_(["open", "in_progress"])))).all()  # fmt: skip
        for vuln, exposure in rows:
            await db.execute(update(Vulnerability).where(Vulnerability.id == vuln.id).values(is_kev_listed=True, priority_score=patch_priority(vuln.cvss_score or 5.0, True, exposure == "internet_facing")))  # fmt: skip
        return len(rows)


async def sync_feeds(which: str = "all") -> dict[str, Any]:
    out: dict[str, Any] = {}
    jobs = {"kev": sync_kev, "nvd": sync_nvd, "osv": sync_osv_archive}
    for name, job in jobs.items():
        if which in ("all", name):
            try:
                out[name] = await job()
            except RuntimeError as exc:
                log.warning("feed_sync_failed", extra={"fields": {"feed": name, "error": str(exc)}})
                out[name] = None
    if out.get("kev"):
        from app.workers.sweeps import for_each_org

        await for_each_org(refresh_known_findings)
    return out
