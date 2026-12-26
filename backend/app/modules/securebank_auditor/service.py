import asyncio
import logging
import tempfile
import uuid
from pathlib import Path
from typing import Any

from app.core import storage
from app.core.config import get_settings
from app.core.ssrf_guard import SsrfBlocked
from app.db.models import Asset, ScanJob
from app.db.session import db_session
from app.modules.findings.service import Finding, finish_job, guarded_job, progress, start_job, store_findings
from app.modules.intelligence_hub.alerts import after_alerts
from app.modules.securebank_auditor import scanners
from app.modules.securebank_auditor.manifests import parse
from app.modules.securebank_auditor.vulndb import kev_set, lookup

log = logging.getLogger("cybershield.auditor")
ENGINE = "securebank_auditor"
SCOPES = {"sbom": ("cve", "outdated"), "dependencies": ("cve", "outdated"), "container_image": ("cve", "iac_misconfig"), "iac_code": ("code_misconfig", "iac_misconfig", "eol_runtime"), "tls_check": ("tls",)}  # fmt: skip


async def _dependencies(job: ScanJob, data: bytes, internet: bool) -> tuple[list[Finding], dict[str, Any], bool]:
    kind, packages = parse(job.config_json["filename"], data)
    found, source = await lookup(packages)
    known = await kev_set({a.cve_id for items in found.values() for a in items if a.cve_id})
    findings = [
        scanners.cve_finding(p.name, p.version, a.fixed, a.cve_id or a.id, a.cvss, a.cve_id in known, internet, a.summary, a.source)
        for p, items in found.items() for a in items
    ]  # fmt: skip
    report = {
        "format": kind, "total_packages": len(packages), "vulnerable_packages": sum(bool(v) for v in found.values()), "source": source,
        "packages": [{"ecosystem": p.ecosystem, "name": p.name, "version": p.version, "advisories": sorted(a.cve_id or a.id for a in found.get(p, [])), "upgrade_to": _highest([a.fixed for a in found.get(p, []) if a.fixed], p.ecosystem)} for p in packages[:2000]],
    }  # fmt: skip
    return findings, report, True


def _highest(versions: list[str], ecosystem: str) -> str | None:
    from functools import cmp_to_key

    from app.modules.securebank_auditor.vulndb import compare

    return max(versions, key=cmp_to_key(lambda a, b: compare(a, b, ecosystem)), default=None)


async def _image(job: ScanJob, internet: bool) -> tuple[list[Finding], dict[str, Any], bool]:
    with tempfile.TemporaryDirectory(prefix="cs-scan-") as work:
        raw = await scanners.trivy_image(job.target_summary, work)
    import json

    cves = {v["VulnerabilityID"] for r in json.loads(raw).get("Results") or [] for v in r.get("Vulnerabilities") or []}
    findings = scanners.trivy_findings(raw, internet, await kev_set(cves))
    if eol := scanners.eol_finding(job.target_summary, "image"):
        findings.append(eol)
    return findings, {"scanner": "trivy", "cves": len(cves)}, True


async def _code(job: ScanJob, data: bytes) -> tuple[list[Finding], dict[str, Any], bool]:
    with tempfile.TemporaryDirectory(prefix="cs-scan-") as work:
        folder = Path(work) / "src"
        folder.mkdir()
        names = await asyncio.to_thread(scanners.unpack, job.config_json["filename"], data, folder)
        findings = await asyncio.to_thread(scanners.builtin_config, folder, names)
        used = ["builtin_config"]
        if any(n.endswith(".py") for n in names):
            findings += await scanners.bandit(work, str(folder))
            used.append("bandit")
        try:
            findings += scanners.trivy_findings(await scanners.trivy_config(work, str(folder)), False, set())
            used.append("trivy_config")
        except scanners.ScannerMissing:
            pass
    return findings, {"files": len(names), "scanners": used}, True


async def run_audit_job(org_id: str, job_id: str) -> None:
    job = await start_job(org_id, job_id)
    if job is None:
        return
    async with guarded_job(org_id, job_id):
        org = uuid.UUID(org_id)
        async with db_session(org_id=org) as db:
            asset = await db.get(Asset, job.asset_id)
        internet = asset.exposure == "internet_facing"
        await progress(org_id, job_id, ENGINE, 20)
        try:
            data = await storage.get("evidence", job.artifact_storage_key) if job.artifact_storage_key else b""
            if job.artifact_storage_key and data is None:
                await finish_job(org_id, job_id, "failed", error="The uploaded file is no longer available.")
                return
            if job.job_type in ("sbom", "dependencies"):
                findings, report, complete = await _dependencies(job, data or b"", internet)
            elif job.job_type == "container_image":
                findings, report, complete = await _image(job, internet)
            elif job.job_type == "iac_code":
                findings, report, complete = await _code(job, data or b"")
            else:
                host, _, port = job.target_summary.partition(":")
                report, findings = await scanners.tls_check(host, int(port or 443))
                complete = True
        except scanners.ScannerTimeout:
            await finish_job(org_id, job_id, "timed_out", error="The scan passed its 5 minute limit and was stopped.")
            return
        except scanners.ScannerMissing:
            await finish_job(org_id, job_id, "failed", error="The image scanner (Trivy) is not installed on this worker.")  # fmt: skip
            return
        except SsrfBlocked as exc:
            await finish_job(org_id, job_id, "failed", error=f"SSRF_TARGET_BLOCKED: {exc}")
            return
        except (OSError, RuntimeError, TimeoutError) as exc:
            log.warning("audit_job_failed", extra={"fields": {"error": str(exc)[:200]}})
            await finish_job(org_id, job_id, "failed", error=str(exc)[:300] or "The target could not be reached.")
            return
        await progress(org_id, job_id, ENGINE, 80)
        async with db_session(org_id=org) as db:
            asset = await db.get(Asset, job.asset_id)
            raised = await store_findings(db, job, asset, findings, complete=complete, scope=SCOPES[job.job_type])
        keys = sorted({f"{f.vuln_type}|{f.key}" for f in findings})
        await finish_job(org_id, job_id, "completed", findings=len(findings), config_json={**job.config_json, "report": report, "_keys": keys, "titles": {f"{f.vuln_type}|{f.key}": f.title for f in findings[:1000]}})  # fmt: skip
        if job.artifact_storage_key and not get_settings().s3_object_lock_days:
            await storage.delete("evidence", job.artifact_storage_key)  # the digest stays; the file is no longer needed
        await after_alerts(org, raised)
