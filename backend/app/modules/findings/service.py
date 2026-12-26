"""Shared storage for scanner results: jobs, deduplicated findings, alerts and suggested tasks."""

import uuid
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.context import utcnow
from app.core.security import sha256_hex
from app.db.models import ApiEndpoint, Asset, RemediationTask, ScanJob, Vulnerability
from app.db.session import db_session
from app.modules.intelligence_hub.alerts import publish_live, raise_alert


@dataclass
class Finding:
    vuln_type: str
    title: str
    severity: str
    priority: float
    remediation: str
    key: str  # what makes this finding the same one on the next scan
    rule: str = ""
    cve_id: str | None = None
    owasp: str | None = None
    package: str | None = None
    installed: str | None = None
    fixed: str | None = None
    cvss: float | None = None
    kev: bool = False
    endpoint_id: uuid.UUID | None = None
    evidence: dict[str, Any] = field(default_factory=dict)


def severity_from_cvss(score: float) -> str:
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def patch_priority(cvss: float, kev: bool, internet_facing: bool) -> float:
    """Blueprint workflow 7: min(100, CVSS*7 + 25 if exploited + 15 if internet-facing)."""
    return round(min(100.0, cvss * 7 + (25 if kev else 0) + (15 if internet_facing else 0)), 2)


async def store_findings(
    db: AsyncSession, job: ScanJob, asset: Asset, findings: Sequence[Finding], *, complete: bool, scope: Sequence[str] = (),
) -> list[tuple[Any, bool]]:  # fmt: skip
    """Upsert findings. When the scan covered everything, findings of `scope` types that vanished are resolved."""
    now, raised, keys = utcnow(), [], []
    for f in {f.key: f for f in sorted(findings, key=lambda f: f.priority)}.values():
        digest = sha256_hex(f"{job.engine}|{f.vuln_type}|{f.key}")
        keys.append(digest)
        new_id = uuid.uuid4()
        row = insert(Vulnerability).values(
            id=new_id, organization_id=job.organization_id, asset_id=asset.id, api_endpoint_id=f.endpoint_id, scan_job_id=job.id,
            source_engine=job.engine, vuln_type=f.vuln_type, finding_key=digest, cve_id=f.cve_id, owasp_category=f.owasp, package_name=f.package,
            installed_version=(f.installed or None) and f.installed[:64], fixed_version=(f.fixed or None) and f.fixed[:64], cvss_score=f.cvss, is_kev_listed=f.kev,
            severity=f.severity, priority_score=f.priority, title=f.title[:255], remediation_text=f.remediation, evidence_redacted_json=f.evidence,
            first_detected_at=now, last_detected_at=now, is_synthetic=asset.is_synthetic,
        )  # fmt: skip
        new, old = row.excluded, Vulnerability
        from sqlalchemy import case

        reopened = old.status == "resolved"
        row = row.on_conflict_do_update(
            index_elements=["organization_id", "asset_id", "finding_key"],
            set_={
                "scan_job_id": new.scan_job_id, "last_detected_at": now, "severity": new.severity, "priority_score": new.priority_score,
                "is_kev_listed": new.is_kev_listed, "cvss_score": new.cvss_score, "installed_version": new.installed_version, "fixed_version": new.fixed_version,
                "evidence_redacted_json": new.evidence_redacted_json, "remediation_text": new.remediation_text, "title": new.title,
                "status": case((reopened, "open"), else_=old.status), "resolved_at": case((reopened, None), else_=old.resolved_at),
            },
        )  # fmt: skip
        stored = (await db.execute(row.returning(Vulnerability), execution_options={"populate_existing": True})).scalar_one()  # fmt: skip
        is_new = stored.id == new_id
        if stored.status in ("accepted_risk", "false_positive"):
            continue
        if f.severity in ("critical", "high") and is_new:
            alert = await raise_alert(
                db, job.organization_id, engine=job.engine, rule=f.rule or f"{'AG' if job.engine == 'api_guardian' else 'SBA'}_FINDING", target=f"{asset.id}:{digest[:24]}",
                title=f.title, description=f.remediation, score=max(f.priority, 66.0) if f.severity == "high" else max(f.priority, 86.0), confidence=0.9,
                severity=f.severity, explanation={"vulnerability_id": str(stored.id), "cve_id": f.cve_id, "owasp_category": f.owasp, "cvss_score": f.cvss, "kev": f.kev, "asset_name": asset.name},
                at=now, asset_id=asset.id, evidence=[str(stored.id)], synthetic=asset.is_synthetic,
            )  # fmt: skip
            if alert:
                raised.append(alert)
        if is_new and (f.priority >= 80 or (job.engine == "api_guardian" and f.severity in ("critical", "high"))):
            db.add(
                RemediationTask(
                    organization_id=job.organization_id, asset_id=asset.id, vulnerability_id=stored.id, title=f"Fix: {f.title}"[:255], instructions=f.remediation,
                    priority=f.severity if f.severity != "info" else "low", due_at=now + timedelta(days=2 if f.kev else 7 if f.severity == "critical" else 14),
                )
            )  # fmt: skip
    if complete and scope:
        await db.execute(
            update(Vulnerability).where(
                Vulnerability.asset_id == asset.id, Vulnerability.source_engine == job.engine, Vulnerability.vuln_type.in_(scope),
                Vulnerability.status.in_(["open", "in_progress"]), Vulnerability.finding_key.not_in(keys or [""]),
            ).values(status="resolved", resolved_at=now)
        )  # fmt: skip
    return raised


async def progress(org_id: Any, job_id: Any, engine: str, percent: int, status: str = "running", note: str = "") -> None:  # fmt: skip
    async with db_session(org_id=org_id) as db:
        await db.execute(update(ScanJob).where(ScanJob.id == uuid.UUID(str(job_id))).values(progress=percent))
    await publish_live(org_id, "scan_progress", {"scan_id": str(job_id), "engine": engine, "progress": percent, "status": status, "note": note})  # fmt: skip


async def start_job(org_id: str, job_id: str) -> ScanJob | None:
    """Claim a queued job. A redelivered task finds it already claimed and does nothing."""
    async with db_session(org_id=org_id) as db:
        claimed = await db.execute(update(ScanJob).where(ScanJob.id == uuid.UUID(job_id), ScanJob.status == "queued").values(status="running", started_at=utcnow()).returning(ScanJob))  # fmt: skip
        return claimed.scalar_one_or_none()


async def finish_job(org_id: str, job_id: str, status: str, *, findings: int = 0, error: str | None = None, **values: Any) -> None:  # fmt: skip
    async with db_session(org_id=org_id) as db:
        job = (await db.execute(update(ScanJob).where(ScanJob.id == uuid.UUID(job_id)).values(status=status, progress=100, completed_at=utcnow(), findings_count=findings, error_summary=error, **values).returning(ScanJob))).scalar_one()  # fmt: skip
    await publish_live(org_id, "scan_progress", {"scan_id": job_id, "engine": job.engine, "progress": 100, "status": status, "findings_count": findings})  # fmt: skip


@asynccontextmanager
async def guarded_job(org_id: str, job_id: str) -> AsyncIterator[None]:
    """Any crash ends the job with a safe message instead of leaving it running forever."""
    import logging

    try:
        yield
    except Exception as exc:
        logging.getLogger("cybershield.jobs").exception("job_failed")
        await finish_job(org_id, job_id, "failed", error=f"The scan stopped unexpectedly ({type(exc).__name__}).")


def job_view(j: ScanJob) -> dict[str, Any]:
    return {
        "scan_id": str(j.id), "job_id": str(j.id), "engine": j.engine, "job_type": j.job_type, "status": j.status, "progress": j.progress,
        "target_summary": j.target_summary, "asset_id": str(j.asset_id) if j.asset_id else None, "findings_count": j.findings_count,
        "artifact_sha256": j.artifact_sha256, "error_summary": j.error_summary, "config": {k: v for k, v in j.config_json.items() if not k.startswith("_")},
        "created_at": j.created_at, "started_at": j.started_at, "completed_at": j.completed_at,
    }  # fmt: skip


def vuln_view(v: Vulnerability, endpoint: ApiEndpoint | None = None, asset_name: str | None = None) -> dict[str, Any]:
    return {
        "id": str(v.id), "source_engine": v.source_engine, "vuln_type": v.vuln_type, "cve_id": v.cve_id, "owasp_category": v.owasp_category,
        "package_name": v.package_name, "installed_version": v.installed_version, "fixed_version": v.fixed_version, "cvss_score": v.cvss_score,
        "is_kev_listed": v.is_kev_listed, "severity": v.severity, "priority_score": v.priority_score, "title": v.title,
        "remediation_text": v.remediation_text, "evidence_redacted": v.evidence_redacted_json, "status": v.status, "asset_id": str(v.asset_id),
        "asset_name": asset_name, "scan_job_id": str(v.scan_job_id), "endpoint": f"{endpoint.method} {endpoint.path_pattern}" if endpoint else None,
        "first_detected_at": v.first_detected_at, "last_detected_at": v.last_detected_at, "resolved_at": v.resolved_at, "is_synthetic": v.is_synthetic,
    }  # fmt: skip


async def get_job(db: AsyncSession, job_id: uuid.UUID, engine: str) -> ScanJob:
    from app.core.exceptions import not_found

    job = (await db.execute(select(ScanJob).where(ScanJob.id == job_id, ScanJob.engine == engine))).scalar_one_or_none()
    if job is None:
        raise not_found("Job")
    return job
