import uuid
from datetime import date, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query, Response
from pydantic import Field, model_validator
from sqlalchemy import select

from app.core import storage
from app.core.audit import audit
from app.core.context import envelope, utcnow
from app.core.deps import Allow, Principal, TenantDb, check_fresh_mfa
from app.core.exceptions import ApiError, forbidden, not_found
from app.core.pagination import paginate
from app.core.privacy_filter import hides_identifiers
from app.core.rate_limit import enforce
from app.db.models import Incident, ReportSchedule, ScanJob
from app.modules.auth.schemas import Strict
from app.modules.findings.service import get_job, job_view
from app.modules.reports.service import TEMPLATES
from app.workers.dispatch import enqueue

router = APIRouter(prefix="/api/v1/reports", tags=["reports"])
ReportType = Literal["executive_posture", "bankshield_auth_threats", "leakwatch_exposure", "api_guardian_owasp", "dependency_patch_compliance", "incident_audit_readiness", "incident_closure", "certin_annex"]  # fmt: skip
NEEDS = {"bankshield_auth_threats": "bankshield:read", "leakwatch_exposure": "leakwatch:read", "api_guardian_owasp": "api_guardian:read", "dependency_patch_compliance": "auditor:read", "incident_audit_readiness": "incidents:read", "incident_closure": "incidents:read", "certin_annex": "incidents:read", "attack_simulation": "reports:read", "executive_posture": "intelligence:read"}  # fmt: skip


class ReportIn(Strict):
    report_type: ReportType
    format: Literal["pdf", "json", "csv"]
    date_from: date
    date_to: date
    include_synthetic: bool = False
    filter_asset_ids: list[uuid.UUID] = Field(default_factory=list, max_length=100)
    incident_id: uuid.UUID | None = None

    @model_validator(mode="after")
    def window(self) -> "ReportIn":
        if self.date_to < self.date_from:
            raise ValueError("The end date is before the start date")
        if self.date_to - self.date_from > timedelta(days=365):
            raise ValueError("A report can cover 365 days at most")
        if self.report_type in ("incident_closure", "certin_annex") and self.incident_id is None:
            raise ValueError("Choose the case for this report")
        return self


class ScheduleIn(Strict):
    report_type: Literal["executive_posture", "bankshield_auth_threats", "leakwatch_exposure", "api_guardian_owasp", "dependency_patch_compliance", "incident_audit_readiness"]  # fmt: skip
    format: Literal["pdf", "json", "csv"] = "pdf"
    cadence: Literal["weekly", "monthly"]


def check_export(fmt: str, p: Principal) -> None:
    """CSV and JSON carry the raw rows. A PDF is a summary for reading, so it needs no extra step."""
    if fmt != "pdf":
        check_fresh_mfa(p)


def view(j: ScanJob) -> dict[str, Any]:
    c = j.config_json
    return {"report_id": str(j.id), "report_type": j.job_type, "title": TEMPLATES.get(j.job_type, j.job_type), "format": c.get("format"), "date_from": c.get("date_from"), "date_to": c.get("date_to"), "status": j.status, "sha256": j.artifact_sha256, "size_bytes": c.get("size"), "contains_synthetic": c.get("contains_synthetic", c.get("include_synthetic")), "scheduled": c.get("scheduled", False), "error_summary": j.error_summary, "created_at": j.created_at, "completed_at": j.completed_at}  # fmt: skip


@router.post("", status_code=202)
async def create(body: ReportIn, p: Allow("reports:write"), db: TenantDb, response: Response):
    if NEEDS[body.report_type] not in p.permissions:
        raise forbidden("Your role cannot read the data in this report.")
    check_export(body.format, p)
    if body.incident_id and await db.get(Incident, body.incident_id) is None:
        raise not_found("Incident")
    await enforce(f"reports:{p.org_id}", 30, 3600, response)
    config = body.model_dump(mode="json", exclude={"report_type"}) | {"masked": hides_identifiers(p)}
    job = ScanJob(id=uuid.uuid4(), organization_id=p.org_id, engine="reports", job_type=body.report_type, target_summary=TEMPLATES[body.report_type], authorized_by=p.user_id, config_json=config)  # fmt: skip
    db.add(job)
    await db.flush()
    await audit(db, "report.requested", "report", job.id, **p.actor, details={"type": body.report_type, "format": body.format, "include_synthetic": body.include_synthetic})  # fmt: skip
    await db.commit()
    await enqueue("render_report", org_id=str(p.org_id), report_id=str(job.id))
    return envelope({"report_id": str(job.id), "status": "queued"})


class SimulationIn(Strict):
    format: Literal["pdf", "json", "csv"] = "pdf"


@router.post("/rbi-stress-test", status_code=202)
async def simulate_attacks(body: SimulationIn, p: Allow("reports:write"), db: TenantDb, response: Response):
    """Plays 30 known attacks against our own rules, with made-up data that is removed again."""
    check_fresh_mfa(p)
    await enforce(f"simulation:{p.org_id}", 10, 3600, response)
    today = utcnow().date().isoformat()
    config = {"format": body.format, "date_from": today, "date_to": today, "include_synthetic": True, "masked": hides_identifiers(p)}
    job = ScanJob(id=uuid.uuid4(), organization_id=p.org_id, engine="reports", job_type="attack_simulation", target_summary=TEMPLATES["attack_simulation"], authorized_by=p.user_id, config_json=config)  # fmt: skip
    db.add(job)
    await db.flush()
    await audit(db, "report.simulation.started", "report", job.id, **p.actor)
    await db.commit()
    await enqueue("render_report", org_id=str(p.org_id), report_id=str(job.id))
    return envelope({"report_id": str(job.id), "status": "queued"})


@router.get("/history")
async def history(p: Allow("reports:read"), db: TenantDb, cursor: str | None = None, limit: Annotated[int, Query(ge=1, le=100)] = 25):  # fmt: skip
    allowed = [k for k, need in NEEDS.items() if need in p.permissions]
    rows, page = await paginate(db, select(ScanJob).where(ScanJob.engine == "reports", ScanJob.job_type.in_(allowed)), ScanJob.created_at, ScanJob.id, cursor, limit)  # fmt: skip
    return envelope([view(j) for j in rows], page)


@router.get("/schedules")
async def schedules(p: Allow("reports:read"), db: TenantDb):
    rows = (await db.execute(select(ReportSchedule).order_by(ReportSchedule.created_at))).scalars()
    return envelope([{"id": str(s.id), "report_type": s.report_type, "title": TEMPLATES[s.report_type], "format": s.format, "cadence": s.cadence, "enabled": s.enabled, "next_run_at": s.next_run_at, "last_run_at": s.last_run_at} for s in rows])  # fmt: skip


@router.post("/schedules", status_code=201)
async def add_schedule(body: ScheduleIn, p: Allow("reports:write"), db: TenantDb):
    if NEEDS[body.report_type] not in p.permissions:
        raise forbidden("Your role cannot read the data in this report.")
    check_export(body.format, p)
    row = ReportSchedule(id=uuid.uuid4(), organization_id=p.org_id, created_by=p.user_id, next_run_at=utcnow() + timedelta(days=7 if body.cadence == "weekly" else 30), **body.model_dump())  # fmt: skip
    db.add(row)
    await audit(db, "report.schedule.created", "report_schedule", row.id, **p.actor, details=body.model_dump())
    return envelope({"id": str(row.id), "next_run_at": row.next_run_at})


@router.delete("/schedules/{schedule_id}")
async def drop_schedule(schedule_id: uuid.UUID, p: Allow("reports:write"), db: TenantDb):
    row = await db.get(ReportSchedule, schedule_id)
    if row is None:
        raise not_found("Schedule")
    await db.delete(row)
    await audit(db, "report.schedule.deleted", "report_schedule", schedule_id, **p.actor)
    return envelope({"deleted": True})


@router.get("/{report_id}")
async def status(report_id: uuid.UUID, p: Allow("reports:read"), db: TenantDb):
    job = await get_job(db, report_id, "reports")
    return envelope({**view(job), "progress": job_view(job)["progress"], "results": job.config_json.get("results")})


@router.get("/{report_id}/export")
@router.get("/{report_id}/csite-export", include_in_schema=False)
async def export(report_id: uuid.UUID, p: Allow("reports:read"), db: TenantDb):
    job = await get_job(db, report_id, "reports")
    if NEEDS.get(job.job_type, "platform:admin") not in p.permissions:
        raise forbidden("Your role cannot read the data in this report.")
    if hides_identifiers(p) and not job.config_json.get("masked"):
        raise forbidden("This report names people. Create your own copy, which masks them.", "MASKED_COPY_REQUIRED")
    if job.status != "completed" or not job.artifact_storage_key:
        raise ApiError(409, "REPORT_NOT_READY", "This report is not ready yet.")
    if not await storage.exists("reports", job.artifact_storage_key):
        raise ApiError(410, "REPORT_EXPIRED", "This report has passed its retention date. Create it again.")
    name = f"cybershield-{job.job_type}-{job.config_json['date_to']}.{job.config_json['format']}"
    await audit(db, "report.downloaded", "report", report_id, **p.actor, details={"sha256": job.artifact_sha256})
    return envelope({"download_url": await storage.signed_url("reports", job.artifact_storage_key, name), "expires_in_seconds": storage.DOWNLOAD_TTL, "sha256": job.artifact_sha256})  # fmt: skip
