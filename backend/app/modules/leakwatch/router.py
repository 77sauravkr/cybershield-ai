import uuid
from datetime import date
from typing import Annotated, Literal

from fastapi import APIRouter, Query, Response
from pydantic import Field
from sqlalchemy import func, select

from app.core.audit import audit
from app.core.context import envelope, utcnow
from app.core.deps import Allow, TenantDb
from app.core.exceptions import ApiError, not_found
from app.core.pagination import paginate
from app.core.privacy_filter import hides_identifiers, mask_email
from app.core.rate_limit import enforce
from app.db.models import Domain, ExposedAsset, LookalikeDomain, ThreatAlert
from app.modules.assets import domains as ownership
from app.modules.auth.schemas import Strict
from app.modules.findings.service import get_job, job_view
from app.modules.leakwatch.service import queue_scan
from app.workers.dispatch import enqueue

router = APIRouter(prefix="/api/v1/leakwatch", tags=["leakwatch"])
Method = Literal["dns_txt", "http_well_known"]


class DomainIn(Strict):
    domain_name: str = Field(min_length=3, max_length=253)
    verification_method: Method = "dns_txt"
    scan_frequency_hours: int = Field(default=24, ge=6, le=168)


class VerifyIn(Strict):
    verification_method: Method | None = None


class ConfigIn(Strict):
    domain_id: uuid.UUID
    monitoring_enabled: bool | None = None
    scan_frequency_hours: int | None = Field(default=None, ge=6, le=168)


class ExposurePatch(Strict):
    remediation_status: Literal["open", "notified_user", "password_reset_confirmed", "false_positive"]
    note: str | None = Field(default=None, max_length=1000)


def exposure_view(e: ExposedAsset, domain_name: str, masked: bool) -> dict:
    return {
        "id": str(e.id), "domain_id": str(e.domain_id), "domain_name": domain_name, "exposed_identifier": mask_email(e.exposed_identifier) if masked else e.exposed_identifier,
        "breach_name": e.breach_name, "breach_date": e.breach_date, "source_provider": e.source_provider, "exposed_data_classes": e.exposed_data_classes,
        "severity": e.severity, "exposure_score": e.exposure_score, "remediation_status": e.remediation_status, "remediation_notes": e.remediation_notes,
        "detected_at": e.detected_at, "resolved_at": e.resolved_at, "is_synthetic": e.is_synthetic,
    }  # fmt: skip


@router.post("/domains", status_code=201)
async def add_domain(body: DomainIn, p: Allow("domains:manage"), db: TenantDb, response: Response):
    await enforce(f"lw_domains:{p.org_id}", 10, 60, response)
    return envelope(ownership.domain_view(await ownership.register(db, p, body.domain_name, body.verification_method, body.scan_frequency_hours)))  # fmt: skip


@router.get("/domains")
async def list_domains(p: Allow("leakwatch:read"), db: TenantDb):
    counts = dict((await db.execute(select(ExposedAsset.domain_id, func.count()).where(ExposedAsset.remediation_status == "open").group_by(ExposedAsset.domain_id))).all())  # fmt: skip
    rows = (await db.execute(select(Domain).order_by(Domain.domain_name).limit(500))).scalars()
    return envelope([ownership.domain_view(d, counts.get(d.id, 0)) for d in rows])


@router.post("/domains/{domain_id}/verify")
async def verify_domain(domain_id: uuid.UUID, body: VerifyIn, p: Allow("domains:manage"), db: TenantDb, response: Response):  # fmt: skip
    await enforce(f"lw_verify:{p.org_id}", 10, 60, response)
    return envelope(ownership.domain_view(await ownership.verify(db, p, domain_id, body.verification_method)))


@router.post("/domains/{domain_id}/refresh", status_code=202)
async def refresh(domain_id: uuid.UUID, p: Allow("leakwatch:manage"), db: TenantDb, response: Response):
    domain = await db.get(Domain, domain_id)
    if domain is None:
        raise not_found("Domain")
    if domain.verification_status != "verified":
        raise ApiError(403, "DOMAIN_UNVERIFIED", "Verify ownership of this domain before checking for breaches.")
    await enforce(f"lw_refresh:{domain_id}", 5, 3600, response)
    job_id = await queue_scan(p.org_id, domain, p.user_id)
    await audit(db, "leakwatch.scan.requested", "domain", domain_id, **p.actor, details={"scan_id": job_id})
    await db.commit()
    await enqueue("run_leakwatch", org_id=str(p.org_id), domain_id=str(domain_id), scan_id=job_id)
    return envelope({"scan_id": job_id, "status": "queued"})


@router.get("/scans/{scan_id}")
async def scan(scan_id: uuid.UUID, p: Allow("leakwatch:read"), db: TenantDb):
    return envelope(job_view(await get_job(db, scan_id, "leakwatch")))


@router.delete("/domains/{domain_id}")
async def remove_domain(domain_id: uuid.UUID, p: Allow("domains:manage"), db: TenantDb):
    domain = await db.get(Domain, domain_id)
    if domain is None:
        raise not_found("Domain")
    if (await db.execute(select(ExposedAsset.id).where(ExposedAsset.domain_id == domain_id).limit(1))).first():
        domain.monitoring_enabled = False  # history must stay readable
        done = "monitoring_stopped"
    else:
        await db.delete(domain)
        done = "deleted"
    await audit(db, "leakwatch.domain.removed", "domain", domain_id, **p.actor, details={"domain_name": domain.domain_name, "result": done})  # fmt: skip
    return envelope({"result": done})


@router.get("/exposures")
async def exposures(p: Allow("leakwatch:read"), db: TenantDb, domain_id: uuid.UUID | None = None, severity: str | None = None, remediation_status: str | None = None, breach_name: Annotated[str | None, Query(max_length=160)] = None, cursor: str | None = None, limit: Annotated[int, Query(ge=1, le=100)] = 25):  # fmt: skip
    if domain_id:
        domain = await db.get(Domain, domain_id)
        if domain is None:
            raise not_found("Domain")
        if domain.verification_status != "verified":
            raise ApiError(403, "DOMAIN_UNVERIFIED", "Verify ownership of this domain first.")
    stmt = select(ExposedAsset)
    for column, value in ((ExposedAsset.domain_id, domain_id), (ExposedAsset.severity, severity), (ExposedAsset.remediation_status, remediation_status), (ExposedAsset.breach_name, breach_name)):  # fmt: skip
        if value:
            stmt = stmt.where(column == value)
    rows, page = await paginate(db, stmt, ExposedAsset.detected_at, ExposedAsset.id, cursor, limit)
    names = dict((await db.execute(select(Domain.id, Domain.domain_name).where(Domain.id.in_({r.domain_id for r in rows})))).all())  # fmt: skip
    masked = hides_identifiers(p)
    return envelope([exposure_view(r, names[r.domain_id], masked) for r in rows], page)


@router.get("/breach-history")
async def history(p: Allow("leakwatch:read"), db: TenantDb, domain_id: uuid.UUID | None = None, from_: Annotated[date | None, Query(alias="from")] = None, to: date | None = None):  # fmt: skip
    stmt = select(ExposedAsset.breach_name, ExposedAsset.breach_date, func.count().label("accounts"), func.count().filter(ExposedAsset.remediation_status == "open").label("open"), func.max(ExposedAsset.exposure_score).label("score"), func.min(ExposedAsset.detected_at).label("detected_at"))  # fmt: skip
    if domain_id:
        stmt = stmt.where(ExposedAsset.domain_id == domain_id)
    if from_:
        stmt = stmt.where(ExposedAsset.breach_date >= from_)
    if to:
        stmt = stmt.where(ExposedAsset.breach_date <= to)
    rows = await db.execute(stmt.group_by(ExposedAsset.breach_name, ExposedAsset.breach_date).order_by(ExposedAsset.breach_date.desc().nulls_last()).limit(200))  # fmt: skip
    return envelope([dict(r._mapping) for r in rows])


@router.patch("/exposures/{exposure_id}")
async def patch_exposure(exposure_id: uuid.UUID, body: ExposurePatch, p: Allow("leakwatch:manage"), db: TenantDb):
    row = await db.get(ExposedAsset, exposure_id)
    if row is None:
        raise not_found("Exposure")
    before, row.remediation_status = row.remediation_status, body.remediation_status
    if body.note:
        row.remediation_notes = body.note
    closed = body.remediation_status in ("password_reset_confirmed", "false_positive")
    row.resolved_at = utcnow() if closed else None
    if closed:
        alerts = (await db.execute(select(ThreatAlert).where(ThreatAlert.source_engine == "leakwatch", ThreatAlert.evidence_event_ids.contains([str(exposure_id)]), ThreatAlert.status.in_(["open", "acknowledged"])))).scalars()  # fmt: skip
        for alert in alerts:
            alert.status = "resolved" if body.remediation_status == "password_reset_confirmed" else "false_positive"
    await audit(db, "leakwatch.exposure.updated", "exposure", exposure_id, **p.actor, details={"before": before, "after": body.remediation_status, "note": body.note})  # fmt: skip
    domain = await db.get(Domain, row.domain_id)
    return envelope(exposure_view(row, domain.domain_name, False))


@router.get("/config")
async def read_config(p: Allow("leakwatch:read"), db: TenantDb):
    rows = (await db.execute(select(Domain).order_by(Domain.domain_name))).scalars()
    return envelope([{"domain_id": str(d.id), "domain_name": d.domain_name, "verification_status": d.verification_status, "monitoring_enabled": d.monitoring_enabled, "scan_frequency_hours": d.scan_frequency_hours} for d in rows])  # fmt: skip


@router.patch("/config")
async def config(body: ConfigIn, p: Allow("leakwatch:manage"), db: TenantDb):
    domain = await db.get(Domain, body.domain_id)
    if domain is None:
        raise not_found("Domain")
    if body.monitoring_enabled is not None:
        if body.monitoring_enabled and domain.verification_status != "verified":
            raise ApiError(403, "DOMAIN_UNVERIFIED", "Verify ownership of this domain first.")
        domain.monitoring_enabled = body.monitoring_enabled
    if body.scan_frequency_hours is not None:
        domain.scan_frequency_hours = body.scan_frequency_hours
    await audit(db, "leakwatch.config.updated", "domain", domain.id, **p.actor, details=body.model_dump(mode="json", exclude_none=True))  # fmt: skip
    return envelope(ownership.domain_view(domain))


# --- imitations of your domains -------------------------------------------------------------------------------------
class LookalikePatch(Strict):
    takedown_status: Literal["new", "reported", "taken_down", "ours", "harmless"]
    note: str | None = Field(default=None, max_length=1000)


def lookalike_view(x: LookalikeDomain, source: str) -> dict:
    return {"id": str(x.id), "domain": x.lookalike_domain, "imitates": source, "reason": x.reason, "score": x.score, "issuer": x.issuer_ca, "certificate_from": x.certificate_from, "detected_at": x.detected_at, "takedown_status": x.takedown_status, "note": x.note, "is_synthetic": x.is_synthetic}  # fmt: skip


@router.get("/lookalike-domains")
async def lookalikes(p: Allow("leakwatch:read"), db: TenantDb, status: Literal["new", "reported", "taken_down", "ours", "harmless", "all"] = "new", cursor: str | None = None, limit: Annotated[int, Query(ge=1, le=100)] = 50):  # fmt: skip
    x = LookalikeDomain
    stmt = select(x) if status == "all" else select(x).where(x.takedown_status == status)
    rows, page = await paginate(db, stmt, x.score, x.id, cursor, limit)
    names = dict((await db.execute(select(Domain.id, Domain.domain_name))).tuples().all())
    return envelope([lookalike_view(r, names.get(r.source_domain_id, "")) for r in rows], page)


@router.patch("/lookalike-domains/{lookalike_id}")
async def patch_lookalike(lookalike_id: uuid.UUID, body: LookalikePatch, p: Allow("leakwatch:manage"), db: TenantDb):
    row = await db.get(LookalikeDomain, lookalike_id)
    if row is None:
        raise not_found("Address")
    before, row.takedown_status = row.takedown_status, body.takedown_status
    row.note = body.note if body.note is not None else row.note
    await audit(db, "leakwatch.lookalike.updated", "lookalike_domain", lookalike_id, **p.actor, details={"domain": row.lookalike_domain, "before": before, "after": body.takedown_status})  # fmt: skip
    return envelope(lookalike_view(row, (await db.get(Domain, row.source_domain_id)).domain_name))


@router.post("/domains/{domain_id}/lookalikes", status_code=202)
async def check_lookalikes(domain_id: uuid.UUID, p: Allow("leakwatch:manage"), db: TenantDb, response: Response):
    domain = await db.get(Domain, domain_id)
    if domain is None:
        raise not_found("Domain")
    if domain.verification_status != "verified":
        raise ApiError(403, "DOMAIN_UNVERIFIED", "Verify ownership of this domain first.")
    await enforce(f"lw_lookalikes:{domain_id}", 3, 3600, response)
    await audit(db, "leakwatch.lookalikes.requested", "domain", domain_id, **p.actor)
    await db.commit()
    await enqueue("run_lookalikes", org_id=str(p.org_id), domain_id=str(domain_id))
    return envelope({"status": "queued"})
