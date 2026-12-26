import hashlib
import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query, Request, Response
from pydantic import Field, ValidationError
from sqlalchemy import func, select

from app.core import storage
from app.core.audit import audit
from app.core.context import envelope, utcnow
from app.core.deps import Allow, TenantDb
from app.core.exceptions import ApiError, invalid, not_found
from app.core.pagination import paginate
from app.core.rate_limit import enforce
from app.db.models import Asset, FeedStatus, KevEntry, ScanJob, Vulnerability
from app.modules.assets.domains import clean_domain, require_verified
from app.modules.auth.schemas import Strict
from app.modules.findings.service import get_job, job_view, vuln_view
from app.modules.securebank_auditor.manifests import parse
from app.modules.securebank_auditor.scanners import check_image
from app.workers.dispatch import enqueue

router = APIRouter(prefix="/api/v1/auditor", tags=["securebank-auditor"])
ENGINE = "securebank_auditor"
Limit = Annotated[int, Query(ge=1, le=100)]
SCANNERS = {"sbom": ["osv", "kev"], "dependencies": ["osv", "kev"], "container_image": ["trivy", "osv"], "iac_code": ["bandit", "trivy_config"], "tls_check": ["tls"]}  # fmt: skip
UPLOAD_TYPES = ("sbom", "dependencies", "iac_code")


class JobIn(Strict):
    asset_id: uuid.UUID
    job_type: Literal["container_image", "tls_check"]
    target_ref: str = Field(min_length=3, max_length=255)


@router.post("/jobs", status_code=202)
async def create_job(request: Request, p: Allow("auditor:scan"), db: TenantDb, response: Response):
    """JSON for an image or TLS target; multipart (asset_id, job_type, file) for SBOMs, manifests and code."""
    data, filename = b"", ""
    if request.headers.get("content-type", "").startswith("multipart/form-data"):
        form = await request.form(max_files=1, max_fields=5, max_part_size=20 * 1024 * 1024)
        upload, kind = form.get("file"), str(form.get("job_type", ""))
        if kind not in UPLOAD_TYPES or upload is None or isinstance(upload, str):
            raise invalid("Send a file and a job_type of sbom, dependencies or iac_code.", field="job_type")
        try:
            asset_id = uuid.UUID(str(form.get("asset_id")))
        except ValueError as exc:
            raise invalid("Choose an asset.", field="asset_id") from exc
        data, filename = await upload.read(), (upload.filename or "upload")[:150]
        if not data:
            raise invalid("The file is empty.", field="file")
        if kind != "iac_code":
            parse(filename, data)  # a malformed file is refused now, with its line number
        elif not filename.lower().endswith((".zip", ".py", ".tf", ".yml", ".yaml", ".json")) and not filename.lower().startswith("dockerfile"):  # fmt: skip
            raise ApiError(422, "UNSUPPORTED_FILE", "Upload a .zip, .py, .tf, .yaml or Dockerfile.")
        target = filename
    else:
        try:
            body = JobIn.model_validate(await request.json())
        except ValidationError as exc:
            raise ApiError(422, "VALIDATION_ERROR", "Some fields are not valid.", [{"field": ".".join(map(str, e["loc"])), "issue": e["msg"]} for e in exc.errors()]) from exc  # fmt: skip
        except ValueError as exc:
            raise ApiError(400, "BAD_REQUEST", "The request body is not valid JSON.") from exc
        asset_id, kind, target = body.asset_id, body.job_type, body.target_ref
        if kind == "container_image":
            check_image(target)
        else:
            host, _, port = target.removeprefix("https://").split("/")[0].partition(":")
            if port and (not port.isdigit() or not 1 <= int(port) <= 65535):
                raise invalid("The port is not valid.", field="target_ref")
            host = clean_domain(host)
            await require_verified(db, host)
            target = f"{host}:{port}" if port else host
    asset = await db.get(Asset, asset_id)
    if asset is None or asset.archived_at:
        raise not_found("Asset")
    await enforce(f"auditor_jobs:{p.org_id}", int(p.org_settings.get("audit_jobs_per_hour") or 20), 3600, response)
    job = ScanJob(id=uuid.uuid4(), organization_id=p.org_id, asset_id=asset_id, engine=ENGINE, job_type=kind, target_summary=target, authorized_by=p.user_id, config_json={"filename": filename} if filename else {})  # fmt: skip
    if data:
        job.artifact_sha256 = hashlib.sha256(data).hexdigest()
        job.artifact_storage_key = f"{p.org_id}/artifacts/{job.id}"
        await storage.put("evidence", job.artifact_storage_key, data)
    db.add(job)
    await db.flush()
    await audit(db, "auditor.job.created", "scan_job", job.id, **p.actor, details={"job_type": kind, "target": target, "artifact_sha256": job.artifact_sha256})  # fmt: skip
    await db.commit()
    await enqueue("run_audit_job", org_id=str(p.org_id), job_id=str(job.id))
    return envelope({"job_id": str(job.id), "status": "queued", "scanners": SCANNERS[kind]})


@router.get("/jobs")
async def jobs(p: Allow("auditor:read"), db: TenantDb, cursor: str | None = None, limit: Limit = 25):
    rows, page = await paginate(db, select(ScanJob).where(ScanJob.engine == ENGINE), ScanJob.created_at, ScanJob.id, cursor, limit)  # fmt: skip
    return envelope([_slim(j) for j in rows], page)


def _slim(job: ScanJob) -> dict[str, Any]:
    view = job_view(job)
    report = dict(view["config"].get("report") or {})
    report.pop("packages", None)
    view["config"] = {"filename": view["config"].get("filename"), "report": report}
    return view


@router.get("/jobs/{job_id}")
async def job(job_id: uuid.UUID, p: Allow("auditor:read"), db: TenantDb):
    return envelope(_slim(await get_job(db, job_id, ENGINE)))


@router.get("/jobs/{job_id}/compare")
async def compare(job_id: uuid.UUID, p: Allow("auditor:read"), db: TenantDb, with_job: uuid.UUID | None = None):
    """Drift between two runs of the same kind. Without `with_job` the previous completed run is used."""
    current = await get_job(db, job_id, ENGINE)
    if with_job:
        previous = await get_job(db, with_job, ENGINE)
    else:
        previous = (await db.execute(select(ScanJob).where(ScanJob.engine == ENGINE, ScanJob.asset_id == current.asset_id, ScanJob.job_type == current.job_type, ScanJob.status == "completed", ScanJob.created_at < current.created_at).order_by(ScanJob.created_at.desc()).limit(1))).scalar_one_or_none()  # fmt: skip
    if previous is None:
        raise ApiError(404, "NO_EARLIER_RUN", "There is no earlier run to compare with.")
    now, before = set(current.config_json.get("_keys", [])), set(previous.config_json.get("_keys", []))
    titles = {**previous.config_json.get("titles", {}), **current.config_json.get("titles", {})}

    def names(keys: set[str]) -> list[str]:
        return sorted(titles.get(k, k) for k in keys)

    return envelope({"job_id": str(job_id), "previous_job_id": str(previous.id), "new": names(now - before), "fixed": names(before - now), "unchanged": len(now & before)})  # fmt: skip


async def _findings(db, types: tuple[str, ...], severity, status, asset_id, extra, cursor, limit):
    stmt = select(Vulnerability).where(Vulnerability.source_engine == ENGINE, Vulnerability.vuln_type.in_(types))
    for column, value in ((Vulnerability.severity, severity), (Vulnerability.asset_id, asset_id)):
        if value:
            stmt = stmt.where(column == value)
    stmt = stmt.where(Vulnerability.status == status) if status else stmt.where(Vulnerability.status.in_(["open", "in_progress"]))  # fmt: skip
    for clause in extra:
        stmt = stmt.where(clause)
    rows, page = await paginate(db, stmt, Vulnerability.priority_score, Vulnerability.id, cursor, limit)
    names = dict((await db.execute(select(Asset.id, Asset.name).where(Asset.id.in_({r.asset_id for r in rows})))).all())
    return envelope([vuln_view(r, None, names.get(r.asset_id)) for r in rows], page)


@router.get("/findings/cves")
async def cves(p: Allow("auditor:read"), db: TenantDb, severity: str | None = None, kev_only: bool = False, asset_id: uuid.UUID | None = None, status: str | None = None, cursor: str | None = None, limit: Limit = 25):  # fmt: skip
    return await _findings(db, ("cve",), severity, status, asset_id, [Vulnerability.is_kev_listed] if kev_only else [], cursor, limit)  # fmt: skip


@router.get("/findings/misconfigurations")
async def misconfigurations(p: Allow("auditor:read"), db: TenantDb, scanner: Literal["bandit", "trivy_config", "tls", "builtin_config", "eol"] | None = None, severity: str | None = None, asset_id: uuid.UUID | None = None, status: str | None = None, cursor: str | None = None, limit: Limit = 25):  # fmt: skip
    extra = [Vulnerability.evidence_redacted_json["scanner"].astext == scanner] if scanner else []
    return await _findings(db, ("code_misconfig", "iac_misconfig", "tls", "eol_runtime"), severity, status, asset_id, extra, cursor, limit)  # fmt: skip


@router.get("/reports/dependencies")
async def dependency_report(p: Allow("auditor:read"), db: TenantDb, asset_id: uuid.UUID | None = None, job_id: uuid.UUID | None = None):  # fmt: skip
    if job_id:
        found = await get_job(db, job_id, ENGINE)
    else:
        stmt = select(ScanJob).where(ScanJob.engine == ENGINE, ScanJob.job_type.in_(["sbom", "dependencies"]), ScanJob.status == "completed")  # fmt: skip
        if asset_id:
            stmt = stmt.where(ScanJob.asset_id == asset_id)
        found = (await db.execute(stmt.order_by(ScanJob.created_at.desc()).limit(1))).scalar_one_or_none()
    if found is None or "report" not in found.config_json:
        raise not_found("Dependency report")
    return envelope({"job_id": str(found.id), "asset_id": str(found.asset_id), "created_at": found.created_at, "artifact_sha256": found.artifact_sha256, **found.config_json["report"]})  # fmt: skip


@router.get("/summary")
async def summary(p: Allow("auditor:read"), db: TenantDb):
    v = Vulnerability
    active = (v.source_engine == ENGINE, v.status.in_(["open", "in_progress"]))
    by = dict((await db.execute(select(v.severity, func.count()).where(*active).group_by(v.severity))).all())
    kev = (await db.execute(select(func.count()).where(*active, v.is_kev_listed))).scalar_one()
    patch = (await db.execute(select(v.package_name, func.max(v.priority_score).label("priority"), func.count().label("cves"), func.bool_or(v.is_kev_listed).label("kev"), func.max(v.installed_version).label("installed"), func.max(v.fixed_version).label("fixed")).where(*active, v.vuln_type == "cve").group_by(v.package_name).order_by(func.max(v.priority_score).desc()).limit(10))).all()  # fmt: skip
    matrix = (await db.execute(select(v.cvss_score, v.priority_score, v.is_kev_listed, v.title, v.severity, Asset.exposure).join(Asset, Asset.id == v.asset_id).where(*active, v.vuln_type == "cve").order_by(v.priority_score.desc()).limit(200))).all()  # fmt: skip
    tls = (await db.execute(select(ScanJob).where(ScanJob.engine == ENGINE, ScanJob.job_type == "tls_check", ScanJob.status == "completed").order_by(ScanJob.target_summary, ScanJob.created_at.desc()).distinct(ScanJob.target_summary))).scalars()  # fmt: skip
    feeds = (await db.execute(select(FeedStatus))).scalars()
    return envelope({
        "open_by_severity": by, "kev": kev, "patch_list": [dict(r._mapping) for r in patch], "matrix": [dict(r._mapping) for r in matrix],
        "tls": [{**j.config_json.get("report", {}), "checked_at": j.completed_at} for j in tls],
        "feeds": [{"feed": f.feed, "last_success_at": f.last_success_at, "record_count": f.record_count, "last_error": f.last_error} for f in feeds],
        "kev_catalogue": (await db.execute(select(func.count()).select_from(KevEntry))).scalar_one(),
    })  # fmt: skip


class VulnPatch(Strict):
    status: Literal["open", "in_progress", "resolved", "accepted_risk", "false_positive"]
    reason: str | None = Field(default=None, max_length=1000)


async def patch_vuln(db, p, vuln_id: uuid.UUID, body: VulnPatch, engine: str) -> Vulnerability:
    row = await db.get(Vulnerability, vuln_id)
    if row is None or row.source_engine != engine:
        raise not_found("Finding")
    if body.status in ("accepted_risk", "false_positive") and len(body.reason or "") < 10:
        raise invalid("Write a short reason (10 characters or more).", field="reason")
    before, row.status = row.status, body.status
    row.resolved_at = utcnow() if body.status == "resolved" else None
    await audit(db, "vulnerability.status.updated", "vulnerability", vuln_id, **p.actor, details={"before": before, "after": body.status, "reason": body.reason})  # fmt: skip
    return row


@router.patch("/findings/{vuln_id}")
async def update_finding(vuln_id: uuid.UUID, body: VulnPatch, p: Allow("auditor:read", "auditor:scan"), db: TenantDb):
    return envelope(vuln_view(await patch_vuln(db, p, vuln_id, body, ENGINE)))
