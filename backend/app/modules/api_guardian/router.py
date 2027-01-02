import uuid
from datetime import UTC, datetime
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

import httpcore
from fastapi import APIRouter, Query, Request, Response
from pydantic import AwareDatetime, Field, IPvAnyAddress, ValidationError, field_validator
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert

from app.core.audit import audit, audit_now
from app.core.context import current_correlation_id, envelope, utcnow
from app.core.deps import Allow, TenantDb
from app.core.event_bus import PAYMENTS, get_bus
from app.core.exceptions import ApiError, invalid, not_found
from app.core.pagination import paginate
from app.core.privacy_filter import find_violation, reject
from app.core.rate_limit import enforce
from app.core.security import sha256_hex
from app.core.ssrf_guard import SsrfBlocked, check_url
from app.db.models import ApiEndpoint, Asset, DiscoveredShadowApi, ScanAgent, ScanJob, Vulnerability
from app.modules.api_guardian.importer import METHODS, parse_spec
from app.modules.api_guardian.service import ENGINE, keep_tokens
from app.modules.assets.domains import require_verified, verified_parent
from app.modules.auth.schemas import Strict
from app.modules.findings.service import get_job, job_view, vuln_view
from app.modules.securebank_auditor.router import VulnPatch, patch_vuln
from app.workers.dispatch import enqueue

router = APIRouter(prefix="/api/v1/api-guardian", tags=["api-guardian"])
Limit = Annotated[int, Query(ge=1, le=200)]


def clean_base(url: str) -> str:
    parts = urlsplit(url.strip())
    if parts.scheme not in ("https", "http") or not parts.hostname or parts.query or parts.fragment or parts.username:
        raise invalid("Enter a base URL such as https://staging-api.example.in.", "INVALID_BASE_URL", "base_url")
    return f"{parts.scheme}://{parts.netloc.lower()}{parts.path.rstrip('/')}"


class EndpointIn(Strict):
    method: str = Field(max_length=10)
    path_pattern: str = Field(min_length=1, max_length=512, pattern=r"^/[^\s?#]*$")
    auth_scheme: str = Field(default="unknown", max_length=48)

    @field_validator("method")
    @classmethod
    def known(cls, value: str) -> str:
        if value.lower() not in METHODS:
            raise ValueError("Unknown HTTP method")
        return value.upper()


class EndpointsIn(Strict):
    asset_id: uuid.UUID
    base_url: str = Field(max_length=512)
    is_internet_facing: bool = True
    endpoints: list[EndpointIn] = Field(min_length=1, max_length=500)


class TestTokens(Strict):
    role_a: str | None = Field(default=None, max_length=8000)
    role_b: str | None = Field(default=None, max_length=8000)
    expired: str | None = Field(default=None, max_length=8000)


class ScanIn(Strict):
    asset_id: uuid.UUID
    base_url: str = Field(max_length=512)
    scan_profile: Literal["passive_headers", "auth_and_cors", "full_owasp_authorised"] = "passive_headers"
    rate_limit_rps: float = Field(default=5, gt=0, le=10)
    authorization_confirmed: bool
    test_auth_headers: TestTokens | None = None
    test_object_ids: dict[str, str] = Field(default_factory=dict, max_length=20)
    agent_id: uuid.UUID | None = None  # run inside the customer's network instead of from our workers

    @field_validator("test_object_ids")
    @classmethod
    def simple(cls, value: dict[str, str]) -> dict[str, str]:
        import re

        if any(not re.fullmatch(r"[\w.@-]{1,128}", v) for v in value.values()):
            raise ValueError("Object ids can hold letters, numbers and . _ @ -")
        return value


@router.post("/endpoints", status_code=201)
async def add_endpoints(request: Request, p: Allow("api_guardian:write"), db: TenantDb, response: Response):
    """JSON list, or multipart with `asset_id`, optional `base_url` and an OpenAPI or Postman `file`."""
    await enforce(f"ag_import:{p.org_id}", 20, 60, response)
    source, internet = "manual", True
    if request.headers.get("content-type", "").startswith("multipart/form-data"):
        form = await request.form(max_files=1, max_fields=5, max_part_size=5 * 1024 * 1024)
        upload = form.get("file")
        if upload is None or isinstance(upload, str):
            raise invalid("Attach a specification file.", field="file")
        try:
            asset_id = uuid.UUID(str(form.get("asset_id")))
        except ValueError as exc:
            raise invalid("Choose an asset.", field="asset_id") from exc
        listed, items = parse_spec(await upload.read())
        base, source = clean_base(str(form.get("base_url") or listed or "")), "import"
    else:
        try:
            body = EndpointsIn.model_validate(await request.json())
        except ValidationError as exc:
            raise ApiError(422, "VALIDATION_ERROR", "Some fields are not valid.", [{"field": ".".join(map(str, e["loc"])), "issue": e["msg"]} for e in exc.errors()]) from exc  # fmt: skip
        except ValueError as exc:
            raise ApiError(400, "BAD_REQUEST", "The request body is not valid JSON.") from exc
        asset_id, base, internet = body.asset_id, clean_base(body.base_url), body.is_internet_facing
        items = [{**e.model_dump(), "operation_id": None} for e in body.endpoints]
    asset = await db.get(Asset, asset_id)
    if asset is None or asset.archived_at:
        raise not_found("Asset")
    if internet:
        try:  # an unresolvable name is fine to inventory; a private one is not
            await check_url(base, allow_http=False)
        except SsrfBlocked as exc:
            await audit_now("security.ssrf_blocked", "api_endpoint", None, **p.actor, details={"target": base, "stage": "import"})  # fmt: skip
            raise ApiError(422, "SSRF_TARGET_BLOCKED", str(exc)) from exc
        except httpcore.ConnectError:
            pass
    domain = await verified_parent(db, urlsplit(base).hostname or "")
    ids = []
    for item in items:
        stmt = insert(ApiEndpoint).values(id=uuid.uuid4(), organization_id=p.org_id, asset_id=asset_id, domain_id=domain.id if domain else None, method=item["method"], path_pattern=item["path_pattern"], base_url=base, auth_scheme=item["auth_scheme"], openapi_operation_id=item["operation_id"], is_internet_facing=internet)  # fmt: skip
        row = await db.execute(stmt.on_conflict_do_update(index_elements=["organization_id", "base_url", "method", "path_pattern"], set_={"auth_scheme": stmt.excluded.auth_scheme, "asset_id": stmt.excluded.asset_id, "domain_id": stmt.excluded.domain_id}).returning(ApiEndpoint.id))  # fmt: skip
        ids.append(str(row.scalar_one()))
    await audit(db, "api_guardian.endpoints.imported", "asset", asset_id, **p.actor, details={"count": len(ids), "base_url": base, "source": source})  # fmt: skip
    return envelope({"registered_count": len(ids), "endpoint_ids": ids, "base_url": base, "domain_verified": domain is not None})  # fmt: skip


@router.get("/endpoints")
async def endpoints(p: Allow("api_guardian:read"), db: TenantDb, asset_id: uuid.UUID | None = None, search: Annotated[str | None, Query(max_length=100)] = None, cursor: str | None = None, limit: Limit = 50):  # fmt: skip
    stmt = select(ApiEndpoint)
    if asset_id:
        stmt = stmt.where(ApiEndpoint.asset_id == asset_id)
    if search:
        stmt = stmt.where(ApiEndpoint.path_pattern.icontains(search, autoescape=True))
    rows, page = await paginate(db, stmt, ApiEndpoint.created_at, ApiEndpoint.id, cursor, limit)
    counts = dict((await db.execute(select(Vulnerability.api_endpoint_id, func.count()).where(Vulnerability.api_endpoint_id.in_([r.id for r in rows]), Vulnerability.status.in_(["open", "in_progress"])).group_by(Vulnerability.api_endpoint_id))).all())  # fmt: skip
    names = dict((await db.execute(select(Asset.id, Asset.name).where(Asset.id.in_({r.asset_id for r in rows})))).all())
    return envelope([{"id": str(e.id), "asset_id": str(e.asset_id), "asset_name": names.get(e.asset_id), "method": e.method, "path_pattern": e.path_pattern, "base_url": e.base_url, "auth_scheme": e.auth_scheme, "is_internet_facing": e.is_internet_facing, "domain_verified": e.domain_id is not None, "last_scanned_at": e.last_scanned_at, "open_findings": counts.get(e.id, 0)} for e in rows], page)  # fmt: skip


@router.delete("/endpoints/{endpoint_id}")
async def remove_endpoint(endpoint_id: uuid.UUID, p: Allow("api_guardian:write"), db: TenantDb):
    row = await db.get(ApiEndpoint, endpoint_id)
    if row is None:
        raise not_found("Endpoint")
    if (await db.execute(select(Vulnerability.id).where(Vulnerability.api_endpoint_id == endpoint_id).limit(1))).first():  # fmt: skip
        raise ApiError(409, "ENDPOINT_HAS_FINDINGS", "This endpoint has findings, so its history is kept.")
    await db.delete(row)
    await audit(db, "api_guardian.endpoint.removed", "api_endpoint", endpoint_id, **p.actor, details={"path": row.path_pattern})  # fmt: skip
    return envelope({"deleted": True})


@router.post("/scans", status_code=202)
async def launch(body: ScanIn, p: Allow("api_guardian:scan"), db: TenantDb, response: Response):
    if not body.authorization_confirmed:
        raise ApiError(422, "AUTHORIZATION_REQUIRED", "Confirm that you are authorised to test this target.")
    base = clean_base(body.base_url)
    host = urlsplit(base).hostname or ""
    asset = await db.get(Asset, body.asset_id)
    if asset is None or asset.archived_at:
        raise not_found("Asset")
    if body.agent_id:
        agent = await db.get(ScanAgent, body.agent_id)
        if agent is None or agent.status != "active":
            raise not_found("Scan agent")
        if agent.scope_expires_at <= datetime.now(UTC):
            raise ApiError(403, "AGENT_SCOPE_EXPIRED", "The approved scope for this agent has ended. Ask an owner to renew it.")  # fmt: skip
        if host not in agent.allowed_hosts:
            raise ApiError(403, "TARGET_NOT_IN_SCOPE", "This host is not in the agent's approved scope.")
    else:
        # The address check comes first, so a private target is reported as such even when no domain covers it.
        try:
            await check_url(base)
        except SsrfBlocked as exc:
            await audit_now("security.ssrf_blocked", "scan_job", None, **p.actor, details={"target": base, "stage": "launch"})  # fmt: skip
            raise ApiError(422, "SSRF_TARGET_BLOCKED", str(exc)) from exc
        except httpcore.ConnectError as exc:
            raise ApiError(422, "TARGET_UNRESOLVED", "This host name does not resolve.") from exc
        try:
            await require_verified(db, host)
        except ApiError:
            await audit_now("api_guardian.scan.refused", "scan_job", None, **p.actor, details={"target": base, "reason": "domain_not_verified"})  # fmt: skip
            raise
    await enforce(f"ag_scan:{p.org_id}", int(p.org_settings.get("scans_per_hour") or 5), 3600, response)
    job = ScanJob(id=uuid.uuid4(), organization_id=p.org_id, asset_id=body.asset_id, engine=ENGINE, job_type=body.scan_profile, target_summary=base[:255], authorized_by=p.user_id, config_json={"base_url": base, "scan_profile": body.scan_profile, "rate_limit_rps": body.rate_limit_rps, "test_object_ids": body.test_object_ids, **({"agent_id": str(body.agent_id)} if body.agent_id else {})})  # fmt: skip
    db.add(job)
    await db.flush()
    tokens = body.test_auth_headers.model_dump(exclude_none=True) if body.test_auth_headers else {}
    await keep_tokens(job.id, tokens)
    await audit(db, "api_guardian.scan.launched", "scan_job", job.id, **p.actor, details={"target": base, "scan_profile": body.scan_profile, "authorized_by": str(p.user_id), "authorization_confirmed": True, "rate_limit_rps": body.rate_limit_rps, "test_roles": sorted(tokens)})  # fmt: skip
    await db.commit()
    if not body.agent_id:
        await enqueue("run_api_scan", org_id=str(p.org_id), scan_id=str(job.id))
    return envelope({"scan_id": str(job.id), "status": "queued", "target_summary": base, "scan_profile": body.scan_profile})  # fmt: skip


@router.get("/scans")
async def scans(p: Allow("api_guardian:read"), db: TenantDb, cursor: str | None = None, limit: Limit = 25):
    rows, page = await paginate(db, select(ScanJob).where(ScanJob.engine == ENGINE), ScanJob.created_at, ScanJob.id, cursor, limit)  # fmt: skip
    return envelope([job_view(j) for j in rows], page)


@router.get("/scans/{scan_id}")
async def scan(scan_id: uuid.UUID, p: Allow("api_guardian:read"), db: TenantDb):
    return envelope(job_view(await get_job(db, scan_id, ENGINE)))


@router.get("/vulnerabilities")
async def vulnerabilities(p: Allow("api_guardian:read"), db: TenantDb, severity: str | None = None, owasp_category: Annotated[str | None, Query(max_length=80)] = None, status: str | None = None, cursor: str | None = None, limit: Limit = 25):  # fmt: skip
    v = Vulnerability
    stmt = select(v).where(v.source_engine == ENGINE)
    if severity:
        stmt = stmt.where(v.severity == severity)
    if owasp_category:
        stmt = stmt.where(v.owasp_category.startswith(owasp_category, autoescape=True))
    stmt = stmt.where(v.status == status) if status else stmt.where(v.status.in_(["open", "in_progress"]))
    rows, page = await paginate(db, stmt, v.priority_score, v.id, cursor, limit)
    known = {e.id: e for e in (await db.execute(select(ApiEndpoint).where(ApiEndpoint.id.in_({r.api_endpoint_id for r in rows if r.api_endpoint_id})))).scalars()}  # fmt: skip
    names = dict((await db.execute(select(Asset.id, Asset.name).where(Asset.id.in_({r.asset_id for r in rows})))).all())
    return envelope([vuln_view(r, known.get(r.api_endpoint_id), names.get(r.asset_id)) for r in rows], page)


@router.get("/summary")
async def summary(p: Allow("api_guardian:read"), db: TenantDb):
    v = Vulnerability
    active = (v.source_engine == ENGINE, v.status.in_(["open", "in_progress"]))
    by = dict((await db.execute(select(v.severity, func.count()).where(*active).group_by(v.severity))).all())
    owasp = (await db.execute(select(v.owasp_category, func.count(), func.max(v.cvss_score)).where(*active).group_by(v.owasp_category))).all()  # fmt: skip
    total, scanned = (await db.execute(select(func.count(), func.count(ApiEndpoint.last_scanned_at)))).one()
    return envelope({"endpoints": total, "endpoints_scanned": scanned, "open_by_severity": by, "owasp": [{"category": c, "count": n, "worst_cvss": float(w or 0)} for c, n, w in owasp]})  # fmt: skip


@router.get("/vulnerabilities/{vuln_id}")
async def vulnerability(vuln_id: uuid.UUID, p: Allow("api_guardian:read"), db: TenantDb):
    row = await db.get(Vulnerability, vuln_id)
    if row is None or row.source_engine != ENGINE:
        raise not_found("Finding")
    endpoint = await db.get(ApiEndpoint, row.api_endpoint_id) if row.api_endpoint_id else None
    asset = await db.get(Asset, row.asset_id)
    return envelope(vuln_view(row, endpoint, asset.name))


@router.patch("/vulnerabilities/{vuln_id}")
async def patch_vulnerability(vuln_id: uuid.UUID, body: VulnPatch, p: Allow("api_guardian:read", "api_guardian:write"), db: TenantDb):  # fmt: skip
    return envelope(vuln_view(await patch_vuln(db, p, vuln_id, body, ENGINE)))


# --- what the gateway really sees -----------------------------------------------------------------------------------
class TrafficIn(Strict):
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
    path: str = Field(min_length=1, max_length=2048, pattern=r"^/")
    status: int = Field(ge=100, le=599)
    host: str | None = Field(default=None, max_length=253, pattern=r"^[A-Za-z0-9.-]+$")
    actor_ref: str | None = Field(default=None, max_length=128)
    source_ip: IPvAnyAddress | None = None
    asset_name: str | None = Field(default=None, max_length=200)
    occurred_at: AwareDatetime


class RuntimeIn(Strict):
    events: list[TrafficIn] = Field(min_length=1, max_length=1000)


class ShadowPatch(Strict):
    status: Literal["new", "documented", "retired", "ignored"]


@router.post("/runtime-events", status_code=202)
async def runtime_events(body: RuntimeIn, p: Allow("api_guardian:ingest"), response: Response):
    """Metadata of calls from NGINX, Kong or AWS API Gateway. Send no bodies and no headers; query strings are cut off here."""
    await enforce(f"ag_runtime:{p.org_id}", 500, 60, response)
    events = [e.model_dump(mode="json") | {"path": e.path.split("?")[0]} for e in body.events if e.method != "OPTIONS"]
    if found := find_violation([{k: v for k, v in e.items() if k != "path"} for e in events]):
        raise reject(found[1], found[0], "PII_PCI_DATA_PROHIBITED")
    from app.modules.api_guardian.runtime import shape

    now, correlation = utcnow().isoformat(), current_correlation_id()
    for e in events:  # ids leave the path before anything is queued; a hash is enough to count how many there were
        e["path"], ids = shape(e["path"])
        e["ids"] = sha256_hex("|".join(ids))[:16] if ids else ""
    if events:
        await get_bus().publish(PAYMENTS, [{"org_id": str(p.org_id), "received_at": now, "correlation_id": correlation, "kind": "runtime", "event": e} for e in events], str(p.org_id))  # fmt: skip
    return envelope({"accepted_count": len(events), "status": "queued"})


def shadow_view(d: DiscoveredShadowApi) -> dict[str, Any]:
    return {"id": str(d.id), "host": d.host, "method": d.method, "path": d.normalized_path, "kind": d.kind, "status": d.status, "status_codes": d.sample_status_codes, "hit_count": d.hit_count, "bola_suspect_count": d.bola_suspect_count, "first_seen_at": d.first_seen_at, "last_seen_at": d.last_seen_at}  # fmt: skip


@router.get("/shadow-endpoints")
async def shadow_endpoints(p: Allow("api_guardian:read"), db: TenantDb, status: Literal["new", "documented", "retired", "ignored", "all"] = "new", cursor: str | None = None, limit: Annotated[int, Query(ge=1, le=100)] = 50):  # fmt: skip
    d = DiscoveredShadowApi
    stmt = select(d) if status == "all" else select(d).where(d.status == status)
    rows, page = await paginate(db, stmt, d.last_seen_at, d.id, cursor, limit)
    return envelope([shadow_view(r) for r in rows], page)


@router.patch("/shadow-endpoints/{shadow_id}")
async def patch_shadow(shadow_id: uuid.UUID, body: ShadowPatch, p: Allow("api_guardian:write"), db: TenantDb):
    row = await db.get(DiscoveredShadowApi, shadow_id)
    if row is None:
        raise not_found("API")
    before, row.status = row.status, body.status
    await audit(db, "api_guardian.shadow.reviewed", "shadow_api", shadow_id, **p.actor, details={"api": f"{row.method} {row.host}{row.normalized_path}", "before": before, "after": body.status})  # fmt: skip
    return envelope(shadow_view(row))
