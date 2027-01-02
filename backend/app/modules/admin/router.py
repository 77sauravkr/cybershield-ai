"""Platform console. It sees tenant names, plans and totals, never tenant telemetry."""

import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import Field
from sqlalchemy import func, select, text

from app.core.audit import audit, audit_now
from app.core.context import envelope, utcnow
from app.core.deps import CurrentUser, Principal, check_fresh_mfa, check_mfa, invalidate_policy
from app.core.event_bus import DLQ, EVENTS, TRANSACTIONS, get_bus
from app.core.exceptions import ApiError, forbidden, not_found
from app.core.redis import get_redis
from app.db.models import DemoInquiry, FeedStatus, ModelVersion, Organization
from app.db.session import db_session
from app.modules.auth.schemas import Strict

QUEUES = ("scans", "correlator", "reports", "notifications", "ml")
GATES = {"pr_auc": 0.72, "roc_auc": 0.90, "recall_at_fpr_2pct": 0.78}
MAX_INFERENCE_MS = 25


async def platform_admin(user: CurrentUser) -> Principal:
    if "platform:admin" not in user.permissions:
        await audit_now("admin.access.denied", "platform", None, **user.actor)
        raise forbidden()
    check_mfa(user)
    return user


Admin = Annotated[Principal, Depends(platform_admin)]
router = APIRouter(prefix="/api/v1/admin", tags=["admin"])


class TenantPatch(Strict):
    status: Literal["active", "suspended", "sandbox"] | None = None
    plan_tier: Literal["sandbox", "starter", "professional", "enterprise"] | None = None
    eps_limit: int | None = Field(default=None, ge=1, le=100_000)
    reason: str = Field(min_length=5, max_length=500)


class ModelAction(Strict):
    action: Literal["shadow", "promote", "rollback", "retire"]
    reason: str = Field(min_length=5, max_length=500)


def tenant_view(o: Organization) -> dict[str, Any]:
    return {"id": str(o.id), "name": o.name, "slug": o.slug, "industry_type": o.industry_type, "plan_tier": o.plan_tier, "status": o.status, "eps_limit": o.settings_json.get("eps_limit"), "created_at": o.created_at}  # fmt: skip


@router.get("/tenants")
async def tenants(_: Admin, search: Annotated[str | None, Query(max_length=100)] = None, status: str | None = None, limit: Annotated[int, Query(ge=1, le=200)] = 50, offset: Annotated[int, Query(ge=0)] = 0):  # fmt: skip
    where = [Organization.status != "deleted"]
    if search:
        where.append(Organization.name.icontains(search, autoescape=True) | Organization.slug.icontains(search, autoescape=True))  # fmt: skip
    if status:
        where.append(Organization.status == status)
    async with db_session(platform=True) as db:
        total = (await db.execute(select(func.count()).select_from(Organization).where(*where))).scalar_one()
        rows = (await db.execute(select(Organization).where(*where).order_by(Organization.created_at.desc()).limit(limit).offset(offset))).scalars().all()  # fmt: skip
    data = []
    for o in rows:
        async with db_session(org_id=o.id) as db:  # counts only, taken under the tenant's own context
            counts = (await db.execute(text("SELECT (SELECT count(DISTINCT user_id) FROM user_roles WHERE organization_id = :o), (SELECT count(*) FROM assets WHERE archived_at IS NULL), (SELECT count(*) FROM security_events WHERE occurred_at > now() - interval '24 hours')"), {"o": o.id})).one()  # fmt: skip
        data.append({**tenant_view(o), "members": counts[0], "assets": counts[1], "events_24h": counts[2]})
    return envelope(data, {"total": total, "limit": limit, "offset": offset})


@router.patch("/tenants/{org_id}")
async def patch_tenant(org_id: uuid.UUID, body: TenantPatch, p: Admin):
    async with db_session(platform=True, org_id=org_id) as db:
        o = await db.get(Organization, org_id)
        if o is None:
            raise not_found("Tenant")
        before = tenant_view(o)
        o.status, o.plan_tier = body.status or o.status, body.plan_tier or o.plan_tier
        if body.eps_limit:
            o.settings_json = {**o.settings_json, "eps_limit": body.eps_limit}
        after = tenant_view(o)
        changed = {k: {"before": before[k], "after": after[k]} for k in after if before[k] != after[k]}
        await audit(db, "admin.tenant.updated", "organization", org_id, org_id=org_id, actor_id=p.user_id, actor_type="platform_admin", details={**changed, "reason": body.reason})  # fmt: skip
    await invalidate_policy(org_id=org_id)
    return envelope(after)


@router.get("/system-health")
async def system_health(_: Admin):
    redis, bus = get_redis(), get_bus()
    parts: dict[str, Any] = {}
    async with db_session(platform=True) as db:
        size, connections = (await db.execute(text("SELECT pg_database_size(current_database()), (SELECT count(*) FROM pg_stat_activity WHERE datname = current_database())"))).one()  # fmt: skip
        partitions = [r[0] for r in await db.execute(text("SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid JOIN pg_class p ON p.oid = i.inhparent WHERE p.relname = 'security_events' ORDER BY 1"))]  # fmt: skip
        feeds = (await db.execute(select(FeedStatus).order_by(FeedStatus.feed))).scalars().all()
        by_status = {k: n for k, n in (await db.execute(select(Organization.status, func.count()).group_by(Organization.status))).all()}  # fmt: skip
    parts["database"] = {"status": "ok", "size_mb": round(size / 1048576, 1), "connections": connections, "event_partitions": partitions}  # fmt: skip
    info = await redis.info("memory")
    parts["redis"] = {"status": "ok", "used_mb": round(info["used_memory"] / 1048576, 1)}
    parts["streams"] = {"events_lag": await bus.lag(EVENTS, "ingest"), "transactions_lag": await bus.lag(TRANSACTIONS, "ingest"), "dead_letters": await redis.xlen(DLQ)}  # fmt: skip
    parts["queues"] = {q: await redis.llen(q) for q in QUEUES}  # type: ignore[misc]
    parts["workers"] = [{"name": key.split(":", 1)[1], "last_seen_at": await redis.get(key)} async for key in redis.scan_iter("worker_heartbeat:*", count=500)]  # fmt: skip
    now = utcnow()
    parts["feeds"] = [{"feed": f.feed, "last_success_at": f.last_success_at, "records": f.record_count, "last_error": f.last_error, "stale": f.last_success_at is None or (now - f.last_success_at).total_seconds() > 48 * 3600} for f in feeds]  # fmt: skip
    parts["tenants"] = by_status
    problems = []
    if not any(w["name"].startswith("ingest") for w in parts["workers"]):
        problems.append("No ingest worker is reporting")
    if parts["streams"]["events_lag"] > 10_000:
        problems.append("The event stream is falling behind")
    if parts["streams"]["dead_letters"]:
        problems.append("Some events could not be processed")
    problems += [f"Feed {f['feed']} is out of date" for f in parts["feeds"] if f["stale"]]
    if now.strftime("%Y_%m") not in " ".join(partitions):
        problems.append("The event partition for this month is missing")
    return envelope({"status": "attention" if problems else "ok", "problems": problems, **parts, "checked_at": now})


def model_view(m: ModelVersion) -> dict[str, Any]:
    failed = [f"{k} {m.metrics_json.get(k)} is below {limit}" for k, limit in GATES.items() if (m.metrics_json.get(k) or 0) < limit]  # fmt: skip
    if (m.metrics_json.get("inference_p95_ms") or 0) > MAX_INFERENCE_MS:
        failed.append(f"inference is slower than {MAX_INFERENCE_MS} ms")
    return {"id": str(m.id), "model_name": m.model_name, "engine": m.engine, "version": m.version, "algorithm": m.algorithm, "deployment_stage": m.deployment_stage, "artifact_sha256": m.artifact_sha256, "metrics": {k: v for k, v in m.metrics_json.items() if k != "drift"}, "drift": m.metrics_json.get("drift"), "training_data_note": m.training_data_note, "failed_gates": failed, "promoted_at": m.promoted_at, "created_at": m.created_at}  # fmt: skip


@router.get("/ml-models")
async def models(_: Admin):
    async with db_session() as db:
        rows = (await db.execute(select(ModelVersion).order_by(ModelVersion.engine, ModelVersion.created_at.desc()))).scalars()  # fmt: skip
        return envelope([model_view(m) for m in rows])


@router.post("/ml-models/{model_id}/stage")
async def model_stage(model_id: uuid.UUID, body: ModelAction, p: Admin):
    """A person always makes this call. Promotion needs the evaluation gates; one champion per engine."""
    from app.ml.registry import reset_cache

    if body.action in ("promote", "rollback"):  # the two that change which model scores live events
        check_fresh_mfa(p)

    async with db_session() as db:
        m = await db.get(ModelVersion, model_id, with_for_update=True)
        if m is None:
            raise not_found("Model")
        before = m.deployment_stage
        champion = (await db.execute(select(ModelVersion).where(ModelVersion.engine == m.engine, ModelVersion.deployment_stage == "production").with_for_update())).scalar_one_or_none()  # fmt: skip
        if body.action == "promote":
            if before not in ("shadow", "canary"):
                raise ApiError(409, "SHADOW_REQUIRED", "Run this model in shadow mode before promoting it.")
            if failed := model_view(m)["failed_gates"]:
                raise ApiError(409, "PROMOTION_GATE_FAILED", "This model does not meet the promotion gates.", [{"field": "metrics", "issue": f} for f in failed])  # fmt: skip
        elif body.action == "rollback" and (before != "retired" or m.promoted_at is None):
            raise ApiError(409, "NOT_A_PREVIOUS_CHAMPION", "Only a former live version can be restored.")
        elif body.action in ("shadow", "retire") and before == "production":
            raise ApiError(409, "CHAMPION_IN_USE", "Promote another version first; this one is live.")
        if body.action in ("promote", "rollback"):
            if champion and champion.id != m.id:
                champion.deployment_stage = "retired"
                await db.flush()
            m.deployment_stage, m.promoted_at, m.promoted_by = "production", utcnow(), p.user_id
        else:
            m.deployment_stage = "shadow" if body.action == "shadow" else "retired"
        await audit(db, f"ml.model.{body.action}", "model_version", model_id, actor_id=p.user_id, actor_type="platform_admin", details={"model": m.model_name, "version": m.version, "before": before, "after": m.deployment_stage, "reason": body.reason})  # fmt: skip
        data = model_view(m)
    reset_cache()
    return envelope(data)


@router.post("/ml-models/drift-check")
async def drift_now(_: Admin):
    from app.modules.admin.drift_job import run_drift

    return envelope(await run_drift())


@router.get("/demo-requests")
async def demo_requests(_: Admin):
    async with db_session(platform=True) as db:
        rows = (await db.execute(select(DemoInquiry).order_by(DemoInquiry.created_at.desc()).limit(200))).scalars()
        return envelope([{"id": str(r.id), "full_name": r.full_name, "work_email": r.work_email, "organization_name": r.organization_name, "industry_vertical": r.industry_vertical, "created_at": r.created_at} for r in rows])  # fmt: skip
