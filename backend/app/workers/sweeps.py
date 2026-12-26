"""Scheduled work that visits every organisation. One tenant's failure never stops the others."""

import logging
import uuid
from collections.abc import Awaitable, Callable
from datetime import timedelta
from typing import Any

from sqlalchemy import select, text, update

from app.core.context import log_org_id, utcnow
from app.core.redis import get_redis
from app.db.models import Organization, ScanJob, SoarAction
from app.db.session import db_session

log = logging.getLogger("cybershield.sweeps")


async def org_ids() -> list[uuid.UUID]:
    async with db_session(platform=True) as db:
        return list((await db.execute(select(Organization.id).where(Organization.status.in_(["active", "sandbox"])))).scalars())  # fmt: skip


async def for_each_org(job: Callable[[uuid.UUID], Awaitable[Any]]) -> dict[str, int]:
    done = failed = 0
    for org_id in await org_ids():
        log_org_id.set(str(org_id))
        try:
            await job(org_id)
            done += 1
        except Exception:
            failed += 1
            log.exception("sweep_failed", extra={"fields": {"job": getattr(job, "__name__", "job")}})
    log_org_id.set("")
    return {"done": done, "failed": failed}


async def close_stale_jobs(org_id: uuid.UUID) -> None:
    now = utcnow()
    async with db_session(org_id=org_id) as db:
        await db.execute(update(ScanJob).where(ScanJob.status == "running", ScanJob.started_at < now - timedelta(minutes=30)).values(status="timed_out", completed_at=now, error_summary="The worker stopped before this job finished."))  # fmt: skip
        await db.execute(update(ScanJob).where(ScanJob.status == "queued", ScanJob.created_at < now - timedelta(hours=6)).values(status="failed", completed_at=now, error_summary="No worker picked this job up within 6 hours."))  # fmt: skip
        await db.execute(update(SoarAction).where(SoarAction.status == "pending_approval", SoarAction.expires_at < now).values(status="expired"))  # fmt: skip


async def purge_tenant(org_id: uuid.UUID) -> None:
    """Apply the tenant's own retention. Audit rows are never deleted here; the archive job exports them first."""
    async with db_session(org_id=org_id) as db:
        organisation = await db.get(Organization, org_id)
        cutoff = utcnow() - timedelta(days=organisation.event_retention_days)
        for sql in (
            "DELETE FROM security_events WHERE occurred_at < :c AND organization_id = app_current_org_id()",
            "DELETE FROM transactions_metadata WHERE occurred_at < :c AND organization_id = app_current_org_id()",
            "DELETE FROM risk_scores WHERE calculated_at < :c AND organization_id = app_current_org_id()",
            "DELETE FROM model_predictions WHERE created_at < :c AND organization_id = app_current_org_id()",
            "DELETE FROM notifications WHERE created_at < :c AND organization_id = app_current_org_id()",
        ):
            await db.execute(text(sql), {"c": cutoff})


async def maintain_partitions() -> None:
    """Create next months' event partitions with the owner role, which the running application does not have."""
    from sqlalchemy.ext.asyncio import create_async_engine

    from app.core.config import get_settings

    engine = create_async_engine(get_settings().database_migration_url)
    try:
        async with engine.begin() as connection:
            await connection.execute(text("SELECT ensure_event_partitions(1, 4)"))
    finally:
        await engine.dispose()


async def beat_alive() -> None:
    await get_redis().set("worker_heartbeat:beat", utcnow().isoformat(), ex=180)


async def snapshot_posture(org_id: uuid.UUID) -> None:
    from app.modules.intelligence_hub.posture import store_snapshot

    await store_snapshot(org_id)


async def run_sweep(name: str) -> Any:
    from app.modules.api_guardian.service import scheduled_scans
    from app.modules.integrations.aws import sweep as aws_sweep
    from app.modules.intelligence_hub.correlator import correlate_org
    from app.modules.leakwatch.service import sweep as leak_sweep
    from app.modules.notifications.delivery import escalate, send_digests
    from app.modules.reports.service import run_schedules

    per_org: dict[str, Callable[[uuid.UUID], Awaitable[Any]]] = {
        "correlate": correlate_org, "leakwatch": leak_sweep, "escalate": escalate, "digests": send_digests, "reports": run_schedules,
        "stale_jobs": close_stale_jobs, "retention": purge_tenant, "posture": snapshot_posture, "api_scans": scheduled_scans, "aws": aws_sweep,
    }  # fmt: skip
    if name in per_org:
        return await for_each_org(per_org[name])
    if name == "partitions":
        return await maintain_partitions()
    if name == "drift":
        from app.modules.admin.drift_job import run_drift

        return await run_drift()
    if name == "heartbeat":
        return await beat_alive()
    raise KeyError(name)
