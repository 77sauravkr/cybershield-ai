"""Scheduled work that visits every organisation. One tenant's failure never stops the others."""

import logging
import time
import uuid
from collections.abc import Awaitable, Callable
from datetime import timedelta
from typing import Any

from sqlalchemy import select, text, update

from app.core.config import get_settings
from app.core.context import log_org_id, utcnow
from app.core.event_bus import DLQ, EVENTS, PAYMENTS, TRANSACTIONS, get_bus
from app.core.redis import get_redis
from app.db.models import Organization, ScanJob, SoarAction
from app.db.session import db_session
from app.workers.dispatch import QUEUES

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
            "DELETE FROM payment_decisions WHERE decided_at < :c AND organization_id = app_current_org_id()",
            "DELETE FROM workflow_audit_events WHERE occurred_at < :c AND organization_id = app_current_org_id()",
            "DELETE FROM mule_clusters WHERE last_seen_at < :c AND organization_id = app_current_org_id()",
            "DELETE FROM risk_scores WHERE calculated_at < :c AND organization_id = app_current_org_id()",
            "DELETE FROM model_predictions WHERE created_at < :c AND organization_id = app_current_org_id()",
            "DELETE FROM notifications WHERE created_at < :c AND organization_id = app_current_org_id()",
        ):
            await db.execute(text(sql), {"c": cutoff})


async def maintain_partitions() -> None:
    """Create next months' event partitions. The database function runs with its owner's rights, so the application needs none."""
    async with db_session(platform=True) as db:
        await db.execute(text("SELECT ensure_event_partitions(1, 4)"))


async def beat_alive() -> None:
    """Marks the scheduler as alive and logs queue lengths. CloudWatch turns the `_aws` part into metrics that scale the workers."""
    redis = get_redis()
    await redis.set("worker_heartbeat:beat", utcnow().isoformat(), ex=180)
    depth: dict[str, Any] = {f"queue_{name}": int(await redis.llen(name)) for name in sorted(set(QUEUES.values()))}  # type: ignore[misc]
    if get_settings().event_bus_backend == "redis_streams":
        depth |= {"stream_lag": sum([await get_bus().lag(s, "ingest") for s in (EVENTS, TRANSACTIONS, PAYMENTS)]), "dead_letters": int(await redis.xlen(DLQ))}
    if get_settings().is_prod:
        definition = {"Namespace": "Cybershield", "Dimensions": [["Environment"]], "Metrics": [{"Name": n, "Unit": "Count"} for n in depth]}
        depth |= {"Environment": get_settings().app_env, "_aws": {"Timestamp": int(time.time() * 1000), "CloudWatchMetrics": [definition]}}
    log.info("queue_depth", extra={"fields": depth})


async def snapshot_posture(org_id: uuid.UUID) -> None:
    from app.modules.intelligence_hub.posture import store_snapshot

    await store_snapshot(org_id)


async def run_sweep(name: str) -> Any:
    from app.modules.api_guardian.service import scheduled_scans
    from app.modules.fraudsense.mules import sweep as mule_sweep
    from app.modules.integrations.aws import sweep as aws_sweep
    from app.modules.intelligence_hub.correlator import correlate_org
    from app.modules.intelligence_hub.stix import sweep as feed_sweep
    from app.modules.leakwatch.lookalikes import sweep as lookalike_sweep
    from app.modules.leakwatch.service import sweep as leak_sweep
    from app.modules.notifications.delivery import escalate, send_digests
    from app.modules.reports.service import run_schedules

    per_org: dict[str, Callable[[uuid.UUID], Awaitable[Any]]] = {
        "correlate": correlate_org, "leakwatch": leak_sweep, "escalate": escalate, "digests": send_digests, "reports": run_schedules,
        "stale_jobs": close_stale_jobs, "retention": purge_tenant, "posture": snapshot_posture, "api_scans": scheduled_scans, "aws": aws_sweep,
        "mules": mule_sweep, "own_feeds": feed_sweep, "lookalikes": lookalike_sweep,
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
