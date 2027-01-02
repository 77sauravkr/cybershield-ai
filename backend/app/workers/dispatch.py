"""One way to start background work. With TASKS_EAGER the job runs inline, which tests and small demos use."""

import importlib
from typing import Any

from app.core.config import get_settings
from app.core.context import current_correlation_id

QUEUES = {
    "run_api_scan": "scans", "run_audit_job": "scans", "run_leakwatch": "scans", "run_lookalikes": "scans", "sync_feeds": "scans",
    "correlate": "correlator", "generate_brief": "correlator", "render_report": "reports",
    "deliver_notification": "notifications", "deliver_webhooks": "notifications", "seed_sandbox": "ml",
}  # fmt: skip
HANDLERS = {
    "run_api_scan": "app.modules.api_guardian.service", "run_audit_job": "app.modules.securebank_auditor.service",
    "run_leakwatch": "app.modules.leakwatch.service", "run_lookalikes": "app.modules.leakwatch.lookalikes", "sync_feeds": "app.modules.securebank_auditor.feeds",
    "correlate": "app.modules.intelligence_hub.correlator", "generate_brief": "app.modules.intelligence_hub.brief",
    "render_report": "app.modules.reports.service", "deliver_notification": "app.modules.notifications.delivery",
    "deliver_webhooks": "app.modules.notifications.delivery", "seed_sandbox": "app.db.seed_synthetic",
}  # fmt: skip


async def run_handler(name: str, kwargs: dict[str, Any]) -> Any:
    return await getattr(importlib.import_module(HANDLERS[name]), name)(**kwargs)


async def enqueue(name: str, *, countdown: float = 0, **kwargs: Any) -> None:
    """Call only after the rows the job needs are committed."""
    if get_settings().tasks_eager:
        if countdown <= 0:
            await run_handler(name, kwargs)
        return
    import asyncio

    from app.workers.celery_app import celery

    await asyncio.to_thread(
        celery.send_task, "cybershield.run", args=[name, kwargs, current_correlation_id()], queue=QUEUES[name],
        countdown=countdown or None,
    )  # fmt: skip
