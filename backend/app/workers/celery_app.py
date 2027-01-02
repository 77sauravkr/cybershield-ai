"""Background jobs. `celery -A app.workers.celery_app worker -Q scans,correlator,reports,notifications,ml` plus `beat`."""

import asyncio
import logging
import ssl
from typing import Any

from celery import Celery
from celery.schedules import crontab
from celery.signals import setup_logging as celery_setup_logging
from celery.signals import worker_process_init

from app.core.config import get_settings
from app.core.context import correlation_id, log_org_id
from app.core.logging import setup_logging
from app.core.redis import is_outage
from app.workers.dispatch import QUEUES, run_handler

log = logging.getLogger("cybershield.worker")
settings = get_settings()
celery = Celery("cybershield", broker=settings.redis_url)
celery.conf.update(
    task_ignore_result=True, task_acks_late=True, task_reject_on_worker_lost=True, worker_prefetch_multiplier=1, task_serializer="json",
    accept_content=["json"], broker_connection_retry_on_startup=True, timezone="UTC", task_default_queue="correlator", task_time_limit=900, task_soft_time_limit=840,
    worker_max_tasks_per_child=200, broker_transport_options={"visibility_timeout": 7200},
)  # fmt: skip
if settings.redis_url.startswith("rediss://"):  # ElastiCache in-transit encryption; Celery asks for the check to be named
    celery.conf.broker_use_ssl = {"ssl_cert_reqs": ssl.CERT_REQUIRED}
SWEEPS = {
    "heartbeat": (60.0, "notifications"), "escalate": (60.0, "notifications"), "correlate": (300.0, "correlator"), "stale_jobs": (300.0, "correlator"),
    "aws": (300.0, "scans"), "own_feeds": (300.0, "scans"), "mules": (900.0, "correlator"), "lookalikes": (crontab(minute="25"), "scans"),
    "leakwatch": (crontab(minute="10"), "scans"), "api_scans": (crontab(minute="40", hour="2"), "scans"), "reports": (crontab(minute="*/15"), "reports"),
    "digests": (crontab(minute="30", hour="3"), "notifications"), "posture": (crontab(minute="5"), "correlator"), "drift": (crontab(minute="15", hour="1"), "ml"),
    "retention": (crontab(minute="45", hour="20"), "correlator"), "partitions": (crontab(minute="0", hour="19"), "correlator"),
}  # fmt: skip
celery.conf.beat_schedule = {
    **{f"sweep-{name}": {"task": "cybershield.sweep", "schedule": when, "args": [name], "options": {"queue": queue}} for name, (when, queue) in SWEEPS.items()},
    "feeds": {"task": "cybershield.run", "schedule": crontab(minute="20", hour="*/6"), "args": ["sync_feeds", {"which": "all"}, "scheduled-feeds"], "options": {"queue": "scans"}},
}  # fmt: skip


@celery_setup_logging.connect
def _logging(**_: Any) -> None:
    setup_logging("worker", settings.log_level)


_loop: asyncio.AbstractEventLoop | None = None


@worker_process_init.connect
def _fresh_loop(**_: Any) -> None:
    """Forked children must not share sockets with the parent, so each one starts with its own loop."""
    global _loop
    _loop = None


def _run(work: Any) -> Any:
    global _loop
    if _loop is None:
        _loop = asyncio.new_event_loop()
    return _loop.run_until_complete(work)


@celery.task(name="cybershield.run", bind=True, max_retries=3)
def run_job(self: Any, name: str, kwargs: dict[str, Any], correlation: str) -> None:
    correlation_id.set(correlation)
    log_org_id.set(str(kwargs.get("org_id", "")))
    if name not in QUEUES:
        raise ValueError("Unknown job")
    try:
        _run(run_handler(name, kwargs))
    except Exception as exc:
        if is_outage(exc):
            raise self.retry(exc=exc, countdown=15 * 2**self.request.retries) from exc
        raise
    log.info("job_done", extra={"fields": {"job": name}})


@celery.task(name="cybershield.sweep")
def sweep(name: str) -> None:
    from app.workers.sweeps import run_sweep

    correlation_id.set(f"sweep-{name}")
    _run(run_sweep(name))
