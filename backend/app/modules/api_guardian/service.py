import json
import uuid
from datetime import timedelta
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select, update

from app.core.audit import audit
from app.core.context import utcnow
from app.core.redis import get_redis
from app.core.security import decrypt_secret, encrypt_secret
from app.core.ssrf_guard import SsrfBlocked
from app.db.models import ApiEndpoint, Asset, ScanJob
from app.db.session import db_session
from app.modules.api_guardian.checks import Target, run_checks
from app.modules.findings.service import Finding, finish_job, guarded_job, progress, start_job, store_findings
from app.modules.intelligence_hub.alerts import after_alerts

ENGINE = "api_guardian"
TOKEN_TTL = 2 * 3600


async def keep_tokens(scan_id: uuid.UUID, tokens: dict[str, str]) -> None:
    """Test credentials live only in Redis, encrypted, and disappear when the scan ends."""
    if tokens:
        blob = encrypt_secret(json.dumps(tokens), f"scan_tokens:{scan_id}")
        await get_redis().set(f"scan_tokens:{scan_id}", blob.hex(), ex=TOKEN_TTL)


async def take_tokens(scan_id: Any) -> dict[str, str]:
    raw = await get_redis().getdel(f"scan_tokens:{scan_id}")
    return json.loads(decrypt_secret(bytes.fromhex(raw), f"scan_tokens:{scan_id}")) if raw else {}


async def scan_endpoints(db: Any, job: ScanJob) -> list[ApiEndpoint]:
    base = job.config_json["base_url"]
    return list((await db.execute(select(ApiEndpoint).where(ApiEndpoint.asset_id == job.asset_id, ApiEndpoint.base_url == base).order_by(ApiEndpoint.path_pattern).limit(500))).scalars())  # fmt: skip


async def save_results(org: uuid.UUID, job: ScanJob, findings: list[Finding], complete: bool, requests: int) -> None:
    async with db_session(org_id=org) as db:
        asset = await db.get(Asset, job.asset_id)
        raised = await store_findings(db, job, asset, findings, complete=complete and job.config_json["scan_profile"] == "full_owasp_authorised", scope=("api",))  # fmt: skip
        await db.execute(update(ApiEndpoint).where(ApiEndpoint.asset_id == job.asset_id, ApiEndpoint.base_url == job.config_json["base_url"]).values(last_scanned_at=utcnow()))  # fmt: skip
    note = None if complete else "The target returned 10 errors in a row, so the scan stopped early to protect it."
    await finish_job(str(org), str(job.id), "completed" if complete else "partial_failed", findings=len(findings), error=note, config_json={**job.config_json, "requests_sent": requests})  # fmt: skip
    await after_alerts(org, raised)


async def run_api_scan(org_id: str, scan_id: str) -> None:
    job = await start_job(org_id, scan_id)
    if job is None:
        return
    async with guarded_job(org_id, scan_id):
        org = uuid.UUID(org_id)
        from app.modules.assets.domains import verified_parent

        async with db_session(org_id=org) as db:
            endpoints = await scan_endpoints(db, job)
            still_owned = await verified_parent(db, urlsplit(job.config_json["base_url"]).hostname or "")
        if still_owned is None:  # ownership can lapse between queueing and running
            await finish_job(org_id, scan_id, "failed", error="The domain is no longer verified.")
            return
        target = Target(job.config_json["base_url"], endpoints, job.config_json["rate_limit_rps"], job.config_json["scan_profile"], await take_tokens(scan_id), job.config_json.get("test_object_ids", {}))  # fmt: skip

        async def report(percent: int) -> None:
            await progress(org_id, scan_id, ENGINE, percent)

        try:
            findings, complete, sent = await run_checks(target, report)
        except SsrfBlocked as exc:
            async with db_session(org_id=org) as db:
                await audit(db, "security.ssrf_blocked", "scan_job", scan_id, org_id=org, actor_id=job.authorized_by, details={"target": job.target_summary, "stage": "execution"})  # fmt: skip
            await finish_job(org_id, scan_id, "failed", error=f"SSRF_TARGET_BLOCKED: {exc}")
            return
        except ConnectionError as exc:
            await finish_job(org_id, scan_id, "failed", error=str(exc))
            return
        await save_results(org, job, findings, complete, sent)


async def scheduled_scans(org: uuid.UUID) -> int:
    """Weekly passive header check of internet-facing APIs whose owner switched monitoring on."""
    from app.db.models import Organization
    from app.modules.assets.domains import verified_parent
    from app.workers.dispatch import enqueue

    async with db_session(org_id=org) as db:
        organisation = await db.get(Organization, org)
        if not (organisation.settings_json or {}).get("scheduled_api_scans"):
            return 0
        stmt = select(ApiEndpoint.asset_id, ApiEndpoint.base_url).where(ApiEndpoint.is_internet_facing, (ApiEndpoint.last_scanned_at.is_(None)) | (ApiEndpoint.last_scanned_at < utcnow() - timedelta(days=7))).distinct()  # fmt: skip
        jobs = []
        for asset_id, base in (await db.execute(stmt.limit(20))).all():
            if await verified_parent(db, urlsplit(base).hostname or ""):
                job = ScanJob(id=uuid.uuid4(), organization_id=org, asset_id=asset_id, engine=ENGINE, job_type="passive_headers", target_summary=base[:255], config_json={"base_url": base, "scan_profile": "passive_headers", "rate_limit_rps": 1, "scheduled": True})  # fmt: skip
                db.add(job)
                jobs.append(str(job.id))
    for job_id in jobs:
        await enqueue("run_api_scan", org_id=str(org), scan_id=job_id)
    return len(jobs)
