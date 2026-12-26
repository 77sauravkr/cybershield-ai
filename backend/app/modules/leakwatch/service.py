import json
import logging
import re
import uuid
from datetime import date, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from app.core.context import utcnow
from app.core.redis import get_redis
from app.core.security import decrypt_secret, sha256_hex
from app.db.models import Asset, Domain, ExposedAsset, Integration, Role, User, UserRole
from app.db.session import db_session
from app.ml.rules_hybrid import severity_for
from app.modules.findings.service import finish_job, guarded_job, progress, start_job
from app.modules.intelligence_hub.alerts import after_alerts, raise_alert
from app.modules.leakwatch.adapters import FeedError, get_adapter

log = logging.getLogger("cybershield.leakwatch")
PRIVILEGED = re.compile(r"(^|[._-])(admin|root|devops|sre|dba|ciso|cto|ceo|cfo|security|infra|sysadmin|it-admin|treasury)([._-]|$)", re.I)  # fmt: skip
SECRET_CLASSES = ("password", "credential", "auth_token", "security_question", "private_key", "session")


def exposure_score(classes: tuple[str, ...] | list[str], breach_date: date | None, privileged: bool) -> float:
    base = 65 if any(s in c for c in classes for s in SECRET_CLASSES) else 35
    recent = breach_date is not None and (utcnow().date() - breach_date).days < 90
    return float(min(100, base + (15 if recent else 0) + (20 if privileged else 0)))


async def _privileged_emails(db: Any, org_id: uuid.UUID) -> set[str]:
    rows = await db.execute(select(User.email).join(UserRole, UserRole.user_id == User.id).join(Role, Role.id == UserRole.role_id).where(UserRole.organization_id == org_id, Role.name.in_(["org_owner", "org_admin", "security_lead"])))  # fmt: skip
    mapped = await db.execute(select(Asset.name).where(Asset.asset_type == "identity_group", Asset.criticality.in_(["critical", "high"]), Asset.archived_at.is_(None)))  # fmt: skip
    return {e.lower() for e in rows.scalars()} | {n.lower() for n in mapped.scalars()}


async def run_leakwatch(org_id: str, domain_id: str, scan_id: str) -> None:
    job = await start_job(org_id, scan_id)
    if job is None:
        return
    async with guarded_job(org_id, scan_id):
        org = uuid.UUID(org_id)
        async with db_session(org_id=org) as db:
            domain = await db.get(Domain, uuid.UUID(domain_id))
            sink = (await db.execute(select(Integration).where(Integration.provider_name == "hibp", Integration.status == "active").limit(1))).scalar_one_or_none()  # fmt: skip
            key = json.loads(decrypt_secret(sink.encrypted_credentials, f"integrations:{sink.id}")).get("api_key") if sink and sink.encrypted_credentials else None  # fmt: skip
        if domain is None or domain.verification_status != "verified":
            await finish_job(org_id, scan_id, "failed", error="The domain is not verified.")
            return
        adapter = get_adapter(domain.is_synthetic, key)
        if adapter is None:
            await _mark(org, domain.id, "No breach feed is connected. Add a provider key under Integrations.")
            await finish_job(org_id, scan_id, "failed", error="No breach feed is connected.")
            return
        await progress(org_id, scan_id, "leakwatch", 30)
        try:
            records = await adapter.fetch_domain_exposures(domain.domain_name)
        except FeedError as exc:
            attempt = job.config_json.get("attempt", 0)
            await _mark(org, domain.id, str(exc))
            await finish_job(org_id, scan_id, "failed", error=str(exc))
            if attempt < 3:
                await _retry(org, domain, attempt + 1, exc.retry_after or 60 * 4**attempt)
            return
        raised, fresh = [], 0
        async with db_session(org_id=org) as db:
            privileged = await _privileged_emails(db, org)
            for item in records:
                is_priv = item.identifier in privileged or bool(PRIVILEGED.search(item.identifier.split("@")[0]))
                score = exposure_score(item.data_classes, item.breach_date, is_priv)
                secret = any(s in c for c in item.data_classes for s in SECRET_CLASSES)
                severity = severity_for(score)
                new_id = uuid.uuid4()
                stmt = insert(ExposedAsset).values(
                    id=new_id, organization_id=org, domain_id=domain.id, asset_id=domain.asset_id, exposed_identifier=item.identifier, identifier_hash=sha256_hex(item.identifier),
                    breach_name=item.breach_name, breach_date=item.breach_date, source_provider=item.provider, exposed_data_classes=list(item.data_classes),
                    severity=severity, exposure_score=score, detected_at=utcnow(), is_synthetic=item.synthetic,
                ).on_conflict_do_nothing().returning(ExposedAsset.id)  # fmt: skip
                if (await db.execute(stmt)).first() is None:
                    continue
                fresh += 1
                # Every new exposure notifies: High when privileged or password-class, Medium otherwise.
                level = severity if severity == "critical" else "high" if is_priv or secret else "medium"
                alert = await raise_alert(
                    db, org, engine="leakwatch", rule="LW_CREDENTIAL_EXPOSURE" if secret else "LW_IDENTITY_EXPOSURE", target=f"{item.identifier}|{item.breach_name}",
                    title=f"{item.identifier} appeared in {item.breach_name}", description=f"Exposed data: {', '.join(item.data_classes) or 'unknown'}. No secret values were collected.",
                    score=score, confidence=0.85, severity=level, at=utcnow(), asset_id=domain.asset_id, evidence=[str(new_id)], synthetic=item.synthetic,
                    explanation={"identifier": item.identifier, "breach_name": item.breach_name, "privileged_account": is_priv, "data_classes": list(item.data_classes), "domain_name": domain.domain_name},
                )  # fmt: skip
                if alert:
                    raised.append(alert)
            current = await db.get(Domain, domain.id)
            current.last_checked_at, current.last_check_error = utcnow(), None
        await finish_job(org_id, scan_id, "completed", findings=fresh)
        await after_alerts(org, raised)


async def _mark(org: uuid.UUID, domain_id: uuid.UUID, error: str) -> None:
    async with db_session(org_id=org) as db:
        domain = await db.get(Domain, domain_id)
        domain.last_check_error = error[:255]


async def _retry(org: uuid.UUID, domain: Domain, attempt: int, delay: float) -> None:
    from app.workers.dispatch import enqueue

    job_id = await queue_scan(org, domain, None, attempt)
    await enqueue("run_leakwatch", countdown=min(delay, 3600), org_id=str(org), domain_id=str(domain.id), scan_id=job_id)  # fmt: skip


async def queue_scan(org: uuid.UUID, domain: Domain, user_id: uuid.UUID | None, attempt: int = 0) -> str:
    from app.db.models import ScanJob

    async with db_session(org_id=org) as db:
        job = ScanJob(id=uuid.uuid4(), organization_id=org, asset_id=domain.asset_id, engine="leakwatch", job_type="breach_lookup", target_summary=domain.domain_name, authorized_by=user_id, config_json={"attempt": attempt})  # fmt: skip
        db.add(job)
    return str(job.id)


async def sweep(org: uuid.UUID) -> int:
    """Scheduled run: every verified, monitored domain whose interval has passed."""
    from app.workers.dispatch import enqueue

    async with db_session(org_id=org) as db:
        rows = (await db.execute(select(Domain).where(Domain.verification_status == "verified", Domain.monitoring_enabled))).scalars().all()  # fmt: skip
    due = [d for d in rows if d.last_checked_at is None or d.last_checked_at + timedelta(hours=d.scan_frequency_hours) <= utcnow()]  # fmt: skip
    for domain in due:
        if await get_redis().set(f"lw_sweep:{domain.id}", "1", nx=True, ex=3600):
            await enqueue("run_leakwatch", org_id=str(org), domain_id=str(domain.id), scan_id=await queue_scan(org, domain, None))  # fmt: skip
    return len(due)
