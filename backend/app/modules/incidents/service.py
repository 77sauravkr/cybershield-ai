import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import Integer, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import audit
from app.core.context import utcnow
from app.db.models import Asset, Incident
from app.db.session import db_session

NEXT = {
    "open": {"triaging"}, "triaging": {"investigating", "closed"}, "investigating": {"contained", "closed"},
    "contained": {"resolved"}, "resolved": {"closed"}, "closed": {"investigating"},
}  # fmt: skip
DISPOSITIONS = ("true_positive_contained", "false_positive", "benign_activity", "duplicate")
TRIAGE_SLA_MINUTES = {"P1": 15, "P2": 60, "P3": 240, "P4": 1440}


def priority_of(severity: str, criticality: str | None) -> str:
    """Severity sets the lane; a crown-jewel asset moves it up one, a low-value asset moves it down one."""
    rank = {"critical": 1, "high": 2, "medium": 3, "low": 4}[severity]
    rank += {"critical": -1, "low": 1}.get(criticality or "medium", 0)
    return f"P{min(4, max(1, rank))}"


async def next_number(db: AsyncSession, org_id: uuid.UUID) -> str:
    year = utcnow().year
    await db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:k, 11))"), {"k": f"incident_no:{org_id}"})
    last = (await db.execute(select(func.max(func.split_part(Incident.incident_number, "-", 3).cast(Integer))).where(Incident.incident_number.like(f"INC-{year}-%")))).scalar_one()  # fmt: skip
    return f"INC-{year}-{(last or 0) + 1:04d}"


async def create_incident(db: AsyncSession, org_id: uuid.UUID, *, title: str, summary: str, severity: str, asset: Asset | None = None, confidence: float | None = None, rule: str | None = None, entity: str | None = None, synthetic: bool = False, created_by: uuid.UUID | None = None, actor: dict[str, Any] | None = None) -> Incident:  # fmt: skip
    incident = Incident(
        id=uuid.uuid4(), organization_id=org_id, incident_number=await next_number(db, org_id), title=title[:255], summary=summary, severity=severity,
        priority=priority_of(severity, asset.criticality if asset else None), correlation_confidence=confidence, correlation_rule=rule, primary_entity=(entity or None) and entity[:255],
        asset_id=asset.id if asset else None, created_by=created_by, is_synthetic=synthetic, status="open", version=1,
    )  # fmt: skip
    db.add(incident)
    await db.flush()
    await audit(db, "incident.created", "incident", incident.id, **(actor or {"org_id": org_id, "actor_type": "system"}), details={"number": incident.incident_number, "severity": severity, "rule": rule})  # fmt: skip
    return incident


async def announce(org_id: uuid.UUID, incident_id: uuid.UUID, state: str) -> None:
    """After commit: brief, live push and notifications. A failed brief never blocks the case."""
    from app.modules.intelligence_hub.alerts import publish_live
    from app.modules.intelligence_hub.posture import forget
    from app.modules.notifications.service import DEFAULT_ROLES, notify_roles
    from app.workers.dispatch import enqueue

    async with db_session(org_id=org_id) as db:
        incident = await db.get(Incident, incident_id)
    await enqueue("generate_brief", org_id=str(org_id), incident_id=str(incident_id))
    await forget(org_id)
    await publish_live(org_id, "incident", {"id": str(incident_id), "incident_number": incident.incident_number, "title": incident.title, "severity": incident.severity, "priority": incident.priority, "status": incident.status, "state": state})  # fmt: skip
    from app.core.redis import get_redis

    if incident.is_synthetic and await get_redis().exists(f"seeding:{org_id}"):
        return
    words = {"created": "New case", "updated": "New evidence on", "reopened": "Reopened"}
    await notify_roles(org_id, DEFAULT_ROLES + (["fraud_analyst"] if "transfer" in incident.title else []), severity=incident.severity, source_type="incident", source_id=incident_id, title=f"{words[state]} {incident.incident_number}: {incident.title}", deep_link=f"/incidents/{incident_id}", dedup_key=f"incident:{incident_id}:{state}")  # fmt: skip
    if incident.severity == "critical" and state != "updated":
        await enqueue("deliver_webhooks", org_id=str(org_id), event_type="incident", object_id=str(incident_id))


def view(i: Incident, names: dict[Any, str] | None = None) -> dict[str, Any]:
    names = names or {}
    due = i.created_at + timedelta(minutes=TRIAGE_SLA_MINUTES[i.priority])
    regulated = i.severity == "critical" and i.status != "closed"
    return {
        "id": str(i.id), "incident_number": i.incident_number, "title": i.title, "summary": i.summary, "severity": i.severity, "priority": i.priority, "status": i.status,
        "correlation_confidence": i.correlation_confidence, "correlation_rule": i.correlation_rule, "primary_entity": i.primary_entity, "asset_id": str(i.asset_id) if i.asset_id else None,
        "assigned_to": str(i.assigned_to) if i.assigned_to else None, "assignee_name": names.get(i.assigned_to), "created_by": str(i.created_by) if i.created_by else None, "version": i.version,
        "closing_disposition": i.closing_disposition, "resolution_summary": i.resolution_summary, "acknowledged_at": i.acknowledged_at, "contained_at": i.contained_at, "resolved_at": i.resolved_at, "closed_at": i.closed_at,
        "escalated_at": i.escalated_at, "created_at": i.created_at, "updated_at": i.updated_at, "is_synthetic": i.is_synthetic,
        "sla": {"triage_due_at": due, "breached": (i.acknowledged_at or utcnow()) > due},
        "regulatory": {"assessment_due_at": i.created_at + timedelta(hours=6), "note": "CERT-In asks for reportable incidents within 6 hours of noticing them. Your legal team decides if this one is reportable."} if regulated else None,
        "allowed_next": sorted(NEXT[i.status]),
    }  # fmt: skip
