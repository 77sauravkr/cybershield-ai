"""One path for every engine to raise an alert: suppression, deduplication, storage, live push and notification."""

import json
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import case, func, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.context import utcnow
from app.core.metrics import ALERTS_RAISED
from app.core.redis import get_redis
from app.core.security import sha256_hex
from app.db.models import SuppressionRule, ThreatAlert
from app.ml.rules_hybrid import severity_for

DEDUP_WINDOW_S = 900
RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def alert_view(a: ThreatAlert) -> dict[str, Any]:
    return {
        "id": str(a.id), "source_engine": a.source_engine, "rule_code": a.rule_code, "title": a.title,
        "description": a.description, "severity": a.severity, "risk_score": a.risk_score, "confidence": a.confidence,
        "status": a.status, "occurrence_count": a.occurrence_count, "entity_ref": a.entity_ref,
        "asset_id": str(a.asset_id) if a.asset_id else None, "incident_id": str(a.incident_id) if a.incident_id else None,
        "evidence_event_ids": a.evidence_event_ids, "explanation": a.explanation_json, "first_seen_at": a.first_seen_at,
        "last_seen_at": a.last_seen_at, "is_synthetic": a.is_synthetic,
    }  # fmt: skip


async def publish_live(org_id: Any, kind: str, payload: dict[str, Any]) -> None:
    await get_redis().publish(f"org:{org_id}:live_stream", json.dumps({"type": kind, "payload": payload}, default=str))


async def _dedup_anchor(org_id: Any, rule: str, target: str, at: datetime, window: int) -> str:
    """A burst keeps one identity until it has been quiet for `window` seconds, even across clock boundaries."""
    key = f"alert_active:{org_id}:{rule}:{sha256_hex(target)[:32]}"
    anchor = await get_redis().set(key, at.isoformat(), nx=True, get=True, ex=window)
    if anchor:
        await get_redis().expire(key, window)
    return str(anchor or at.isoformat())


async def raise_alert(
    db: AsyncSession, org_id: uuid.UUID, *, engine: str, rule: str, target: str, title: str, description: str,
    score: float, confidence: float, explanation: dict[str, Any], at: datetime, asset_id: uuid.UUID | None = None,
    evidence: list[str] | None = None, occurrences: int | None = None, severity: str | None = None,
    synthetic: bool = False, window: int = DEDUP_WINDOW_S,
) -> tuple[ThreatAlert, bool] | None:  # fmt: skip
    """Insert a new alert or fold into the active one. Returns (alert, is_new), or None when suppressed.

    `occurrences` sets an absolute count (a rolling-window total); otherwise each call adds one.
    """
    suppressed = await db.execute(
        select(SuppressionRule.id).where(
            SuppressionRule.rule_code == rule, SuppressionRule.expires_at > utcnow(),
            or_(SuppressionRule.entity_ref.is_(None), SuppressionRule.entity_ref == target),
        ).limit(1)
    )  # fmt: skip
    if suppressed.first():
        return None
    anchor = await _dedup_anchor(org_id, rule, target, at, window)
    dedup = sha256_hex(f"{org_id}|{rule}|{target}|{anchor}")
    severity = severity or severity_for(score)
    alert_id = uuid.uuid4()
    row = insert(ThreatAlert).values(
        id=alert_id, organization_id=org_id, asset_id=asset_id, source_engine=engine, rule_code=rule, dedup_key=dedup,
        entity_ref=target[:255], title=title[:255], description=description, severity=severity, risk_score=score,
        confidence=round(confidence, 3), occurrence_count=occurrences or 1, evidence_event_ids=(evidence or [])[:50],
        explanation_json=explanation, first_seen_at=at, last_seen_at=at, is_synthetic=synthetic, status="open",
    )  # fmt: skip
    new, old = row.excluded, ThreatAlert
    worse = new.risk_score > old.risk_score
    row = row.on_conflict_do_update(
        index_elements=["organization_id", "dedup_key"],
        set_={
            "occurrence_count": func.greatest(old.occurrence_count, occurrences) if occurrences else old.occurrence_count + 1,
            "last_seen_at": func.greatest(old.last_seen_at, new.last_seen_at),
            "risk_score": func.greatest(old.risk_score, new.risk_score),
            "severity": case((worse, new.severity), else_=old.severity),
            "title": case((worse, new.title), else_=old.title),
            "description": case((worse, new.description), else_=old.description),
            "explanation_json": case((worse, new.explanation_json), else_=old.explanation_json),
            "evidence_event_ids": case((func.jsonb_array_length(old.evidence_event_ids) < 50, old.evidence_event_ids.op("||")(new.evidence_event_ids)), else_=old.evidence_event_ids),
        },
    )  # fmt: skip
    stored = (await db.execute(row.returning(ThreatAlert), execution_options={"populate_existing": True})).scalar_one()
    is_new = stored.id == alert_id
    if is_new:
        ALERTS_RAISED.labels(engine, stored.severity).inc()
    return stored, is_new


async def after_alerts(org_id: uuid.UUID, raised: list[tuple[ThreatAlert, bool]]) -> None:
    """Call after commit: push to browsers, notify people and trigger correlation."""
    from app.modules.notifications.service import notify_alert
    from app.workers.dispatch import enqueue

    for alert, is_new in raised:
        await publish_live(org_id, "threat_alert", {**alert_view(alert), "is_new": is_new})
        if is_new and RANK[alert.severity] >= RANK["medium"]:
            await notify_alert(org_id, alert)
    if any(is_new and RANK[a.severity] >= RANK["medium"] for a, is_new in raised):
        # At most one sweep per tenant every 5 seconds; the 5-minute schedule catches anything that arrives in between.
        if await get_redis().set(f"correlate_debounce:{org_id}", "1", nx=True, ex=5):
            await enqueue("correlate", countdown=2, org_id=str(org_id))
