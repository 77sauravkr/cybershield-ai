"""Organisation risk posture: one score, one card per engine, trends. Cached for 45 seconds."""

import json
import logging
import math
import uuid
from collections.abc import Awaitable, Callable
from datetime import timedelta
from typing import Any

from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.context import utcnow
from app.core.redis import get_redis
from app.db.models import Asset, ExposedAsset, Incident, RiskScore, ThreatAlert, TransactionMetadata, Vulnerability
from app.db.session import db_session
from app.ml.rules_hybrid import severity_for

log = logging.getLogger("cybershield.posture")
ENGINES = ("bankshield", "leakwatch", "api_guardian", "fraudsense", "securebank_auditor")
WINDOWS = {"24h": 1, "7d": 7, "30d": 30, "90d": 90}
ACTIVE = ("open", "acknowledged", "escalated")


async def forget(org_id: Any) -> None:
    redis = get_redis()
    async for key in redis.scan_iter(f"posture:{org_id}:*", count=200):
        await redis.delete(key)


def combine(worst: float, count: int) -> float:
    """The worst open item leads; more items add a little, never enough to outrank a worse one by themselves."""
    return min(100.0, worst + 3 * math.log2(1 + max(0, count - 1))) if count else 0.0


async def engine_card(db: AsyncSession, engine: str, since: Any, real_only: bool, environment: str | None) -> dict[str, Any]:  # fmt: skip
    a = ThreatAlert
    where = [a.source_engine == engine, a.last_seen_at >= since]
    if real_only:
        where.append(a.is_synthetic.is_(False))
    if environment:
        where.append(a.asset_id.in_(select(Asset.id).where(Asset.environment == environment)))
    active = a.status.in_(ACTIVE)
    total, open_count, critical, high, worst, newest = (await db.execute(select(func.count(), func.count().filter(active), func.count().filter(active, a.severity == "critical"), func.count().filter(active, a.severity == "high"), func.max(case((active, a.risk_score))), func.max(a.last_seen_at)).where(*where))).one()  # fmt: skip
    metric = {"label": "Alerts in this period", "value": total}
    if engine == "leakwatch":
        n = (await db.execute(select(func.count()).select_from(ExposedAsset).where(ExposedAsset.remediation_status == "open", *([ExposedAsset.is_synthetic.is_(False)] if real_only else [])))).scalar_one()  # fmt: skip
        metric = {"label": "Open exposures", "value": n}
    elif engine in ("api_guardian", "securebank_auditor"):
        n = (await db.execute(select(func.count()).select_from(Vulnerability).where(Vulnerability.source_engine == engine, Vulnerability.status.in_(["open", "in_progress"]), *([Vulnerability.is_synthetic.is_(False)] if real_only else [])))).scalar_one()  # fmt: skip
        metric = {"label": "Open findings", "value": n}
    elif engine == "fraudsense":
        n = (await db.execute(select(func.count()).select_from(TransactionMetadata).where(TransactionMetadata.risk_score >= 70, TransactionMetadata.analyst_disposition.is_(None), *([TransactionMetadata.is_synthetic.is_(False)] if real_only else [])))).scalar_one()  # fmt: skip
        metric = {"label": "Transfers to review", "value": n}
    return {"engine": engine, "status": "ok", "score": round(combine(float(worst or 0), open_count), 1), "open_alerts": open_count, "critical": critical, "high": high, "last_signal_at": newest, "metric": metric}  # fmt: skip


async def compute(org_id: uuid.UUID, window: str, real_only: bool, environment: str | None) -> dict[str, Any]:
    now = utcnow()
    since = now - timedelta(days=WINDOWS[window])

    async def safely(name: str, work: Callable[[AsyncSession], Awaitable[Any]], fallback: Any) -> Any:
        """Each widget has its own session, so one failure leaves the rest of the page intact."""
        try:
            async with db_session(org_id=org_id) as db:
                return await work(db)
        except Exception:
            log.exception("posture_part_failed", extra={"fields": {"part": name}})
            return fallback

    cards = [await safely(e, lambda db, e=e: engine_card(db, e, since, real_only, environment), {"engine": e, "status": "unavailable", "score": None}) for e in ENGINES]  # fmt: skip
    synthetic_filter = [Incident.is_synthetic.is_(False)] if real_only else []

    async def incidents(db: AsyncSession) -> dict[str, Any]:
        i = Incident
        rows = (await db.execute(select(i.priority, func.count()).where(i.status.not_in(["resolved", "closed"]), *synthetic_filter).group_by(i.priority))).all()  # fmt: skip
        closed = (await db.execute(select(func.avg(func.extract("epoch", i.resolved_at - i.created_at)), func.avg(func.extract("epoch", i.acknowledged_at - i.created_at))).where(i.created_at >= since, *synthetic_filter))).one()  # fmt: skip
        return {"open_by_priority": {p: n for p, n in rows}, "mean_hours_to_resolve": round(float(closed[0]) / 3600, 1) if closed[0] else None, "mean_minutes_to_acknowledge": round(float(closed[1]) / 60, 1) if closed[1] else None}  # fmt: skip

    async def trend(db: AsyncSession) -> list[dict[str, Any]]:
        unit = "hour" if window == "24h" else "day"
        real = [ThreatAlert.is_synthetic.is_(False)] if real_only else []
        t = func.date_trunc(unit, ThreatAlert.first_seen_at)
        alerts = (await db.execute(select(t, ThreatAlert.severity, func.count()).where(ThreatAlert.first_seen_at >= since, *real).group_by(t, ThreatAlert.severity))).all()  # fmt: skip
        c = func.date_trunc(unit, Incident.created_at)
        cases = dict((await db.execute(select(c, func.count()).where(Incident.created_at >= since, *synthetic_filter).group_by(c))).all())  # fmt: skip
        step, points = timedelta(hours=1) if unit == "hour" else timedelta(days=1), {}
        at = since.replace(minute=0, second=0, microsecond=0) if unit == "hour" else since.replace(hour=0, minute=0, second=0, microsecond=0)  # fmt: skip
        while at <= now:  # quiet hours show as zero instead of disappearing
            points[at] = {"time": at, "critical": 0, "high": 0, "medium": 0, "low": 0, "incidents": cases.get(at, 0)}
            at += step
        for at, severity, count in alerts:
            if at in points and severity in points[at]:
                points[at][severity] = count
        return list(points.values())

    async def leaders(db: AsyncSession) -> list[dict[str, Any]]:
        from app.modules.assets.router import SCALE, postures

        rows = (await db.execute(select(Asset).where(Asset.archived_at.is_(None), *([Asset.is_synthetic.is_(False)] if real_only else []), *([Asset.environment == environment] if environment else [])).limit(2000))).scalars().all()  # fmt: skip
        scores = await postures(db, [a.id for a in rows])
        ranked = sorted(rows, key=lambda a: -scores[a.id]["risk_score"] * SCALE[a.criticality])[:5]
        return [{"id": str(a.id), "name": a.name, "asset_type": a.asset_type, "criticality": a.criticality, "exposure": a.exposure, **scores[a.id], "risk_score": round(scores[a.id]["risk_score"] * SCALE[a.criticality], 1)} for a in ranked if scores[a.id]["risk_score"]]  # fmt: skip

    async def past(db: AsyncSession) -> list[dict[str, Any]]:
        rows = (await db.execute(select(RiskScore.calculated_at, RiskScore.score).where(RiskScore.entity_type == "organization", RiskScore.calculated_at >= now - timedelta(days=90)).order_by(RiskScore.calculated_at))).all()  # fmt: skip
        daily = {at.date(): {"date": at.date().isoformat(), "score": score} for at, score in rows}
        return list(daily.values())

    case_view = await safely("incidents", incidents, {"open_by_priority": {}, "status": "unavailable"})
    engine_scores = [c["score"] for c in cards if c["score"] is not None]
    lift = {"P1": 8, "P2": 4}
    pressure = min(15, sum(lift.get(p, 1) * n for p, n in case_view["open_by_priority"].items()))
    overall = round(min(100.0, 0.55 * max(engine_scores, default=0) + 0.30 * (sum(engine_scores) / max(len(engine_scores), 1)) + pressure), 1)  # fmt: skip
    history = await safely("history", past, [])

    def delta(days: int) -> float | None:
        target = (now - timedelta(days=days)).date().isoformat()
        earlier = [h for h in history if h["date"] <= target]
        return round(overall - earlier[-1]["score"], 1) if earlier else None

    return {
        "window": window, "enterprise_risk_score": overall, "risk_level": severity_for(overall), "delta_7d": delta(7), "delta_30d": delta(30), "engines": cards, "incidents": case_view,
        "trend": await safely("trend", trend, []), "high_risk_assets": await safely("assets", leaders, []), "score_history": history, "generated_at": now,
    }  # fmt: skip


async def posture(org_id: uuid.UUID, window: str, real_only: bool, environment: str | None) -> dict[str, Any]:
    key = f"posture:{org_id}:{window}:{int(real_only)}:{environment or 'all'}"
    if cached := await get_redis().get(key):
        return json.loads(cached)
    data = await compute(org_id, window, real_only, environment)
    await get_redis().set(key, json.dumps(data, default=str), ex=45)
    return data


async def store_snapshot(org_id: uuid.UUID) -> None:
    data = await compute(org_id, "30d", False, None)
    async with db_session(org_id=org_id) as db:
        db.add(RiskScore(organization_id=org_id, entity_type="organization", entity_ref=str(org_id), engine_scope="enterprise", score=data["enterprise_risk_score"], risk_level=data["risk_level"], contributing_factors=[{"engine": c["engine"], "score": c["score"]} for c in data["engines"]], calculated_at=utcnow()))  # fmt: skip
