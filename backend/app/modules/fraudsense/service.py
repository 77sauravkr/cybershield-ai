"""Transaction scoring. The output is an anomaly score for a person to review, never a fraud verdict."""

import statistics
import uuid
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import case, func, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.context import utcnow
from app.core.metrics import EVENTS_PROCESSED, ML_LATENCY, PIPELINE_LATENCY
from app.core.redis import get_redis
from app.db.models import Asset, ModelPrediction, RiskScore, SecurityEvent, TransactionMetadata
from app.db.session import db_session
from app.ml.feature_extractor import LABELS, fraud_features, near_threshold
from app.ml.inference import explain
from app.ml.registry import serving
from app.ml.rules_hybrid import RuleHit, context_score, hybrid_score, severity_for
from app.modules.fraudsense import state
from app.modules.fraudsense.rules import evaluate_rules
from app.modules.intelligence_hub.alerts import after_alerts, publish_live, raise_alert

REVIEW, ELEVATED, NORMAL = "high_risk_anomaly_requires_review", "elevated_monitoring", "normal"
NAMESPACE = uuid.UUID("a1c7a1f4-11c5-4a59-8f2f-0d7c2f0f7a11")
AMOUNT_RULES = {"FS_AMOUNT_ZSCORE", "FS_NEW_BENEFICIARY_HIGH_RATIO", "FS_PEER_OUTLIER"}


async def auth_risk(org: uuid.UUID, account: str, at: datetime) -> float:
    found = await get_redis().zrangebyscore(f"auth_risk:{org}:{account}", at.timestamp() - 6 * 3600, at.timestamp())
    return max((float(m.split(":")[0]) for m in found), default=0.0)


async def peer_median(db: AsyncSession, org: uuid.UUID, channel: str) -> float | None:
    """Typical amount for this channel across the organisation, used while an account has little history."""
    key = f"fs_peer:{org}:{channel}"
    cached = await get_redis().get(key)
    if cached is not None:
        return float(cached) or None
    row = (await db.execute(text("SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY amount) m, count(*) n FROM (SELECT amount FROM transactions_metadata WHERE channel = :c AND occurred_at > now() - interval '30 days' ORDER BY occurred_at DESC LIMIT 5000) t"), {"c": channel})).one()  # fmt: skip
    value = float(row.m) if row.n >= 50 else 0.0
    await get_redis().set(key, str(value), ex=600)
    return value or None


async def _histories(db: AsyncSession, accounts: set[str], newest: datetime) -> dict[str, list[tuple[datetime, float, str]]]:  # fmt: skip
    history: dict[str, list[tuple[datetime, float, str]]] = defaultdict(list)
    rows = await db.execute(select(TransactionMetadata.account_pseudonym, TransactionMetadata.occurred_at, TransactionMetadata.amount, TransactionMetadata.channel).where(TransactionMetadata.account_pseudonym.in_(accounts), TransactionMetadata.occurred_at > newest - timedelta(days=90)).order_by(TransactionMetadata.occurred_at))  # fmt: skip
    for account, at, amount, channel in rows:
        history[account].append((at, float(amount), channel))
    return history


async def _payers(db: AsyncSession, beneficiaries: set[str], oldest: datetime) -> dict[str, list[tuple[datetime, str]]]:
    payers: dict[str, list[tuple[datetime, str]]] = defaultdict(list)
    if beneficiaries:
        rows = await db.execute(select(TransactionMetadata.beneficiary_pseudonym, TransactionMetadata.occurred_at, TransactionMetadata.account_pseudonym).where(TransactionMetadata.beneficiary_pseudonym.in_(beneficiaries), TransactionMetadata.occurred_at > oldest - timedelta(days=1)))  # fmt: skip
        for beneficiary, at, account in rows:
            payers[beneficiary].append((at, account))
    return payers


async def _inflow_2h(db: AsyncSession, account: str, at: datetime) -> float:
    total = await db.execute(select(func.coalesce(func.sum(TransactionMetadata.amount), 0)).where(TransactionMetadata.beneficiary_pseudonym == account, TransactionMetadata.occurred_at.between(at - timedelta(hours=2), at)))  # fmt: skip
    return float(total.scalar_one())


async def _cleared_pair(db: AsyncSession, tx: dict[str, Any]) -> bool:
    """An analyst already explained this account -> beneficiary route in the last 30 days."""
    if not tx.get("beneficiary_pseudonym"):
        return False
    row = await db.execute(select(TransactionMetadata.id).where(TransactionMetadata.account_pseudonym == tx["account_pseudonym"], TransactionMetadata.beneficiary_pseudonym == tx["beneficiary_pseudonym"], TransactionMetadata.analyst_disposition.in_(["false_positive", "legitimate_exception"]), TransactionMetadata.occurred_at > tx["at"] - timedelta(days=30)).limit(1))  # fmt: skip
    return row.first() is not None


def extra_rules(f: dict[str, float], signals: dict[str, float]) -> list[RuleHit]:
    """Signals that the model was not trained on."""
    hits = []
    if signals["tx_count_5m"] >= 5:  # from ten on, one every 30 seconds, this is a drain and a person should look
        hits.append(RuleHit("FS_VELOCITY_5M", 70, f"{int(signals['tx_count_5m'])} transactions within 5 minutes", floor=70 if signals["tx_count_5m"] >= 10 else 60))  # fmt: skip
    if signals["peer_ratio"] >= 10 and signals["history"] < 5:
        hits.append(RuleHit("FS_PEER_OUTLIER", 70, f"New account sent {signals['peer_ratio']:.0f} times the usual amount for this channel"))  # fmt: skip
    if signals["pass_through"] >= 0.8:
        hits.append(RuleHit("FS_PASS_THROUGH", 75, f"{signals['pass_through']:.0%} of money received in the last 2 hours is leaving again", floor=70))  # fmt: skip
    return hits


async def process_transactions(org_id: uuid.UUID, bodies: list[dict[str, Any]]) -> int:
    items = []
    for body in bodies:
        tx = dict(body["event"])
        received = datetime.fromisoformat(body["received_at"])
        tx["at"] = min(datetime.fromisoformat(tx["occurred_at"]), received + timedelta(minutes=5))
        items.append(tx)
    items.sort(key=lambda t: t["at"])
    raised, live, stored, handled = [], [], [], 0
    async with db_session(org_id=org_id) as db:
        history = await _histories(db, {t["account_pseudonym"] for t in items}, items[0]["at"])
        payers = await _payers(db, {t["beneficiary_pseudonym"] for t in items if t.get("beneficiary_pseudonym")}, items[0]["at"])  # fmt: skip
        names = {t["asset_name"] for t in items if t.get("asset_name")}
        assets = {a.name: a for a in (await db.execute(select(Asset).where(Asset.name.in_(names), Asset.archived_at.is_(None)))).scalars()} if names else {}  # fmt: skip
        models = await serving("fraudsense")
        for tx in items:
            account, beneficiary, at, amount = tx["account_pseudonym"], tx.get("beneficiary_pseudonym"), tx["at"], float(tx["amount"])  # fmt: skip
            tx_id = uuid.uuid5(NAMESPACE, f"{org_id}:{tx['external_tx_ref']}")
            asset = assets.get(tx.get("asset_name") or "")
            created = await db.execute(insert(TransactionMetadata).values(
                id=tx_id, organization_id=org_id, asset_id=asset.id if asset else None, external_tx_ref=tx["external_tx_ref"], account_pseudonym=account, beneficiary_pseudonym=beneficiary,
                amount=amount, currency=tx["currency"], channel=tx["channel"], merchant_category=tx.get("merchant_category"), geo_country=tx.get("geo_country"),
                beneficiary_age_hours=tx.get("beneficiary_age_hours"), occurred_at=at, is_synthetic=bool(tx.get("is_synthetic")),
            ).on_conflict_do_nothing().returning(TransactionMetadata.id))  # fmt: skip
            if created.first() is None:
                continue
            handled += 1
            stored.append({"account": account, "beneficiary": beneficiary, "amount": amount, "channel": tx["channel"], "ref": tx["external_tx_ref"], "at": at})
            earlier = [h for h in history[account] if h[0] <= at]
            fan_in = 0
            if beneficiary:
                payers[beneficiary].append((at, account))
                fan_in = len({a for t, a in payers[beneficiary] if at - timedelta(days=1) < t <= at})
            features = fraud_features(amount, tx["channel"], tx.get("beneficiary_age_hours"), at, earlier, fan_in, await auth_risk(org_id, account, at))  # fmt: skip
            peers = await peer_median(db, org_id, tx["channel"])
            inflow = await _inflow_2h(db, account, at)
            signals = {
                "tx_count_5m": 1.0 + sum(h[0] > at - timedelta(minutes=5) for h in earlier), "history": float(len(earlier)),
                "peer_ratio": amount / peers if peers else 0.0, "pass_through": min(amount / inflow, 1.0) if inflow >= 10_000 and amount <= inflow * 1.05 else 0.0,
            }  # fmt: skip
            hits = evaluate_rules(features) + extra_rules(features, signals)
            prediction = models.champion.predict(features) if models.champion else None
            score, detail = hybrid_score(hits, prediction.anomaly if prediction else None, context_score(asset.criticality if asset else None))  # fmt: skip
            suppressed = score >= 70 and hits and {h.code for h in hits} <= AMOUNT_RULES and await _cleared_pair(db, tx)
            if suppressed:
                score = 65.0
            detail["top_features"] = explain(prediction, features, detail["components"]["ml"]) + [
                {"feature": h.code, "label": h.reason, "value": None, "contribution": round(0.45 * h.score * (1 if h is max(hits, key=lambda x: x.score) else 0.25), 1)}
                for h in sorted(hits, key=lambda h: -h.score)
            ]  # fmt: skip
            detail["top_features"] = sorted(detail["top_features"], key=lambda t: -t["contribution"])[:6]
            detail |= {"model_version": f"{prediction.model_name}-{prediction.version}" if prediction else None, "signals": {k: round(v, 3) for k, v in signals.items()}, "analyst_feedback_applied": bool(suppressed)}  # fmt: skip
            status = REVIEW if score >= 70 else ELEVATED if score >= 40 else NORMAL
            await db.execute(TransactionMetadata.__table__.update().where(TransactionMetadata.id == tx_id).values(risk_score=score, anomaly_status=status, scoring_mode=detail["scoring_mode"], features_json={"features": {k: round(v, 4) for k, v in features.items()}, "explanation": detail}))  # fmt: skip
            keep = score >= 60 or tx_id.int % 20 == 0
            if prediction:
                ML_LATENCY.labels("fraudsense").observe(prediction.inference_ms / 1000)
                if keep:
                    for model_id, p, stage in [(models.champion_id, prediction, "production"), *((i, m.predict(features), "shadow") for i, m in models.shadows)]:  # fmt: skip
                        db.add(ModelPrediction(organization_id=org_id, model_version_id=model_id, engine="fraudsense", subject_type="transaction", subject_id=tx_id, raw_anomaly_score=p.raw, normalized_risk_score=round(p.anomaly * 100, 2), explanation_json={"features": features, "stage": stage}, inference_ms=round(p.inference_ms)))  # fmt: skip
            if score >= 40:
                db.add(RiskScore(organization_id=org_id, entity_type="actor", entity_ref=account, engine_scope="fraudsense", score=score, risk_level=severity_for(score), contributing_factors=detail["rule_hits"], calculated_at=at))  # fmt: skip
                await db.execute(insert(SecurityEvent).values(id=tx_id, occurred_at=at, organization_id=org_id, asset_id=asset.id if asset else None, source_engine="fraudsense", event_category="financial_transaction", event_type="transaction_anomaly", severity=severity_for(score), actor_ref=account, geo_country=tx.get("geo_country"), normalized_attributes={"external_tx_ref": tx["external_tx_ref"], "amount": amount, "currency": tx["currency"], "channel": tx["channel"], "beneficiary_pseudonym": beneficiary, "risk_score": score}, is_synthetic=bool(tx.get("is_synthetic"))).on_conflict_do_nothing())  # fmt: skip
            if score >= 70:
                top = max(hits, key=lambda h: h.score) if hits else None
                alert = await raise_alert(
                    db, org_id, engine="fraudsense", rule=top.code if top else "FS_ML_ANOMALY", target=f"{account}|{beneficiary or ''}", title=f"Unusual transfer of {tx['currency']} {amount:,.0f} from {account}",
                    description="; ".join(h.reason for h in hits) + "." if hits else "The model rates this transfer as unlike the account's usual behaviour.", score=score, confidence=0.5 + 0.12 * min(len(hits), 3),
                    severity="critical" if score >= 85 else "high", explanation={**detail, "transaction_id": str(tx_id), "actor_ref": account}, at=at, asset_id=asset.id if asset else None, evidence=[str(tx_id)], synthetic=bool(tx.get("is_synthetic")),
                )  # fmt: skip
                if alert:
                    raised.append(alert)
                live.append({"id": str(tx_id), "source_engine": "fraudsense", "event_category": "financial_transaction", "event_type": "transaction_anomaly", "severity": severity_for(score), "actor_ref": account, "occurred_at": at, "risk_score": score, "is_synthetic": bool(tx.get("is_synthetic")), "normalized_attributes": {"amount": amount, "currency": tx["currency"], "channel": tx["channel"]}})  # fmt: skip
            history[account].append((at, amount, tx["channel"]))
    await state.remember(org_id, stored)
    EVENTS_PROCESSED.labels("fraudsense").inc(handled)
    for body in bodies:
        PIPELINE_LATENCY.observe(max(0.0, (utcnow() - datetime.fromisoformat(body["received_at"])).total_seconds()))
    for item in live:
        await publish_live(org_id, "security_event", item)
    merged = {a.id: (a, new) for a, new in raised}
    for a, new in raised:
        merged[a.id] = (a, new or merged[a.id][1])
    await after_alerts(org_id, list(merged.values()))
    return handled


async def analyse(db: AsyncSession, account: str | None, hours: int) -> dict[str, Any]:
    """On-demand cohort view: patterns that only show across many transactions."""
    since = utcnow() - timedelta(hours=hours)
    t = TransactionMetadata
    base = select(t).where(t.occurred_at >= since)
    if account:
        base = base.where((t.account_pseudonym == account) | (t.beneficiary_pseudonym == account))
    rows = (await db.execute(base.order_by(t.occurred_at.desc()).limit(20_000))).scalars().all()
    fan_in: dict[str, set[str]] = defaultdict(set)
    received: dict[str, float] = defaultdict(float)
    by_account: dict[str, list[TransactionMetadata]] = defaultdict(list)
    for r in rows:
        by_account[r.account_pseudonym].append(r)
        if r.beneficiary_pseudonym:
            fan_in[r.beneficiary_pseudonym].add(r.account_pseudonym)
            received[r.beneficiary_pseudonym] += float(r.amount)
    findings: list[dict[str, Any]] = []
    for who, senders in fan_in.items():
        if len(senders) >= 5:
            findings.append({"pattern": "beneficiary_fan_in", "entity": who, "detail": f"{len(senders)} accounts paid this beneficiary", "risk": min(95, 60 + 3 * len(senders))})  # fmt: skip
    for who, sent in by_account.items():
        near = [r for r in sent if near_threshold(float(r.amount))]
        if len(near) >= 3:
            findings.append({"pattern": "structuring", "entity": who, "detail": f"{len(near)} transfers just under a reporting limit", "risk": min(95, 65 + 4 * len(near))})  # fmt: skip
        out = sum(float(r.amount) for r in sent)
        if received.get(who, 0) >= 10_000 and out >= 0.8 * received[who]:
            findings.append({"pattern": "rapid_pass_through", "entity": who, "detail": f"Received {received[who]:,.0f} and sent on {out:,.0f}", "risk": 78})  # fmt: skip
        if len(sent) >= 20:
            findings.append({"pattern": "high_velocity", "entity": who, "detail": f"{len(sent)} transactions in {hours} hours", "risk": 65})  # fmt: skip
    amounts = [float(r.amount) for r in rows]
    flagged = [r for r in rows if r.anomaly_status == REVIEW]
    return {
        "window_hours": hours, "account_pseudonym": account, "transactions": len(rows), "accounts": len(by_account), "flagged": len(flagged),
        "median_amount": round(statistics.median(amounts), 2) if amounts else 0, "max_amount": max(amounts, default=0),
        "patterns": sorted(findings, key=lambda f: -f["risk"])[:50],
        "disclaimer": "Patterns are signals for review. They do not confirm fraud.", "labels": LABELS,
    }  # fmt: skip


async def summary(db: AsyncSession, days: int) -> dict[str, Any]:
    t, since = TransactionMetadata, utcnow() - timedelta(days=days)
    bucket = func.width_bucket(t.risk_score, 0, 100.01, 10)
    spread = dict((await db.execute(select(bucket, func.count()).where(t.occurred_at >= since, t.risk_score.is_not(None)).group_by(bucket))).all())  # fmt: skip
    day = func.date_trunc("day", t.occurred_at)
    volume = (await db.execute(select(day, func.count(), func.count().filter(t.anomaly_status == REVIEW)).where(t.occurred_at >= since).group_by(day).order_by(day))).all()  # fmt: skip
    reviewed = dict((await db.execute(select(t.analyst_disposition, func.count()).where(t.analyst_disposition.is_not(None), t.occurred_at >= since).group_by(t.analyst_disposition))).all())  # fmt: skip
    waiting = (await db.execute(select(func.count(), func.sum(case((t.risk_score >= 85, 1), else_=0))).where(t.anomaly_status == REVIEW, t.analyst_disposition.is_(None)))).one()  # fmt: skip
    done = sum(reviewed.values())
    return {
        "distribution": [{"from": i * 10, "to": (i + 1) * 10, "count": spread.get(i + 1, 0)} for i in range(10)],
        "volume": [{"day": d, "total": n, "flagged": f} for d, n, f in volume], "dispositions": reviewed, "waiting_review": waiting[0], "waiting_critical": int(waiting[1] or 0),
        "reviewed_precision": round(reviewed.get("confirmed_fraud_by_analyst", 0) / done, 3) if done else None,
    }  # fmt: skip
