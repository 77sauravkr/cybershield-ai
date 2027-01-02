"""Corporate payments need two people and a second factor. These rules watch the steps and say when that did not happen.

A shared office address alone proves little, because whole teams sit behind one. It only adds weight to something else."""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.redis import get_redis
from app.db.models import Asset, TransactionMetadata, WorkflowAuditEvent
from app.db.session import db_session
from app.ml.rules_hybrid import RuleHit, rules_score, severity_for
from app.modules.fraudsense.state import flag
from app.modules.intelligence_hub.alerts import after_alerts, publish_live, raise_alert

MADE, APPROVED, OTP_OK, OTP_SKIPPED, BULK, LIMIT = STEPS = (
    "maker_created", "checker_approved", "otp_challenge_passed", "otp_challenge_bypassed", "beneficiary_bulk_added", "limit_modified",
)  # fmt: skip
OPTIONAL = ("account_ref", "device_fingerprint_hash", "source_ip", "amount", "currency", "item_count")
NAMESPACE = uuid.UUID("2b0f6f0e-3c6d-4a55-9c6f-51f6f5a5c7d2")
OTP_WINDOW = timedelta(minutes=30)
CHANGE_WINDOW = timedelta(hours=24)
DORMANT = timedelta(days=45)
BULK_BENEFICIARIES, BULK_PAYOUTS, BIG = 20, 10, 500_000
HOLD_FROM = 80  # from this score on, the payment itself is held when the bank asks about it
TITLES = {
    "BS_MC_SAME_PERSON": "One person made and approved payment {}", "BS_MC_SAME_DEVICE": "Payment {} was made and approved on one device",
    "BS_MC_OTP_BYPASSED": "The one-time code was skipped for payment {}", "BS_MC_NO_OTP": "Payment {} was approved without a one-time code",
    "BS_MC_DORMANT_PAYOUT": "Large payout {} from a long-silent account", "BS_MC_CHANGE_BEFORE_PAYOUT": "Payment {} followed a fresh change of limits or beneficiaries",
    "BS_MC_BULK_BENEFICIARIES": "Many beneficiaries added at once ({})",
}  # fmt: skip


async def _reports_codes(db: AsyncSession, org: uuid.UUID, at: datetime) -> bool:
    """Only a bank that tells us about passed codes can be told that one is missing."""
    key = f"bs:mc:otp:{org}"
    known = await get_redis().get(key)
    if known is None:
        w = WorkflowAuditEvent
        known = "1" if (await db.execute(select(w.id).where(w.step_type == OTP_OK, w.is_synthetic.is_(False), w.occurred_at > at - timedelta(days=30)).limit(1))).first() else "0"
        await get_redis().set(key, known, ex=300)
    return known == "1"


async def _last_activity(db: AsyncSession, account: str, before: datetime, tx_ref: str) -> datetime | None:
    w, t = WorkflowAuditEvent, TransactionMetadata
    one = (await db.execute(select(func.max(w.occurred_at)).where(w.account_ref == account, w.occurred_at < before, w.tx_ref != tx_ref))).scalar()
    two = (await db.execute(select(func.max(t.occurred_at)).where(t.account_pseudonym == account, t.occurred_at < before))).scalar()
    return max((x for x in (one, two) if x), default=None)


async def evaluate(db: AsyncSession, org: uuid.UUID, e: dict[str, Any]) -> list[RuleHit]:
    """Rules for one step. Everything the bank sent earlier for this payment or account is already stored."""
    w, at, hits = WorkflowAuditEvent, e["occurred_at"], []
    if e["step_type"] == OTP_SKIPPED:
        return [RuleHit("BS_MC_OTP_BYPASSED", 92, f"{e['actor_ref']} went on without the one-time code")]
    if e["step_type"] == BULK and (e["item_count"] or 0) >= BULK_BENEFICIARIES:
        return [RuleHit("BS_MC_BULK_BENEFICIARIES", 60, f"{e['item_count']} beneficiaries were added in one step")]
    if e["step_type"] != APPROVED:
        return []
    steps = (await db.execute(select(w).where(w.tx_ref == e["tx_ref"], w.occurred_at <= at, w.occurred_at > at - timedelta(days=30), w.id != e["id"]).order_by(w.occurred_at.desc()).limit(50))).scalars().all()  # fmt: skip
    made = next((s for s in steps if s.step_type == MADE), None)
    same_address = False
    if made:
        if made.actor_ref == e["actor_ref"]:
            hits.append(RuleHit("BS_MC_SAME_PERSON", 95, f"{e['actor_ref']} made this payment and also approved it"))
        elif made.device_fingerprint_hash and made.device_fingerprint_hash == e["device_fingerprint_hash"]:
            hits.append(RuleHit("BS_MC_SAME_DEVICE", 90, f"{made.actor_ref} and {e['actor_ref']} used the same device"))
        same_address = bool(made.source_ip and e["source_ip"] and str(made.source_ip).split("/")[0] == e["source_ip"])
    skipped = any(s.step_type == OTP_SKIPPED and at - s.occurred_at <= OTP_WINDOW for s in steps)
    passed = any(s.step_type == OTP_OK and s.actor_ref == e["actor_ref"] and at - s.occurred_at <= OTP_WINDOW for s in steps)  # fmt: skip
    if skipped:
        hits.append(RuleHit("BS_MC_OTP_BYPASSED", 92, "The one-time code was skipped shortly before the approval"))
    elif not passed and await _reports_codes(db, org, at):
        hits.append(RuleHit("BS_MC_NO_OTP", 80, f"No one-time code from {e['actor_ref']} in the 30 minutes before the approval"))  # fmt: skip
    account = e["account_ref"] or (made.account_ref if made else None)
    amount, count = e["amount"] or (made.amount if made else None) or 0, e["item_count"] or (made.item_count if made else None) or 0
    if account:
        change = (await db.execute(select(w).where(w.account_ref == account, w.step_type.in_([BULK, LIMIT]), w.occurred_at <= at, w.occurred_at > at - CHANGE_WINDOW).order_by(w.occurred_at.desc()).limit(1))).scalar_one_or_none()  # fmt: skip
        if change and (change.step_type == LIMIT or (change.item_count or 0) >= BULK_BENEFICIARIES):
            what = "the payment limit was changed" if change.step_type == LIMIT else f"{change.item_count} beneficiaries were added"
            hits.append(RuleHit("BS_MC_CHANGE_BEFORE_PAYOUT", 68, f"Less than a day earlier {what} on this account"))
        if amount >= BIG or count >= BULK_PAYOUTS:
            last = await _last_activity(db, account, made.occurred_at if made else at, e["tx_ref"])
            if last and at - last >= DORMANT:
                hits.append(RuleHit("BS_MC_DORMANT_PAYOUT", 86, f"First activity on this account after {(at - last).days} silent days"))  # fmt: skip
    if same_address and hits:
        hits.append(RuleHit("BS_MC_SAME_ADDRESS", 30, "Both steps came from the same network address"))
    return hits


async def process_workflow(org_id: uuid.UUID, bodies: list[dict[str, Any]]) -> int:
    raised, live, handled = [], [], 0
    events = []
    for body in bodies:
        e, received = {**dict.fromkeys(OPTIONAL), **body["event"]}, datetime.fromisoformat(body["received_at"])
        e["occurred_at"] = min(datetime.fromisoformat(e["occurred_at"]).astimezone(UTC), received)
        e["id"] = uuid.uuid5(NAMESPACE, f"{org_id}:{e['external_event_id']}")
        events.append(e)
    async with db_session(org_id=org_id) as db:
        names = {e["asset_name"] for e in events if e.get("asset_name")}
        assets = dict((await db.execute(select(Asset.name, Asset.id).where(Asset.name.in_(names), Asset.archived_at.is_(None)))).tuples().all()) if names else {}  # fmt: skip
        # A maker's and checker's step can share a batch and a timestamp; the order of the steps decides then.
        for e in sorted(events, key=lambda x: (x["occurred_at"], STEPS.index(x["step_type"]) == 1)):
            stored = await db.execute(insert(WorkflowAuditEvent).values(id=e["id"], organization_id=org_id, **{k: e.get(k) for k in ("tx_ref", "step_type", "actor_ref", "account_ref", "device_fingerprint_hash", "source_ip", "amount", "currency", "item_count", "occurred_at")}, is_synthetic=bool(e.get("is_synthetic"))).on_conflict_do_nothing().returning(WorkflowAuditEvent.id))  # fmt: skip
            if stored.first() is None:
                continue
            handled += 1
            if e["step_type"] == OTP_OK and not e.get("is_synthetic"):  # made-up steps must not change what we expect of the bank
                await get_redis().set(f"bs:mc:otp:{org_id}", "1", ex=300)
            hits = await evaluate(db, org_id, e)
            if not hits:
                continue
            score = min(99.0, rules_score(hits))
            top = max(hits, key=lambda h: h.score)
            await db.execute(WorkflowAuditEvent.__table__.update().where(WorkflowAuditEvent.id == e["id"]).values(findings=[{"code": h.code, "reason": h.reason} for h in hits]))  # fmt: skip
            if score >= HOLD_FROM:
                await flag(org_id, e["tx_ref"], None, top.reason)
            raised.append(await raise_alert(
                db, org_id, engine="bankshield", rule=top.code, target=f"{e['actor_ref']}|{e['tx_ref']}", title=TITLES[top.code].format(e["tx_ref"]), description="; ".join(h.reason for h in hits) + ".",
                score=score, confidence=min(0.95, 0.7 + 0.08 * len(hits)), at=e["occurred_at"], evidence=[str(e["id"])], synthetic=bool(e.get("is_synthetic")), asset_id=assets.get(e.get("asset_name") or ""),
                explanation={"rule_hits": [{"code": h.code, "score": h.score, "reason": h.reason} for h in hits], "actor_ref": e["actor_ref"], "identifier": e.get("account_ref"), "source_ip": e.get("source_ip"), "tx_ref": e["tx_ref"]},
            ))  # fmt: skip
            live.append({"id": str(e["id"]), "source_engine": "bankshield", "event_category": "corporate_approval", "event_type": e["step_type"], "severity": severity_for(score), "actor_ref": e["actor_ref"], "source_ip": e.get("source_ip"), "occurred_at": e["occurred_at"], "risk_score": score, "is_synthetic": bool(e.get("is_synthetic")), "normalized_attributes": {"tx_ref": e["tx_ref"]}})  # fmt: skip
    for item in live:
        await publish_live(org_id, "security_event", item)
    await after_alerts(org_id, [r for r in raised if r])
    return handled


