"""Vendor limits, and the two-person switch that cuts a vendor off."""

import uuid
from datetime import date, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import audit
from app.core.context import utcnow
from app.db.models import Integration, SoarAction, VendorPartner
from app.db.session import db_session
from app.modules.intelligence_hub.alerts import after_alerts, raise_alert
from app.modules.vendors.runtime import LIMIT_MINUTES, lift_limit, set_limit

TIER_POINTS = {"critical": 40, "high": 30, "medium": 15, "low": 5}


def risk_of(v: VendorPartner) -> tuple[int, list[str]]:
    """A short list of plain facts, not a model."""
    points, why, today = TIER_POINTS[v.risk_tier], [f"{v.risk_tier.title()} tier"], date.today()
    for missing, text, n in (
        (v.vapt_valid_until is None, "No security test on record", 20), (v.vapt_valid_until is not None and v.vapt_valid_until < today, "Security test has expired", 20),
        (v.sla_attested_at is None, "No compliance statement on record", 10), (v.sla_attested_at is not None and v.sla_attested_at < today - timedelta(days=365), "Compliance statement is over a year old", 10),
        (v.hourly_payout_cap is None, "No payout limit", 15), (v.linked_key_id is None and v.status == "active", "Not linked to a key, so its use cannot be measured", 10),
        (is_limited(v), "Payments are paused right now", 20), (v.status == "suspended", "Cut off", 30),
    ):  # fmt: skip
        if missing:
            points, why = points + n, [*why, text]
    return min(100, points), why


def is_limited(v: VendorPartner) -> bool:
    return bool(v.limited_until and v.limited_until > utcnow())


def view(v: VendorPartner) -> dict[str, Any]:
    score, why = risk_of(v)
    return {
        "id": str(v.id), "name": v.name, "slug": v.slug, "risk_tier": v.risk_tier, "risk_score": score, "risk_factors": why, "linked_key_id": str(v.linked_key_id) if v.linked_key_id else None,
        "linked_asset_ids": v.linked_asset_ids, "linked_endpoint_ids": v.linked_endpoint_ids, "hourly_payout_cap": v.hourly_payout_cap, "hourly_api_cap": v.hourly_api_cap,
        "active_from_hour": v.active_from_hour, "active_to_hour": v.active_to_hour, "sla_attested_at": v.sla_attested_at, "vapt_valid_until": v.vapt_valid_until,
        "status": v.status, "limited": is_limited(v), "limited_until": v.limited_until if is_limited(v) else None, "limit_reason": v.limit_reason if is_limited(v) else None, "suspended_at": v.suspended_at, "created_at": v.created_at,
    }  # fmt: skip


def snapshot(v: VendorPartner, tz: str) -> dict[str, Any]:
    """What a request made with the vendor's key needs to know."""
    return {
        "id": str(v.id), "name": v.name, "payout_cap": v.hourly_payout_cap, "api_cap": v.hourly_api_cap, "from_hour": v.active_from_hour, "to_hour": v.active_to_hour, "tz": tz,
        "limited_until": v.limited_until.isoformat() if v.limited_until else None, "limit_reason": v.limit_reason,
    }  # fmt: skip


async def forget_key(db: AsyncSession, key_id: uuid.UUID | None) -> None:
    from app.core.deps import invalidate_policy

    key = await db.get(Integration, key_id) if key_id else None
    if key:
        await invalidate_policy(key_hash=key.key_hash)


async def limit(db: AsyncSession, v: VendorPartner, reason: str) -> datetime:
    v.limited_until, v.limit_reason = utcnow() + timedelta(minutes=LIMIT_MINUTES), reason[:255]
    await set_limit(v.id, v.limit_reason, v.limited_until)
    return v.limited_until


async def lift(db: AsyncSession, v: VendorPartner) -> None:
    v.limited_until = v.limit_reason = None
    await lift_limit(v.id)
    await forget_key(db, v.linked_key_id)


async def suspend(db: AsyncSession, action: SoarAction) -> dict[str, Any]:
    """Step one of the switch, inside our own system: it works even if the bank's gateway cannot be reached."""
    v = await db.get(VendorPartner, uuid.UUID(action.target_ref), with_for_update=True)
    key = await db.get(Integration, v.linked_key_id, with_for_update=True) if v.linked_key_id else None
    if key is not None:
        key.status = "revoked"
    v.status, v.suspended_at = "suspended", utcnow()
    await audit(db, "vendor.suspended", "vendor", v.id, org_id=action.organization_id, actor_id=action.decided_by, details={"action_id": str(action.id), "requested_by": str(action.requested_by), "key_prefix": key.key_prefix if key else None})  # fmt: skip
    return {"vendor": v.name, "key_revoked": key.key_prefix if key else None, "key_hash": key.key_hash if key else None}


async def on_signal(org: uuid.UUID, event: dict[str, Any]) -> None:
    at = datetime.fromisoformat(event["at"])
    async with db_session(org_id=org) as db:
        v = await db.get(VendorPartner, uuid.UUID(event["vendor_id"]))
        if v is None:
            return
        if event["limited"]:
            v.limited_until, v.limit_reason = at + timedelta(minutes=LIMIT_MINUTES), event["reason"][:255]
            await audit(db, "vendor.limited", "vendor", v.id, org_id=org, actor_type="system", details={"rule": event["rule"], "until": v.limited_until})  # fmt: skip
        note = f" Its payments are held for review for {LIMIT_MINUTES} minutes." if event["limited"] else ""
        asset = uuid.UUID(v.linked_asset_ids[0]) if v.linked_asset_ids else None
        engine = "fraudsense" if event["rule"] in ("VG_PAYOUT_CAP", "VG_OFF_HOURS") else "api_guardian"
        raised = await raise_alert(db, org, engine=engine, rule=event["rule"], target=f"vendor:{v.slug}", title=f"Vendor {v.name}: unusual activity", description=f"{event['reason']}.{note}", score=event["score"], confidence=0.8, explanation={"rule_hits": [{"code": event["rule"], "score": event["score"], "reason": event["reason"]}], "actor_ref": f"vendor:{v.slug}", "vendor_id": str(v.id)}, at=at, asset_id=asset, window=3600)  # fmt: skip
    if raised:
        await after_alerts(org, [raised])


async def find_for_key(db: AsyncSession, key_id: uuid.UUID) -> VendorPartner | None:
    return (await db.execute(select(VendorPartner).where(VendorPartner.linked_key_id == key_id))).scalar_one_or_none()


async def pending_switch(db: AsyncSession, vendor_id: uuid.UUID) -> SoarAction | None:
    return (await db.execute(select(SoarAction).where(SoarAction.playbook == "suspend_vendor_channel", SoarAction.target_ref == str(vendor_id), SoarAction.status == "pending_approval", SoarAction.expires_at > utcnow()).limit(1))).scalar_one_or_none()  # fmt: skip


