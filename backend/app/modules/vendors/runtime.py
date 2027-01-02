"""Counts what a vendor's key does, hour by hour, and pauses its payments the moment it goes over a limit.

Runs inside requests, so it touches Redis only. A breach is queued; the worker stores it and raises the alert."""

import math
import uuid
from datetime import datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from app.core.context import current_correlation_id, utcnow
from app.core.event_bus import PAYMENTS, get_bus
from app.core.redis import get_redis

LIMIT_MINUTES = 60  # how long payments stay on hold while two people decide
HOUR_TTL = 26 * 3600
OFF_HOURS_SHARE, OFF_HOURS_PAYOUTS = 0.2, 5
SPIKE_FACTOR, SPIKE_FLOOR = 10, 50


def hour_key(kind: str, vendor_id: str, at: datetime | None = None) -> str:
    return f"vendor:{kind}:{vendor_id}:{(at or utcnow()):%Y%m%d%H}"


def working_hours(vendor: dict[str, Any], at: datetime) -> bool:
    start, end = vendor["from_hour"], vendor["to_hour"]
    if start is None or end is None or start == end:
        return True
    hour = at.astimezone(ZoneInfo(vendor["tz"])).hour
    return start <= hour < end if start < end else hour >= start or hour < end


async def _signal(org: Any, vendor: dict[str, Any], rule: str, reason: str, score: int, limit: bool) -> None:
    """Once an hour for each rule. `limit` pauses the vendor's payments at once."""
    if limit:
        until = utcnow() + timedelta(minutes=LIMIT_MINUTES)
        await set_limit(vendor["id"], reason, until)
    if not await get_redis().set(hour_key(f"signal:{rule}", vendor["id"]), "1", ex=HOUR_TTL, nx=True):
        return
    event = {"vendor_id": vendor["id"], "rule": rule, "reason": reason, "score": score, "limited": limit, "at": utcnow().isoformat()}
    await get_bus().publish(PAYMENTS, [{"org_id": str(org), "received_at": event["at"], "correlation_id": current_correlation_id(), "kind": "vendor_signal", "event": event}], str(org))  # fmt: skip


async def set_limit(vendor_id: Any, reason: str, until: datetime) -> None:
    await get_redis().set(f"vendor:limit:{vendor_id}", reason, exat=int(until.timestamp()))


async def lift_limit(vendor_id: Any) -> None:
    await get_redis().delete(f"vendor:limit:{vendor_id}")


async def count_call(org: Any, vendor: dict[str, Any]) -> None:
    """Every request made with the vendor's key."""
    now, redis = utcnow(), get_redis()
    key = hour_key("api", vendor["id"], now)
    async with redis.pipeline(transaction=False) as p:
        p.incr(key)
        p.expire(key, HOUR_TTL)
        p.get(f"vendor:avg:{vendor['id']}")
        count, _, average = await p.execute()
    if count == 1:  # a new hour: fold the last one into the usual level
        last = int(await redis.get(hour_key("api", vendor["id"], now - timedelta(hours=1))) or 0)
        average = 0.9 * float(average) + 0.1 * last if average else float(last)
        await redis.set(f"vendor:avg:{vendor['id']}", average, ex=30 * 86400)
    cap = vendor["api_cap"]
    if cap and count == cap + 1:
        await _signal(org, vendor, "VG_API_CAP", f"{vendor['name']} made more than {cap:,} calls in one hour", 78, True)
    elif average and float(average) >= 1 and count == max(SPIKE_FLOOR, math.ceil(SPIKE_FACTOR * float(average))):
        await _signal(org, vendor, "VG_API_SPIKE", f"{vendor['name']} made {count:,} calls in one hour; its usual level is {float(average):,.0f}", 70, False)  # fmt: skip


async def check_payout(org: uuid.UUID, vendor: dict[str, Any], tx: dict[str, Any], _: dict[str, Any]) -> str | None:
    """Adds a payment to the hour's total. Returns why it must be held, if it must."""
    now, redis, vid = utcnow(), get_redis(), vendor["id"]
    limited = await redis.get(f"vendor:limit:{vid}")
    if limited is None and vendor["limited_until"] and datetime.fromisoformat(vendor["limited_until"]) > now:
        limited = vendor["limit_reason"] or "limit set by your team"
    if limited:
        return f"Payments through {vendor['name']} are paused: {limited!s}"
    if not await redis.set(f"vendor:seen:{vid}:{tx['external_tx_ref']}", "1", ex=HOUR_TTL, nx=True):
        return None  # the same payment again, for example after the customer's second step
    total_key, count_key = hour_key("payout", vid, now), hour_key("payouts", vid, now)
    async with redis.pipeline(transaction=False) as p:
        p.incrbyfloat(total_key, tx["amount"])
        p.expire(total_key, HOUR_TTL)
        p.incr(count_key)
        p.expire(count_key, HOUR_TTL)
        total, _, count, _ = await p.execute()
    cap = vendor["payout_cap"]
    if cap and float(total) > cap:
        await redis.incrbyfloat(total_key, -tx["amount"])  # it did not go out
        reason = f"{vendor['name']} reached its hourly payout limit of INR {cap:,.0f}"
        await _signal(org, vendor, "VG_PAYOUT_CAP", reason, 90, True)
        return reason
    if not working_hours(vendor, now) and (count > OFF_HOURS_PAYOUTS or cap and float(total) > OFF_HOURS_SHARE * cap):
        reason = f"{vendor['name']} is paying out outside its working hours ({count} payments, INR {float(total):,.0f} this hour)"  # fmt: skip
        await _signal(org, vendor, "VG_OFF_HOURS", reason, 86, True)
        return reason
    return None


async def usage(vendor_id: Any, hours: int = 24) -> list[dict[str, Any]]:
    now = utcnow().replace(minute=0, second=0, microsecond=0)
    times = [now - timedelta(hours=i) for i in range(hours - 1, -1, -1)]
    found = await get_redis().mget([hour_key(k, str(vendor_id), t) for t in times for k in ("api", "payout", "payouts")])
    return [{"hour": t, "calls": int(found[3 * i] or 0), "payout": float(found[3 * i + 1] or 0), "payouts": int(found[3 * i + 2] or 0)} for i, t in enumerate(times)]  # fmt: skip
