"""BankShield: behavioural counters, rules and hybrid scoring for authentication events."""

import json
import uuid
from datetime import datetime, timedelta
from typing import Any

from redis.exceptions import RedisError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.redis import get_redis
from app.db.models import SecurityEvent
from app.ml.feature_extractor import auth_features, geodesic_km
from app.ml.inference import explain
from app.ml.registry import serving
from app.ml.rules_hybrid import RuleHit, context_score, hybrid_score

FAILED, SUCCESS = "login_failed", "login_success"
SCORED = {SUCCESS, FAILED, "session_created", "mfa_disabled", "profile_changed", "password_changed", "session_activity"}
MONTH = 30 * 86400
MALICIOUS_AT = 75


async def _last_success(db: AsyncSession, org: str, actor: str, at: datetime) -> dict[str, Any] | None:
    try:
        cached = await get_redis().get(f"bs:last:{org}:{actor}")
        if cached:
            return json.loads(cached)
    except RedisError:
        pass
    row = (
        await db.execute(
            select(SecurityEvent).where(
                SecurityEvent.actor_ref == actor, SecurityEvent.source_engine == "bankshield", SecurityEvent.event_type == SUCCESS,
                SecurityEvent.occurred_at < at, SecurityEvent.occurred_at > at - timedelta(hours=24),
            ).order_by(SecurityEvent.occurred_at.desc()).limit(1)
        )
    ).scalar_one_or_none()  # fmt: skip
    geo = (row.normalized_attributes or {}).get("geo", {}) if row else {}
    return {"at": row.occurred_at.isoformat(), "lat": geo.get("lat"), "lon": geo.get("lon"), "ip": str(row.source_ip)} if row else None  # fmt: skip


async def gather_signals(db: AsyncSession, org: str, event: dict[str, Any]) -> dict[str, Any]:
    """Update the rolling counters and return what they say about this event."""
    actor, ip, device, at = event["actor_ref"], event["source_ip"], event["device_fingerprint_hash"], event["occurred_at"]
    now, eid, geo = at.timestamp(), event["id"], event["geo"]
    failed = event["event_type"] == FAILED
    acct, ipk, dev = f"bs:fail:{org}:{actor}", f"bs:ipfail:{org}:{ip}", f"bs:dev:{org}:{device}"
    seen_dev, seen_asn, seen_cc = (f"bs:seen_{k}:{org}:{actor}" for k in ("dev", "asn", "cc"))
    asn, country = geo.get("asn"), geo.get("country")
    async with get_redis().pipeline(transaction=False) as p:
        if failed:
            p.zadd(acct, {eid: now})
            p.zremrangebyscore(acct, 0, now - 86400)
            p.expire(acct, 86400)
            if ip:
                p.zadd(ipk, {actor: now})
                p.zremrangebyscore(ipk, 0, now - 600)
                p.expire(ipk, 900)
        if device:
            p.zadd(dev, {actor: now})
            p.zremrangebyscore(dev, 0, now - 3600)
            p.expire(dev, 3600)
        marker = len(p.command_stack)
        p.zcount(acct, now - 60, now)
        p.zcount(acct, now - 300, now)
        p.zcount(acct, now - 900, now)
        p.zcount(acct, now - 86400, now)
        p.zcount(ipk, now - 600, now)
        p.zcount(dev, now - 3600, now)
        p.zscore(seen_dev, device or "-")
        p.zscore(seen_asn, str(asn))
        p.zscore(seen_cc, str(country))
        p.zcard(seen_dev)
        p.zcard(seen_asn)
        result = (await p.execute())[marker:]
    f60, f5, f15, f24, ip_fan, dev_fan, k_dev, k_asn, k_cc, n_dev, n_asn = result
    cutoff = now - MONTH
    last = await _last_success(db, org, actor, at) if not failed else None
    velocity = distance = None
    if last and last.get("lat") is not None and geo.get("lat") is not None and last.get("ip") != ip:
        hours = (at - datetime.fromisoformat(last["at"])).total_seconds() / 3600
        distance = geodesic_km(last["lat"], last["lon"], geo["lat"], geo["lon"])
        if hours > 0 and distance > 100:  # below 100 km, GeoIP error is larger than the signal
            velocity = distance / max(hours, 1 / 60)
    if event["event_type"] == SUCCESS:
        async with get_redis().pipeline(transaction=False) as p:
            for key, value in ((seen_dev, device), (seen_asn, asn), (seen_cc, country)):
                if value is not None:
                    p.zadd(key, {str(value): now})
                    p.zremrangebyscore(key, 0, cutoff)
                    p.expire(key, MONTH)
            if not last or datetime.fromisoformat(last["at"]) <= at:  # an out-of-order event must not rewind the clock
                p.set(f"bs:last:{org}:{actor}", json.dumps({"at": at.isoformat(), "lat": geo.get("lat"), "lon": geo.get("lon"), "ip": ip}), ex=86400)  # fmt: skip
            await p.execute()
    known = n_dev > 0  # the first device an account ever shows is its baseline, not an anomaly
    return {
        "failed_1m": f60, "failed_5m": f5, "failed_15m": f15, "failed_24h": f24, "ip_fanout": ip_fan, "device_fanout": dev_fan,
        "unseen_device": bool(device) and known and k_dev is None, "unseen_asn": asn is not None and n_asn > 0 and k_asn is None,
        "unseen_country": country is not None and n_asn > 0 and k_cc is None, "velocity_kmh": velocity, "distance_km": distance,
        "mfa_used": event["mfa_used"], "ip_reputation": event["intel"].get("score"),
        "post_burst_success": event["event_type"] == SUCCESS and f15 >= 5,
    }  # fmt: skip


def evaluate_rules(event: dict[str, Any], s: dict[str, Any], criticality: str | None) -> tuple[list[RuleHit], list[tuple[RuleHit, str, int, str]]]:  # fmt: skip
    """Returns rules about this account's event, and separate burst rules as (hit, target, count, title)."""
    kind, hits, bursts = event["event_type"], [], []
    actor, ip, device = event["actor_ref"], event["source_ip"], event["device_fingerprint_hash"]
    malicious = (s["ip_reputation"] or 0) >= MALICIOUS_AT or "tor_exit" in event["intel"].get("tags", [])
    if kind == FAILED:
        if s["failed_5m"] >= 5 or s["failed_15m"] >= 10:
            n = s["failed_15m"]
            floor = 75.0 if s["failed_1m"] >= 20 else 65.0 if n >= 10 else 45.0
            bursts.append((RuleHit("BS_BRUTE_FORCE_ACCOUNT", min(95.0, 65 + 1.5 * (n - 5)), f"{n} failed sign-ins in 15 minutes", floor), actor, n, f"Repeated failed sign-ins for {actor}"))  # fmt: skip
        if ip and s["ip_fanout"] >= 8:
            n = s["ip_fanout"]
            bursts.append((RuleHit("BS_CREDENTIAL_STUFFING_IP", min(95.0, 70 + n), f"{n} accounts failed from one address in 10 minutes", 70.0), ip, n, f"Credential stuffing from {ip}"))  # fmt: skip
        return hits, bursts
    if s["velocity_kmh"] and s["velocity_kmh"] > 900:
        floor = 85.0 if malicious else 65.0
        hits.append(RuleHit("BS_IMPOSSIBLE_TRAVEL", 75, f"{s['distance_km']:,.0f} km from the last sign-in at {s['velocity_kmh']:,.0f} km/h", floor))  # fmt: skip
    if malicious:
        hits.append(RuleHit("BS_MALICIOUS_IP", 70, "Address is on a threat-intelligence list", 65.0 if kind == SUCCESS else 0.0))  # fmt: skip
    if s["post_burst_success"]:
        hits.append(RuleHit("BS_SUCCESS_AFTER_BURST", 85, f"Signed in after {s['failed_15m']} failures", 70.0))
    if s["unseen_device"] and (not event["mfa_used"] or s["unseen_asn"] or s["unseen_country"]):
        score = 35 + 20 * bool(s["unseen_asn"] or s["unseen_country"]) + 20 * (not event["mfa_used"])
        hits.append(RuleHit("BS_UNSEEN_DEVICE_HIGH_RISK", score, "New device" + (" on a new network" if s["unseen_asn"] else "") + ("" if event["mfa_used"] else " without a second factor")))  # fmt: skip
    if kind == SUCCESS and not event["mfa_used"] and criticality == "critical":
        hits.append(RuleHit("BS_NO_MFA_PRIVILEGED_ASSET", 40, "No second factor on a crown-jewel system"))
    if kind == "mfa_disabled":
        hits.append(RuleHit("BS_MFA_DISABLED", 75, "Two-step verification was switched off", 65.0))
    if kind in ("profile_changed", "password_changed") and (s["unseen_device"] or malicious):
        hits.append(RuleHit("BS_RISKY_PROFILE_CHANGE", 70, "Sensitive change from an unfamiliar device or address", 60.0))
    if event["session_drift"]:
        hits.append(RuleHit("BS_SESSION_HIJACK_INDICATOR", 80, "One session switched address and browser midway", 70.0))
    if device and s["device_fanout"] >= 5:
        n = s["device_fanout"]
        bursts.append((RuleHit("BS_DEVICE_FANOUT", min(95.0, 65 + 2 * n), f"One device used {n} accounts in an hour", 65.0), device, n, f"One device signed in to {n} accounts"))  # fmt: skip
    return hits, bursts


async def session_drift(org: str, event: dict[str, Any]) -> bool:
    """Same session id, but both the address and the browser changed: a sign of token theft."""
    sid = event["attributes"].get("session_id_hash")
    if not sid:
        return False
    key = f"bs:sess:{org}:{sid}"
    current = json.dumps([event["source_ip"], event["user_agent"]])
    previous = await get_redis().set(key, current, ex=86400, nx=True, get=True)
    if not previous:
        return False
    old_ip, old_agent = json.loads(previous)
    return old_ip != event["source_ip"] and old_agent != event["user_agent"]


async def score_event(db: AsyncSession, org_id: uuid.UUID, event: dict[str, Any], criticality: str | None, modifier: float) -> dict[str, Any]:  # fmt: skip
    org = str(org_id)
    event["session_drift"] = await session_drift(org, event)
    signals = await gather_signals(db, org, event)
    hits, bursts = evaluate_rules(event, signals, criticality)
    features = auth_features(signals, event["occurred_at"])
    models = await serving("bankshield")
    prediction = models.champion.predict(features) if models.champion else None
    context = context_score(criticality, modifier)
    score, detail = hybrid_score(hits, prediction.anomaly if prediction else None, context)
    detail["top_features"] = explain(prediction, features, detail["components"]["ml"])
    detail["model_version"] = f"{prediction.model_name}-{prediction.version}" if prediction else None
    burst_results = []
    for hit, target, count, title in bursts:
        b_score, b_detail = hybrid_score([hit], prediction.anomaly if prediction else None, context)
        b_detail |= {"top_features": explain(prediction, features, b_detail["components"]["ml"])}
        burst_results.append({"hit": hit, "target": target, "count": count, "title": title, "score": b_score, "detail": b_detail})  # fmt: skip
    return {
        "signals": signals, "features": features, "hits": hits, "score": score, "detail": detail, "bursts": burst_results,
        "prediction": prediction, "champion_id": models.champion_id,
        "shadow": [(model_id, m.predict(features)) for model_id, m in models.shadows],
    }  # fmt: skip
