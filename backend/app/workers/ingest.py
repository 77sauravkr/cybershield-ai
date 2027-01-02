"""Stream consumer: raw telemetry -> OCSF-style event -> enrichment -> detection -> PostgreSQL and live feed.

Run as its own process: `python -m app.workers.ingest`. Scale it by starting more copies.
"""

import asyncio
import contextlib
import json
import logging
import os
import signal
import socket
import uuid
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import Float, bindparam, cast, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import geoip
from app.core.config import get_settings
from app.core.context import correlation_id, log_org_id, utcnow
from app.core.event_bus import DLQ, EVENTS, PAYMENTS, TRANSACTIONS, Message, get_bus
from app.core.logging import setup_logging
from app.core.metrics import EVENTS_DLQ, EVENTS_PROCESSED, ML_LATENCY, PIPELINE_LATENCY, STREAM_LAG
from app.core.redis import get_redis, is_outage
from app.db.models import Asset, ExposedAsset, ModelPrediction, RiskScore, SecurityEvent
from app.db.session import db_session
from app.ml.rules_hybrid import severity_for
from app.modules.bankshield.detection import FAILED, SCORED, SUCCESS, score_event
from app.modules.intelligence_hub.alerts import after_alerts, publish_live, raise_alert
from app.modules.intelligence_hub.enrichment import ip_reputation

log = logging.getLogger("cybershield.ingest")
GROUP = "ingest"
NAMESPACE = uuid.UUID("6f0f3b0e-6a55-4d1c-9a65-0c9b6b9f6f10")
OCSF_CLASS = {  # event_type -> (category, OCSF class_uid)
    SUCCESS: ("authentication", 3002), FAILED: ("authentication", 3002), "session_created": ("authentication", 3002),
    "session_activity": ("session", 3002), "logout": ("authentication", 3002), "mfa_disabled": ("account_change", 3001),
    "mfa_enabled": ("account_change", 3001), "profile_changed": ("account_change", 3001), "password_changed": ("account_change", 3001),
}  # fmt: skip


def normalise(raw: dict[str, Any], org_id: uuid.UUID, received: datetime) -> dict[str, Any]:
    occurred = datetime.fromisoformat(raw["occurred_at"])
    skewed = occurred > received + timedelta(minutes=5)
    if skewed:  # a client clock in the future must not poison the time windows
        occurred = received
    category, class_uid = OCSF_CLASS[raw["event_type"]]
    ip = raw.get("source_ip")
    attributes = raw.get("attributes") or {}
    geo = {**(geoip.lookup(ip) if ip else {}), **{k: v for k, v in (attributes.pop("geo", None) or {}).items() if v is not None}}  # fmt: skip
    return {
        "id": str(uuid.uuid5(NAMESPACE, f"{org_id}:{raw['external_event_id']}")), "external_event_id": raw["external_event_id"],
        "event_type": raw["event_type"], "category": category, "class_uid": class_uid, "actor_ref": raw["actor_ref"],
        "asset_name": raw.get("asset_name"), "source_ip": ip, "user_agent": raw.get("user_agent") or "",
        "device_fingerprint_hash": raw.get("device_fingerprint_hash"), "mfa_used": bool(raw.get("mfa_used")),
        "occurred_at": occurred, "received_at": received, "attributes": attributes, "geo": geo, "clock_skew": skewed,
        "is_synthetic": bool(raw.get("is_synthetic")),
    }  # fmt: skip


async def _assets(db: AsyncSession, names: set[str]) -> dict[str, tuple[uuid.UUID, str]]:
    if not names:
        return {}
    rows = await db.execute(select(Asset.name, Asset.id, Asset.criticality).where(Asset.name.in_(names), Asset.archived_at.is_(None)))  # fmt: skip
    return {name: (asset_id, criticality) for name, asset_id, criticality in rows}


async def process_events(org_id: uuid.UUID, bodies: list[dict[str, Any]]) -> int:
    """Handle one tenant's batch in one transaction. Redelivered events are recognised by their stable id."""
    raised, live, scores, predictions = [], [], [], []
    async with db_session(org_id=org_id) as db:
        events = [normalise(b["event"], org_id, datetime.fromisoformat(b["received_at"])) for b in bodies]
        for event in events:
            if not event["device_fingerprint_hash"] and event["user_agent"]:
                from app.core.security import sha256_hex

                event["device_fingerprint_hash"] = sha256_hex(f"{event['user_agent']}|{event['geo'].get('asn')}")
        assets = await _assets(db, {e["asset_name"] for e in events if e["asset_name"]})
        exposed = {r for r in (await db.execute(select(ExposedAsset.asset_id).where(ExposedAsset.remediation_status == "open", ExposedAsset.asset_id.is_not(None)).distinct())).scalars()}  # fmt: skip
        rows, bursts = [], {}
        intel = {ip: await ip_reputation(db, ip) for ip in {e["source_ip"] for e in events if e["source_ip"]}}
        for event in sorted(events, key=lambda e: e["occurred_at"]):
            event["intel"] = intel.get(event["source_ip"], {"score": None, "tags": []})
            event["asset_id"], event["criticality"] = assets.get(event["asset_name"], (None, None))
            rows.append(event)
        inserted = set(
            (
                await db.execute(
                    insert(SecurityEvent).on_conflict_do_nothing().returning(SecurityEvent.id),
                    [
                        {
                            "id": uuid.UUID(e["id"]), "occurred_at": e["occurred_at"], "organization_id": org_id, "asset_id": e["asset_id"],
                            "source_engine": "bankshield", "event_category": e["category"], "event_type": e["event_type"], "severity": "info",
                            "actor_ref": e["actor_ref"], "source_ip": e["source_ip"], "geo_country": e["geo"].get("country"), "geo_asn": e["geo"].get("asn"),
                            "device_fingerprint_hash": e["device_fingerprint_hash"], "is_synthetic": e["is_synthetic"], "ingested_at": utcnow(),
                            "normalized_attributes": {
                                **e["attributes"], "external_event_id": e["external_event_id"], "class_uid": e["class_uid"], "user_agent": e["user_agent"][:300],
                                "mfa_used": e["mfa_used"], "geo": e["geo"], "ip_reputation": e["intel"]["score"], "clock_skew_corrected": e["clock_skew"], "asset_name": e["asset_name"],
                            },
                        }
                        for e in rows
                    ],
                )
            ).scalars()
        )  # fmt: skip
        updates = []
        for event in rows:
            if uuid.UUID(event["id"]) not in inserted:
                continue
            result = None
            if event["event_type"] in SCORED:
                result = await score_event(db, org_id, event, event["criticality"], 20.0 if event["asset_id"] in exposed else 0.0)  # fmt: skip
                raised += await _alerts_for(db, org_id, event, result)
                _collect_bursts(bursts, event, result)
                worst = max([result["score"], *(b["score"] for b in result["bursts"])])
                if result["prediction"]:
                    ML_LATENCY.labels("bankshield").observe(result["prediction"].inference_ms / 1000)
                if worst >= 40:
                    scores.append({"organization_id": org_id, "entity_type": "actor", "entity_ref": event["actor_ref"], "engine_scope": "bankshield", "score": worst, "risk_level": severity_for(worst), "contributing_factors": result["detail"]["rule_hits"] + [{"code": b["hit"].code, "reason": b["hit"].reason} for b in result["bursts"]], "calculated_at": event["occurred_at"]})  # fmt: skip
                    updates.append((event, worst))
                    await remember_auth_risk(org_id, event["actor_ref"], worst, event["occurred_at"])
                # Every alerting prediction is kept; ordinary ones are sampled for drift monitoring.
                keep = worst >= 60 or uuid.UUID(event["id"]).int % 20 == 0
                if keep and result["champion_id"]:
                    predictions += [
                        {"organization_id": org_id, "model_version_id": mid, "engine": "bankshield", "subject_type": "security_event", "subject_id": uuid.UUID(event["id"]), "raw_anomaly_score": p.raw, "normalized_risk_score": round(p.anomaly * 100, 2), "explanation_json": {"features": result["features"], "stage": stage}, "inference_ms": round(p.inference_ms)}
                        for mid, p, stage in [(result["champion_id"], result["prediction"], "production"), *((i, p, "shadow") for i, p in result["shadow"])]
                    ]  # fmt: skip
            live.append(_live_view(event, result))
        for burst in bursts.values():
            raised += [a for a in [await raise_alert(db, org_id, **burst)] if a]
        if updates:
            table = SecurityEvent.__table__
            await (await db.connection()).execute(
                table.update().where(table.c.id == bindparam("e_id"), table.c.occurred_at == bindparam("e_at"))
                .values(severity=bindparam("e_severity"), normalized_attributes=table.c.normalized_attributes.op("||")(func.jsonb_build_object("risk_score", cast(bindparam("e_score"), Float)))),
                [{"e_id": uuid.UUID(e["id"]), "e_at": e["occurred_at"], "e_severity": severity_for(worst), "e_score": worst} for e, worst in updates],
            )  # fmt: skip
        if scores:
            await db.execute(insert(RiskScore), scores)
        if predictions:
            await db.execute(insert(ModelPrediction), predictions)
    EVENTS_PROCESSED.labels("bankshield").inc(len(live))
    for body in bodies:
        PIPELINE_LATENCY.observe(max(0.0, (utcnow() - datetime.fromisoformat(body["received_at"])).total_seconds()))
    await _push_live(org_id, live)
    await after_alerts(org_id, _latest(raised))
    if get_settings().opensearch_enabled:
        from app.workers.search_index import queue_documents

        await queue_documents(org_id, live)
    return len(live)


def _latest(raised: list[Any]) -> list[Any]:
    """One entry per alert: newest state, marked new if it was created anywhere in this batch."""
    merged: dict[uuid.UUID, Any] = {}
    for alert, is_new in raised:
        merged[alert.id] = (alert, is_new or merged.get(alert.id, (None, False))[1])
    return list(merged.values())


async def remember_auth_risk(org_id: uuid.UUID, actor: str, score: float, at: datetime) -> None:
    """Six-hour memory that FraudSense reads as `recent_bankshield_max_risk_6h`."""
    key = f"auth_risk:{org_id}:{actor}"
    async with get_redis().pipeline(transaction=False) as pipe:
        pipe.zadd(key, {f"{score}:{at.timestamp()}": at.timestamp()})
        pipe.zremrangebyscore(key, 0, at.timestamp() - 86400)
        pipe.expire(key, 86400)
        await pipe.execute()


def _live_view(event: dict[str, Any], result: dict[str, Any] | None) -> dict[str, Any]:
    score = max([result["score"], *(b["score"] for b in result["bursts"])]) if result else 0
    return {
        "id": event["id"], "source_engine": "bankshield", "event_category": event["category"], "event_type": event["event_type"],
        "severity": severity_for(score) if score >= 40 else "info", "actor_ref": event["actor_ref"], "source_ip": event["source_ip"],
        "geo_country": event["geo"].get("country"), "geo_asn": event["geo"].get("asn"), "occurred_at": event["occurred_at"], "risk_score": score or None,
        "asset_id": str(event["asset_id"]) if event["asset_id"] else None, "is_synthetic": event["is_synthetic"],
        "normalized_attributes": {"user_agent": event["user_agent"][:300], "mfa_used": event["mfa_used"], "geo": event["geo"], "asset_name": event["asset_name"], **event["attributes"]},
    }  # fmt: skip


async def _push_live(org_id: uuid.UUID, live: list[dict[str, Any]]) -> None:
    """Browsers get at most 50 ordinary events a second per tenant, plus a true count; risky ones always go through."""
    second = int(utcnow().timestamp())
    key = f"live_quota:{org_id}:{second}"
    used = await get_redis().incrby(key, len(live))
    await get_redis().expire(key, 5)
    room = max(0, 50 - (used - len(live)))
    for item in live:
        if item["severity"] != "info":
            await publish_live(org_id, "security_event", item)
        elif room > 0:
            room -= 1
            await publish_live(org_id, "security_event", item)
    await publish_live(org_id, "ingest_rate", {"count": len(live), "at": utcnow()})


def _collect_bursts(bursts: dict[tuple[str, str], dict[str, Any]], event: dict[str, Any], result: dict[str, Any]) -> None:
    """Hundreds of events in one batch can belong to one attack. They fold into one alert write: worst score, highest count."""
    for burst in result["bursts"]:
        hit, key = burst["hit"], (burst["hit"].code, burst["target"])
        old = bursts.get(key)
        if old is None or burst["score"] >= old["score"]:
            bursts[key] = {
                "engine": "bankshield", "rule": hit.code, "target": burst["target"], "title": burst["title"], "description": hit.reason + ".", "score": burst["score"],
                "confidence": min(0.99, 0.7 + burst["count"] / 100), "explanation": {**burst["detail"], "actor_ref": event["actor_ref"], "source_ip": event["source_ip"]},
                "asset_id": event["asset_id"], "synthetic": event["is_synthetic"], "evidence": old["evidence"] if old else [], "occurrences": old["occurrences"] if old else 0,
            }  # fmt: skip
        now = bursts[key]
        now["evidence"] = [*now["evidence"], event["id"]][:50]
        now["occurrences"], now["at"] = max(now["occurrences"], burst["count"]), event["occurred_at"]


async def _alerts_for(db: AsyncSession, org_id: uuid.UUID, event: dict[str, Any], result: dict[str, Any]) -> list[Any]:
    out = []
    prediction = result["prediction"]
    base = {"asset_id": event["asset_id"], "at": event["occurred_at"], "evidence": [event["id"]], "synthetic": event["is_synthetic"], "engine": "bankshield"}  # fmt: skip
    if result["hits"] and result["score"] >= 60:
        top = max(result["hits"], key=lambda h: h.score)
        titles = {
            "BS_IMPOSSIBLE_TRAVEL": "Impossible travel for {}", "BS_MALICIOUS_IP": "Sign-in from a known malicious address for {}",
            "BS_SUCCESS_AFTER_BURST": "Sign-in succeeded after repeated failures for {}", "BS_UNSEEN_DEVICE_HIGH_RISK": "Risky new device for {}",
            "BS_MFA_DISABLED": "Two-step verification switched off for {}", "BS_SESSION_HIJACK_INDICATOR": "Possible session hijack for {}",
        }  # fmt: skip
        velocity = result["signals"]["velocity_kmh"]
        explanation = {**result["detail"], "actor_ref": event["actor_ref"], "source_ip": event["source_ip"], "computed_velocity_kmh": round(velocity) if velocity else None}  # fmt: skip
        confidence = 0.5 + 0.15 * min(len(result["hits"]), 3) + (0.04 if prediction and prediction.anomaly > 0.8 else 0)
        out.append(await raise_alert(db, org_id, rule=top.code, target=event["actor_ref"], title=titles.get(top.code, "Suspicious sign-in for {}").format(event["actor_ref"]), description="; ".join(h.reason for h in result["hits"]) + ".", score=result["score"], confidence=confidence, explanation=explanation, **base))  # fmt: skip
    return [o for o in out if o]


async def handle(stream: str, messages: list[Message]) -> None:
    """Group by tenant. A tenant whose batch fails is retried item by item, then dead-lettered, without blocking others."""
    groups: dict[str, list[Message]] = defaultdict(list)
    for message in messages:
        groups[message.body["org_id"]].append(message)
    if stream == TRANSACTIONS:
        from app.modules.fraudsense.service import process_transactions as worker
    elif stream == PAYMENTS:
        from app.modules.fraudsense.decisions import process_payments as worker
    else:
        worker = process_events
    for org, batch in groups.items():
        log_org_id.set(org)
        correlation_id.set(batch[0].body.get("correlation_id", ""))
        try:
            await worker(uuid.UUID(org), [m.body for m in batch])
        except Exception as failure:
            if is_outage(failure):
                raise  # leave everything unacknowledged and try again
            log.exception("batch_failed_retrying_individually")
            for message in batch:
                try:
                    await worker(uuid.UUID(org), [message.body])
                except Exception as exc:
                    if is_outage(exc):
                        raise
                    log.exception("message_dead_lettered")
                    EVENTS_DLQ.inc()
                    await get_redis().xadd(DLQ, {"stream": stream, "org_id": org, "error": type(exc).__name__, "b": json.dumps(message.body)}, maxlen=100_000)  # fmt: skip


async def drain(stream: str = EVENTS, limit: int = 100) -> int:
    """Process whatever is queued and return. Used by tests and the inline demo mode."""
    bus, total = get_bus(), 0
    for _ in range(limit):
        messages = await bus.consume(stream, GROUP, "drain", 500, 1)
        if not messages:
            break
        await handle(stream, messages)
        await bus.ack(stream, GROUP, messages)
        total += len(messages)
    return total


async def loop(stream: str, stop: asyncio.Event) -> None:
    bus, name = get_bus(), f"{socket.gethostname()}-{os.getpid()}"
    delay = 1.0
    while not stop.is_set():
        try:
            messages = await bus.consume(stream, GROUP, name, get_settings().ingest_batch_size, 1000)
            if messages:
                await handle(stream, messages)
                await bus.ack(stream, GROUP, messages)
            await get_redis().set(f"worker_heartbeat:ingest:{name}", utcnow().isoformat(), ex=60)
            STREAM_LAG.labels(stream).set(await bus.lag(stream, GROUP))
            delay = 1.0
        except Exception:
            log.exception("ingest_loop_error")
            await asyncio.sleep(delay)
            delay = min(delay * 2, 30)


async def main() -> None:
    from prometheus_client import start_http_server

    setup_logging("worker-ingest", get_settings().log_level)
    with contextlib.suppress(OSError):
        start_http_server(int(os.environ.get("METRICS_PORT", "9101")))
    stop = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(sig, stop.set)
    log.info("ingest_started")
    await asyncio.gather(loop(EVENTS, stop), loop(TRANSACTIONS, stop), loop(PAYMENTS, stop))
    await get_bus().close()


if __name__ == "__main__":
    asyncio.run(main())
