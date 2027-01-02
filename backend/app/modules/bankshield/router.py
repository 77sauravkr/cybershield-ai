import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query, Request, Response
from pydantic import AwareDatetime, Field, IPvAnyAddress, field_validator
from sqlalchemy import cast, func, select, text
from sqlalchemy.dialects.postgresql import INET

from app.core.audit import audit, audit_now
from app.core.context import current_correlation_id, envelope, utcnow
from app.core.deps import Allow, TenantDb
from app.core.event_bus import EVENTS, PAYMENTS, get_bus
from app.core.exceptions import ApiError, invalid, not_found
from app.core.metrics import EVENTS_INGESTED
from app.core.pagination import paginate
from app.core.privacy_filter import find_violation, for_reader, reject
from app.core.rate_limit import enforce
from app.db.models import RiskScore, SecurityEvent, SuppressionRule, ThreatAlert, WorkflowAuditEvent
from app.modules.auth.schemas import Strict
from app.modules.bankshield.client_signals import ClientSignals
from app.modules.intelligence_hub.alerts import alert_view

router = APIRouter(prefix="/api/v1/bankshield", tags=["bankshield"])
Limit = Annotated[int, Query(ge=1, le=100)]


class AuthEventIn(Strict):
    external_event_id: str = Field(min_length=1, max_length=128)
    event_type: Literal["login_success", "login_failed", "session_created", "session_activity", "logout", "mfa_enabled", "mfa_disabled", "profile_changed", "password_changed"]  # fmt: skip
    actor_ref: str = Field(min_length=1, max_length=128)
    asset_name: str | None = Field(default=None, max_length=200)
    source_ip: IPvAnyAddress | None = None
    user_agent: str | None = Field(default=None, max_length=512)
    device_fingerprint_hash: str | None = Field(default=None, pattern=r"^[0-9a-fA-F]{64}$")
    mfa_used: bool = False
    occurred_at: datetime
    is_synthetic: bool = False
    attributes: dict[str, Any] = Field(default_factory=dict, max_length=40)
    client_signals: ClientSignals | None = None

    @field_validator("occurred_at")
    @classmethod
    def aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("Include a timezone, for example 2026-12-25T17:40:00Z")
        if value < datetime.now(UTC) - timedelta(days=180):
            raise ValueError("Events older than 180 days are not accepted")
        return value


class EventsIn(Strict):
    events: list[AuthEventIn] = Field(min_length=1, max_length=500)


@router.post("/events", status_code=202)
async def ingest(request: Request, body: EventsIn, p: Allow("bankshield:ingest"), response: Response):
    raw = await request.json()
    if found := find_violation(raw):
        await audit_now("security.pii_rejected", "ingestion", None, **p.actor, details={"field": found[0], "kind": found[1]})  # fmt: skip
        raise reject(found[1], found[0], "PROHIBITED_CREDENTIAL_FIELD")
    # Quotas count events as well as requests, so large batches cannot step around the plan limit.
    await enforce(f"bs_ingest:{p.org_id}", 500 * 60 if p.org_settings.get("high_volume") else 500, 60, response)
    eps = int(p.org_settings.get("eps_limit") or 0)
    if eps:
        from app.core.redis import get_redis

        key = f"eps:{p.org_id}:{int(utcnow().timestamp()) // 10}"
        used = await get_redis().incrby(key, len(body.events))
        await get_redis().expire(key, 20)
        if used > eps * 10:
            raise ApiError(429, "RATE_LIMITED", "Your plan's event rate was exceeded.", headers={"Retry-After": "10"})
    now, correlation = utcnow().isoformat(), current_correlation_id()
    messages = [{"org_id": str(p.org_id), "received_at": now, "correlation_id": correlation, "event": e.model_dump(mode="json", exclude={"client_signals"})} for e in body.events]  # fmt: skip
    await get_bus().publish(EVENTS, messages, str(p.org_id))
    if signals := [{"actor_ref": e.actor_ref, "signals": e.client_signals.model_dump(), "occurred_at": e.occurred_at.isoformat(), "is_synthetic": e.is_synthetic} for e in body.events if e.client_signals]:  # fmt: skip
        await _publish_signals(p.org_id, signals)
    EVENTS_INGESTED.labels("bankshield").inc(len(messages))
    return envelope({"accepted_count": len(messages), "batch_id": f"bs-batch-{uuid.uuid4().hex[:12]}", "status": "queued_for_normalization"})  # fmt: skip


def event_view(e: SecurityEvent) -> dict[str, Any]:
    return {
        "id": str(e.id), "source_engine": e.source_engine, "event_category": e.event_category, "event_type": e.event_type, "severity": e.severity,
        "actor_ref": e.actor_ref, "asset_id": str(e.asset_id) if e.asset_id else None, "source_ip": str(e.source_ip) if e.source_ip else None,
        "geo_country": e.geo_country, "geo_asn": e.geo_asn, "device_fingerprint_hash": e.device_fingerprint_hash, "occurred_at": e.occurred_at,
        "ingested_at": e.ingested_at, "risk_score": e.normalized_attributes.get("risk_score"), "normalized_attributes": e.normalized_attributes, "is_synthetic": e.is_synthetic,
    }  # fmt: skip


def _events(stmt, actor_ref, source_ip, frm, to, severity=None, search=None):
    if actor_ref:
        stmt = stmt.where(SecurityEvent.actor_ref == actor_ref)
    if source_ip:
        if not re.fullmatch(r"[0-9a-fA-F:.]{2,45}(/\d{1,3})?", source_ip):
            raise ApiError(400, "INVALID_FILTER", "Enter a valid IP address or CIDR range.", [{"field": "source_ip", "issue": "format"}])  # fmt: skip
        import ipaddress

        try:
            network = str(ipaddress.ip_network(source_ip, strict=False))
        except ValueError as exc:
            raise ApiError(400, "INVALID_FILTER", "Enter a valid IP address or CIDR range.") from exc
        stmt = stmt.where(SecurityEvent.source_ip.op("<<=")(cast(network, INET)))
    if frm:
        stmt = stmt.where(SecurityEvent.occurred_at >= frm)
    if to:
        stmt = stmt.where(SecurityEvent.occurred_at <= to)
    if severity:
        order = ["info", "low", "medium", "high", "critical"]
        stmt = stmt.where(SecurityEvent.severity.in_(order[order.index(severity) :]))
    if search:
        stmt = stmt.where(SecurityEvent.actor_ref.startswith(search, autoescape=True))
    return stmt


@router.get("/events")
async def events(p: Allow("bankshield:read"), db: TenantDb, actor_ref: str | None = None, source_ip: str | None = None, severity: Literal["info", "low", "medium", "high", "critical"] | None = None, since: datetime | None = None, until: datetime | None = None, search: Annotated[str | None, Query(max_length=128)] = None, cursor: str | None = None, limit: Limit = 50):  # fmt: skip
    stmt = _events(select(SecurityEvent), actor_ref, source_ip, since, until, severity, search)
    rows, page = await paginate(db, stmt, SecurityEvent.occurred_at, SecurityEvent.id, cursor, limit)
    return envelope([event_view(e) for e in rows], page)


@router.get("/logins")
async def logins(p: Allow("bankshield:read"), db: TenantDb, actor_ref: str | None = None, source_ip: str | None = None, status: Literal["success", "failed"] | None = None, from_: Annotated[datetime | None, Query(alias="from")] = None, to: datetime | None = None, cursor: str | None = None, limit: Limit = 50):  # fmt: skip
    kinds = [f"login_{status}"] if status else ["login_success", "login_failed"]
    stmt = _events(select(SecurityEvent).where(SecurityEvent.source_engine == "bankshield", SecurityEvent.event_type.in_(kinds)), actor_ref, source_ip, from_, to)  # fmt: skip
    rows, page = await paginate(db, stmt, SecurityEvent.occurred_at, SecurityEvent.id, cursor, limit)
    return envelope([event_view(e) for e in rows], page)


@router.get("/suspicious-activities")
async def suspicious(p: Allow("bankshield:read"), db: TenantDb, rule_code: Annotated[str | None, Query(max_length=64)] = None, min_risk: Annotated[int, Query(ge=0, le=100)] = 65, cursor: str | None = None, limit: Limit = 25):  # fmt: skip
    stmt = select(ThreatAlert).where(ThreatAlert.source_engine == "bankshield", ThreatAlert.risk_score >= min_risk)
    if rule_code:
        stmt = stmt.where(ThreatAlert.rule_code == rule_code)
    rows, page = await paginate(db, stmt, ThreatAlert.last_seen_at, ThreatAlert.id, cursor, limit)
    return envelope([alert_view(a) for a in rows], page)


@router.get("/risk-scores")
async def risk_scores(p: Allow("bankshield:read"), db: TenantDb, entity_ref: str | None = None, engine_scope: str = "bankshield", limit: Limit = 25):  # fmt: skip
    if entity_ref:
        rows = (await db.execute(select(RiskScore).where(RiskScore.entity_ref == entity_ref, RiskScore.engine_scope == engine_scope).order_by(RiskScore.calculated_at.desc()).limit(limit))).scalars().all()  # fmt: skip
    else:  # leaderboard: each account's worst score in the last 7 days
        ranked = select(RiskScore, func.row_number().over(partition_by=RiskScore.entity_ref, order_by=(RiskScore.score.desc(), RiskScore.calculated_at.desc())).label("n")).where(RiskScore.engine_scope == engine_scope, RiskScore.entity_type == "actor", RiskScore.calculated_at > utcnow() - timedelta(days=7)).subquery()  # fmt: skip
        ids = select(ranked.c.id).where(ranked.c.n == 1)
        rows = (await db.execute(select(RiskScore).where(RiskScore.id.in_(ids)).order_by(RiskScore.score.desc()).limit(limit))).scalars().all()  # fmt: skip
    return envelope([{"entity_type": r.entity_type, "entity_ref": r.entity_ref, "score": r.score, "risk_level": r.risk_level, "contributing_factors": r.contributing_factors, "calculated_at": r.calculated_at} for r in rows])  # fmt: skip


@router.get("/summary")
async def summary(p: Allow("bankshield:read"), db: TenantDb, window: Literal["24h", "7d", "30d"] = "24h"):
    """Everything the BankShield dashboard needs in one round trip."""
    hours, bucket = {"24h": (24, "1 hour"), "7d": (168, "6 hours"), "30d": (720, "1 day")}[window]
    since = utcnow() - timedelta(hours=hours)
    args = {"since": since, "bucket": timedelta(hours={"1 hour": 1, "6 hours": 6, "1 day": 24}[bucket])}
    velocity = await db.execute(text("SELECT date_bin(:bucket, occurred_at, '2020-01-01') AS bucket_at, count(*) FILTER (WHERE event_type = 'login_success') ok, count(*) FILTER (WHERE event_type = 'login_failed') bad FROM security_events WHERE source_engine = 'bankshield' AND occurred_at >= :since GROUP BY 1 ORDER BY 1"), args)  # fmt: skip
    ips = await db.execute(text("SELECT host(source_ip) ip, max(geo_country) country, max(geo_asn) asn, count(*) FILTER (WHERE event_type = 'login_failed') failed, count(DISTINCT actor_ref) accounts, max((normalized_attributes->>'ip_reputation')::float) reputation FROM security_events WHERE source_engine = 'bankshield' AND occurred_at >= :since AND source_ip IS NOT NULL GROUP BY source_ip HAVING count(*) FILTER (WHERE event_type = 'login_failed') > 2 OR max((normalized_attributes->>'ip_reputation')::float) >= 40 ORDER BY failed DESC, reputation DESC NULLS LAST LIMIT 10"), {"since": since})  # fmt: skip
    devices = await db.execute(text("SELECT device_fingerprint_hash device, min(occurred_at) first_seen, count(DISTINCT actor_ref) accounts, count(*) events, max((normalized_attributes->>'risk_score')::float) risk FROM security_events WHERE source_engine = 'bankshield' AND occurred_at >= :since AND device_fingerprint_hash IS NOT NULL GROUP BY 1 HAVING max((normalized_attributes->>'risk_score')::float) >= 40 ORDER BY risk DESC LIMIT 10"), {"since": since})  # fmt: skip
    travel = (await db.execute(select(ThreatAlert).where(ThreatAlert.rule_code == "BS_IMPOSSIBLE_TRAVEL", ThreatAlert.last_seen_at >= since).order_by(ThreatAlert.last_seen_at.desc()).limit(10))).scalars()  # fmt: skip
    return envelope({
        "velocity": [{"time": r.bucket_at, "success": r.ok, "failed": r.bad} for r in velocity],
        "flagged_ips": [dict(r._mapping) for r in ips], "risky_devices": [dict(r._mapping) for r in devices],
        "impossible_travel": [alert_view(a) for a in travel],
    })  # fmt: skip


class ClientSignalIn(ClientSignals):
    actor_ref: str = Field(min_length=1, max_length=128)
    occurred_at: AwareDatetime
    is_synthetic: bool = False


class ClientSignalsIn(Strict):
    events: list[ClientSignalIn] = Field(min_length=1, max_length=500)


async def _publish_signals(org_id: Any, items: list[dict[str, Any]]) -> None:
    now, correlation = utcnow().isoformat(), current_correlation_id()
    await get_bus().publish(PAYMENTS, [{"org_id": str(org_id), "received_at": now, "correlation_id": correlation, "kind": "client", "event": i} for i in items], str(org_id))  # fmt: skip


@router.post("/client-signals", status_code=202)
async def client_signals(request: Request, body: ClientSignalsIn, p: Allow("bankshield:ingest"), response: Response):
    """Signs from the customer's device. Your server sends them; an ingestion key does not belong in an app or a web page."""
    if found := find_violation(await request.json()):
        await audit_now("security.pii_rejected", "ingestion", None, **p.actor, details={"field": found[0], "kind": found[1]})  # fmt: skip
        raise reject(found[1], found[0], "PROHIBITED_CREDENTIAL_FIELD")
    await enforce(f"bs_client:{p.org_id}", 1000, 60, response)
    await _publish_signals(p.org_id, [{"actor_ref": e.actor_ref, "signals": e.model_dump(exclude={"actor_ref", "occurred_at", "is_synthetic"}), "occurred_at": e.occurred_at.isoformat(), "is_synthetic": e.is_synthetic} for e in body.events])  # fmt: skip
    return envelope({"accepted_count": len(body.events), "status": "queued"})


# --- corporate approvals: who made a payment, who approved it, and with which second factor ---------------------------
class WorkflowEventIn(Strict):
    external_event_id: str = Field(min_length=1, max_length=128)
    step_type: Literal["maker_created", "checker_approved", "otp_challenge_passed", "otp_challenge_bypassed", "beneficiary_bulk_added", "limit_modified"]  # fmt: skip
    tx_ref: str = Field(min_length=1, max_length=128)  # the payment, or the change request for limits and beneficiaries
    actor_ref: str = Field(min_length=1, max_length=128)
    account_ref: str | None = Field(default=None, max_length=128)
    device_fingerprint_hash: str | None = Field(default=None, pattern=r"^[0-9a-fA-F]{64}$")
    source_ip: IPvAnyAddress | None = None
    amount: float | None = Field(default=None, ge=0, le=1e13)
    currency: str | None = Field(default=None, pattern=r"^[A-Z]{3}$")
    item_count: int | None = Field(default=None, ge=0, le=1_000_000)
    asset_name: str | None = Field(default=None, max_length=200)
    occurred_at: AwareDatetime
    is_synthetic: bool = False


class WorkflowIn(Strict):
    events: list[WorkflowEventIn] = Field(min_length=1, max_length=500)


@router.post("/workflow-events", status_code=202)
async def workflow_events(request: Request, body: WorkflowIn, p: Allow("bankshield:ingest"), response: Response):
    if found := find_violation(await request.json()):
        await audit_now("security.pii_rejected", "ingestion", None, **p.actor, details={"field": found[0], "kind": found[1]})  # fmt: skip
        raise reject(found[1], found[0], "PROHIBITED_CREDENTIAL_FIELD")
    await enforce(f"bs_workflow:{p.org_id}", 500, 60, response)
    now, correlation = utcnow().isoformat(), current_correlation_id()
    await get_bus().publish(PAYMENTS, [{"org_id": str(p.org_id), "received_at": now, "correlation_id": correlation, "kind": "workflow", "event": e.model_dump(mode="json")} for e in body.events], str(p.org_id))  # fmt: skip
    EVENTS_INGESTED.labels("bankshield").inc(len(body.events))
    return envelope({"accepted_count": len(body.events), "status": "queued"})


@router.get("/workflow-events")
async def list_workflow(p: Allow("bankshield:read"), db: TenantDb, flagged: bool = False, tx_ref: str | None = None, cursor: str | None = None, limit: Limit = 50):  # fmt: skip
    w = WorkflowAuditEvent
    stmt = select(w)
    if flagged:
        stmt = stmt.where(func.jsonb_array_length(w.findings) > 0)
    if tx_ref:
        stmt = stmt.where(w.tx_ref == tx_ref)
    rows, page = await paginate(db, stmt, w.occurred_at, w.id, cursor, limit)
    return envelope([{"id": str(e.id), "tx_ref": e.tx_ref, "step_type": e.step_type, "actor_ref": e.actor_ref, "account_ref": e.account_ref, "source_ip": str(e.source_ip) if e.source_ip else None, "device_fingerprint_hash": e.device_fingerprint_hash, "amount": e.amount, "currency": e.currency, "item_count": e.item_count, "findings": e.findings, "occurred_at": e.occurred_at, "is_synthetic": e.is_synthetic} for e in rows], page)  # fmt: skip


# --- alerts (shared by every engine; this path is the blueprint's) ---------------------------------------------------
class AlertPatch(Strict):
    action: Literal["acknowledge", "suppress", "false_positive", "benign_positive", "true_positive", "reopen"]
    reason: str | None = Field(default=None, max_length=500)
    suppress_hours: int = Field(default=24, ge=1, le=720)
    whole_rule: bool = False


STATUS = {"acknowledge": "acknowledged", "suppress": "suppressed", "reopen": "open"}


@router.get("/alerts")
async def alerts(p: Allow("bankshield:read"), db: TenantDb, status: str | None = None, severity: str | None = None, rule_code: str | None = None, min_risk: Annotated[int, Query(ge=0, le=100)] = 0, actor_ref: str | None = None, cursor: str | None = None, limit: Limit = 25):  # fmt: skip
    return await list_alerts(db, p, ["bankshield"], status, severity, rule_code, min_risk, actor_ref, cursor, limit)


async def list_alerts(db, p, engines, status, severity, rule_code, min_risk, entity, cursor, limit):
    stmt = select(ThreatAlert).where(ThreatAlert.source_engine.in_(engines), ThreatAlert.risk_score >= min_risk)
    for column, value in ((ThreatAlert.status, status), (ThreatAlert.severity, severity), (ThreatAlert.rule_code, rule_code), (ThreatAlert.entity_ref, entity)):  # fmt: skip
        if value:
            stmt = stmt.where(column == value)
    rows, page = await paginate(db, stmt, ThreatAlert.last_seen_at, ThreatAlert.id, cursor, limit)
    return envelope(for_reader(p, [alert_view(a) for a in rows]), page)


async def patch_alert_row(db, p, alert_id: uuid.UUID, body: AlertPatch, engines: list[str]) -> dict:
    alert = await db.get(ThreatAlert, alert_id)
    if alert is None or alert.source_engine not in engines:
        raise ApiError(404, "ALERT_NOT_FOUND", "Alert not found.")
    if body.action == "suppress":
        if not body.reason or len(body.reason) < 5:
            raise invalid("Say why this should be suppressed.", field="reason")
        db.add(SuppressionRule(organization_id=p.org_id, rule_code=alert.rule_code, entity_ref=None if body.whole_rule else alert.entity_ref, reason=body.reason, created_by=p.user_id, expires_at=utcnow() + timedelta(hours=body.suppress_hours)))  # fmt: skip
    before, alert.status = alert.status, STATUS.get(body.action, body.action)
    await audit(db, f"alert.{body.action}", "threat_alert", alert_id, **p.actor, details={"before": before, "after": alert.status, "reason": body.reason, "rule_code": alert.rule_code})  # fmt: skip
    return alert_view(alert)


@router.get("/alerts/{alert_id}")
async def get_alert(alert_id: uuid.UUID, p: Allow("bankshield:read"), db: TenantDb):
    alert = await db.get(ThreatAlert, alert_id)
    if alert is None or alert.source_engine != "bankshield":
        raise not_found("Alert")
    return envelope(alert_view(alert))


@router.patch("/alerts/{alert_id}")
async def patch_alert(alert_id: uuid.UUID, body: AlertPatch, p: Allow("bankshield:read", "alerts:triage"), db: TenantDb):  # fmt: skip
    return envelope(await patch_alert_row(db, p, alert_id, body, ["bankshield"]))
