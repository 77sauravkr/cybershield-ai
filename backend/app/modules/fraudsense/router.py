import csv
import io
import json
import random
import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, BackgroundTasks, Query, Request, Response
from pydantic import Field, field_validator, model_validator
from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert

from app.core.audit import audit, audit_now
from app.core.context import current_correlation_id, envelope, utcnow
from app.core.deps import Allow, TenantDb, check_fresh_mfa
from app.core.event_bus import TRANSACTIONS, get_bus
from app.core.exceptions import ApiError, not_found
from app.core.metrics import EVENTS_INGESTED
from app.core.pagination import paginate
from app.core.privacy_filter import find_violation, reject
from app.core.rate_limit import enforce
from app.core.security import create_jwt, public_signing_key, sha256_hex
from app.db.models import (
    BeneficiaryCooldown,
    ModelPrediction,
    MuleCluster,
    PaymentDecision,
    ThreatAlert,
    TransactionMetadata,
    VendorPartner,
)
from app.modules.auth.schemas import Strict
from app.modules.bankshield.client_signals import ClientSignals
from app.modules.fraudsense import mules, service, simulator, state, sync

router = APIRouter(prefix="/api/v1/fraudsense", tags=["fraudsense"])
Limit = Annotated[int, Query(ge=1, le=100)]
CURRENCIES = set(
    "AED AFN ALL AMD ANG AOA ARS AUD AWG AZN BAM BBD BDT BGN BHD BIF BMD BND BOB BRL BSD BTN BWP BYN BZD CAD CDF CHF CLP CNY COP CRC CUP CVE CZK DJF DKK DOP DZD EGP ERN ETB EUR FJD FKP GBP GEL GHS GIP GMD GNF GTQ GYD HKD HNL HTG HUF IDR ILS INR IQD IRR ISK JMD JOD JPY KES KGS KHR KMF KPW KRW KWD KYD KZT LAK LBP LKR LRD LSL LYD MAD MDL MGA MKD MMK MNT MOP MRU MUR MVR MWK MXN MYR MZN NAD NGN NIO NOK NPR NZD OMR PAB PEN PGK PHP PKR PLN PYG QAR RON RSD RUB RWF SAR SBD SCR SDG SEK SGD SHP SLE SOS SRD SSP STN SVC SYP SZL THB TJS TMT TND TOP TRY TTD TWD TZS UAH UGX USD UYU UZS VED VES VND VUV WST XAF XCD XOF XPF YER ZAR ZMW ZWL".split()
)
DISPOSITIONS = ("confirmed_fraud_by_analyst", "false_positive", "legitimate_exception")


class TransactionIn(Strict):
    external_tx_ref: str = Field(min_length=1, max_length=128)
    account_pseudonym: str = Field(min_length=1, max_length=128)
    beneficiary_pseudonym: str | None = Field(default=None, max_length=128)
    amount: float = Field(gt=0, le=99_999_999_999_999)
    currency: str = Field(pattern=r"^[A-Z]{3}$")
    channel: str = Field(min_length=1, max_length=32, pattern=r"^[A-Za-z0-9_-]+$")
    merchant_category: str | None = Field(default=None, max_length=64)
    geo_country: str | None = Field(default=None, pattern=r"^[A-Z]{2}$")
    beneficiary_age_hours: float | None = Field(default=None, ge=0, le=9_999_999)
    asset_name: str | None = Field(default=None, max_length=200)
    occurred_at: datetime

    @field_validator("currency")
    @classmethod
    def iso(cls, value: str) -> str:
        if value not in CURRENCIES:
            raise ValueError("Unknown ISO 4217 currency code")
        return value

    @field_validator("occurred_at")
    @classmethod
    def aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("Include a timezone, for example 2026-12-25T17:43:00Z")
        if value < datetime.now(UTC) - timedelta(days=365):
            raise ValueError("Transactions older than 365 days are not accepted")
        return value


class TransactionsIn(Strict):
    is_synthetic: bool
    transactions: list[TransactionIn] = Field(min_length=1, max_length=500)


class AnalyseIn(Strict):
    account_pseudonym: str | None = Field(default=None, max_length=128)
    window_hours: int = Field(default=24, ge=1, le=720)


class FeedbackIn(Strict):
    disposition: Literal["confirmed_fraud_by_analyst", "false_positive", "legitimate_exception"]
    rationale: str = Field(min_length=10, max_length=2000)


class SimulateIn(Strict):
    scenario: Literal["account_takeover", "structuring", "mule_fan_in", "velocity_burst", "dormant_reactivation", "normal"]  # fmt: skip
    account_pseudonym: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_-]{3,100}$")

    @model_validator(mode="after")
    def demo_only(self) -> "SimulateIn":
        if self.account_pseudonym and not self.account_pseudonym.startswith(("acct_syn", "acct_test")):
            raise ValueError("Simulated activity can only use accounts that start with acct_syn or acct_test")
        return self


async def _publish(org_id: Any, items: list[dict[str, Any]]) -> None:
    now, correlation = utcnow().isoformat(), current_correlation_id()
    bodies = [{"org_id": str(org_id), "received_at": now, "correlation_id": correlation, "event": e} for e in items]
    await get_bus().publish(TRANSACTIONS, bodies, str(org_id))
    EVENTS_INGESTED.labels("fraudsense").inc(len(bodies))


@router.post("/transactions", status_code=202)
async def transactions(request: Request, body: TransactionsIn, p: Allow("fraudsense:ingest"), response: Response):
    if found := find_violation(await request.json()):
        await audit_now("security.pii_rejected", "ingestion", None, **p.actor, details={"field": found[0], "kind": found[1]})  # fmt: skip
        raise reject(found[1], found[0], "PII_PCI_DATA_PROHIBITED")
    await enforce(f"fs_ingest:{p.org_id}", 500 * 60 if p.org_settings.get("high_volume") else 300, 60, response)
    await _publish(p.org_id, [{**t.model_dump(mode="json"), "is_synthetic": body.is_synthetic} for t in body.transactions])  # fmt: skip
    return envelope({"accepted_count": len(body.transactions), "status": "queued_for_ml_scoring"})


@router.post("/analyze")
async def analyze(body: AnalyseIn, p: Allow("fraudsense:read"), db: TenantDb, response: Response):
    await enforce(f"fs_analyze:{p.rate_key}", 60, 60, response)
    return envelope(await service.analyse(db, body.account_pseudonym, body.window_hours))


@router.post("/simulate", status_code=202)
async def simulate(body: SimulateIn, p: Allow("fraudsense:review"), db: TenantDb, response: Response):
    await enforce(f"fs_simulate:{p.org_id}", 10, 60, response)
    items = simulator.scenario(body.scenario, utcnow(), random.Random(), body.account_pseudonym)  # noqa: S311
    await _publish(p.org_id, items)
    await audit(db, "fraudsense.simulation.run", "simulation", None, **p.actor, details={"scenario": body.scenario, "count": len(items)})  # fmt: skip
    return envelope({"accepted_count": len(items), "account_pseudonym": items[-1]["account_pseudonym"], "is_synthetic": True})  # fmt: skip


def view(t: TransactionMetadata, full: bool = False) -> dict[str, Any]:
    explanation = (t.features_json or {}).get("explanation", {})
    data = {
        "transaction_id": str(t.id), "case_id": str(t.id), "external_tx_ref": t.external_tx_ref, "account_pseudonym": t.account_pseudonym,
        "beneficiary_pseudonym": t.beneficiary_pseudonym, "amount": t.amount, "currency": t.currency, "channel": t.channel, "merchant_category": t.merchant_category,
        "geo_country": t.geo_country, "beneficiary_age_hours": t.beneficiary_age_hours, "occurred_at": t.occurred_at, "anomaly_risk_score": t.risk_score, "label": t.anomaly_status,
        "confirmed_fraud": t.analyst_disposition == "confirmed_fraud_by_analyst", "analyst_disposition": t.analyst_disposition, "scoring_mode": t.scoring_mode,
        "model_version": explanation.get("model_version"), "explanation": {"top_features": explanation.get("top_features", [])[:5], "rule_hits": explanation.get("rule_hits", []), "components": explanation.get("components", {})},
        "is_synthetic": t.is_synthetic,
    }  # fmt: skip
    if full:
        data["features"], data["signals"] = (t.features_json or {}).get("features", {}), explanation.get("signals", {})
    return data


@router.get("/scores")
async def scores(p: Allow("fraudsense:read"), db: TenantDb, account_pseudonym: str | None = None, min_score: Annotated[float, Query(ge=0, le=100)] = 0, cursor: str | None = None, limit: Limit = 25):  # fmt: skip
    stmt = select(TransactionMetadata).where(TransactionMetadata.risk_score.is_not(None), TransactionMetadata.risk_score >= min_score)  # fmt: skip
    if account_pseudonym:
        stmt = stmt.where(TransactionMetadata.account_pseudonym == account_pseudonym)
    rows, page = await paginate(db, stmt, TransactionMetadata.occurred_at, TransactionMetadata.id, cursor, limit)
    return envelope([view(t) for t in rows], page)


@router.get("/cases")
async def cases(p: Allow("fraudsense:read"), db: TenantDb, state: Literal["open", "reviewed", "all"] = "open", cursor: str | None = None, limit: Limit = 25):  # fmt: skip
    t = TransactionMetadata
    stmt = select(t).where(t.risk_score >= 70)
    if state != "all":
        stmt = stmt.where(t.analyst_disposition.is_(None) if state == "open" else t.analyst_disposition.is_not(None))
    rows, page = await paginate(db, stmt, t.risk_score, t.id, cursor, limit)
    return envelope([view(r) for r in rows], page)


@router.get("/summary")
async def summary(p: Allow("fraudsense:read"), db: TenantDb, days: Annotated[int, Query(ge=1, le=90)] = 30):
    return envelope(await service.summary(db, days))


@router.get("/cases/{case_id}")
async def case_detail(case_id: uuid.UUID, p: Allow("fraudsense:read"), db: TenantDb):
    row = await db.get(TransactionMetadata, case_id)
    if row is None:
        raise not_found("Case")
    data = view(row, True)
    t = TransactionMetadata
    past = (await db.execute(select(t.occurred_at, t.amount, t.risk_score).where(t.account_pseudonym == row.account_pseudonym, t.occurred_at <= row.occurred_at, t.occurred_at > row.occurred_at - timedelta(days=30)).order_by(t.occurred_at.desc()).limit(200))).all()  # fmt: skip
    data["baseline"] = [{"occurred_at": a, "amount": float(b), "risk_score": c} for a, b, c in reversed(past)]
    related = (await db.execute(select(ThreatAlert).where(ThreatAlert.entity_ref == row.account_pseudonym, ThreatAlert.source_engine == "bankshield", ThreatAlert.last_seen_at > row.occurred_at - timedelta(hours=24)).order_by(ThreatAlert.last_seen_at.desc()).limit(5))).scalars()  # fmt: skip
    data["linked_auth_alerts"] = [{"id": str(a.id), "title": a.title, "severity": a.severity, "risk_score": a.risk_score, "last_seen_at": a.last_seen_at} for a in related]  # fmt: skip
    return envelope(data)


@router.post("/cases/{case_id}/feedback")
async def feedback(case_id: uuid.UUID, body: FeedbackIn, p: Allow("fraudsense:review"), db: TenantDb):
    row = await db.get(TransactionMetadata, case_id)
    if row is None:
        raise not_found("Case")
    if row.risk_score is None:
        raise ApiError(409, "NOT_SCORED_YET", "This transaction is still waiting for its score.")
    before, row.analyst_disposition = row.analyst_disposition, body.disposition
    await db.execute(update(ModelPrediction).where(ModelPrediction.subject_id == case_id).values(analyst_feedback=body.disposition, feedback_at=utcnow()))  # fmt: skip
    status = "true_positive" if body.disposition == "confirmed_fraud_by_analyst" else "false_positive" if body.disposition == "false_positive" else "benign_positive"  # fmt: skip
    await db.execute(update(ThreatAlert).where(ThreatAlert.source_engine == "fraudsense", ThreatAlert.evidence_event_ids.contains([str(case_id)]), ThreatAlert.status.in_(["open", "acknowledged"])).values(status=status))  # fmt: skip
    await audit(db, "fraudsense.case.feedback", "transaction", case_id, **p.actor, details={"before": before, "disposition": body.disposition, "rationale": body.rationale})  # fmt: skip
    return envelope(view(row))


# --- before the payment leaves --------------------------------------------------------------------------------------
class PaymentIn(TransactionIn):
    client_signals: ClientSignals | None = None
    step_up_completed: bool = False  # the customer passed a second factor for this payment
    is_synthetic: bool = False


class ResolveIn(Strict):
    outcome: Literal["released", "rejected"]
    note: str = Field(min_length=10, max_length=2000)


class BlockIn(Strict):
    beneficiary_ref: str = Field(min_length=1, max_length=128)
    account_ref: str = Field(default=state.ANY_ACCOUNT, min_length=1, max_length=128)
    until: datetime | None = None
    reason: str = Field(min_length=5, max_length=500)

    @field_validator("until")
    @classmethod
    def ahead(cls, value: datetime | None) -> datetime | None:
        if value and (value.tzinfo is None or value <= datetime.now(UTC)):
            raise ValueError("Choose a time in the future, with a timezone")
        return value


@router.post("/evaluate-sync")
async def evaluate_sync(request: Request, body: PaymentIn, p: Allow("fraudsense:ingest"), response: Response, later: BackgroundTasks):
    """Ask before releasing a payment. Send the same reference again with `step_up_completed` after the customer's second factor."""
    if found := find_violation(await request.json()):
        await audit_now("security.pii_rejected", "ingestion", None, **p.actor, details={"field": found[0], "kind": found[1]})
        raise reject(found[1], found[0], "PII_PCI_DATA_PROHIBITED")
    await enforce(f"fs_sync:{p.org_id}", 500 * 60 if p.org_settings.get("high_volume") else 2000, 60, response)
    tx = body.model_dump(mode="json") | {"at": sync.moment(body.occurred_at)}
    answer, cold = await sync.evaluate(p.org_id, p.org_settings, tx, p.vendor)
    if cold:  # have the account ready for next time
        later.add_task(state.load, p.org_id, body.account_pseudonym, body.beneficiary_pseudonym)
    return envelope({"external_tx_ref": body.external_tx_ref, **answer})


def decision_view(d: PaymentDecision, vendor: str | None = None) -> dict[str, Any]:
    return {
        "id": str(d.id), "external_tx_ref": d.external_tx_ref, "account_pseudonym": d.account_pseudonym, "beneficiary_pseudonym": d.beneficiary_pseudonym, "amount": d.amount, "currency": d.currency, "channel": d.channel,
        "vendor_id": str(d.vendor_id) if d.vendor_id else None, "vendor_name": vendor, "decision": d.decision, "risk_score": d.risk_score, "reasons": d.reasons, "degraded": d.degraded, "latency_ms": d.latency_ms,
        "resolution": d.resolution, "resolved_at": d.resolved_at, "resolution_note": d.resolution_note, "is_synthetic": d.is_synthetic, "decided_at": d.decided_at,
    }  # fmt: skip


@router.get("/decisions")
async def decisions(p: Allow("fraudsense:read"), db: TenantDb, state_: Annotated[Literal["waiting", "held", "step_up", "all"], Query(alias="state")] = "waiting", cursor: str | None = None, limit: Limit = 25):  # fmt: skip
    d = PaymentDecision
    stmt = select(d)
    if state_ in ("waiting", "held"):
        stmt = stmt.where(d.decision == "HOLD_FOR_REVIEW")
    if state_ == "waiting":
        stmt = stmt.where(d.resolution.is_(None))
    if state_ == "step_up":
        stmt = stmt.where(d.decision == "STEP_UP_MFA")
    rows, page = await paginate(db, stmt, d.decided_at, d.id, cursor, limit)
    names = dict((await db.execute(select(VendorPartner.id, VendorPartner.name))).tuples().all())
    return envelope([decision_view(r, names.get(r.vendor_id)) for r in rows], page)


@router.get("/decisions/summary")
async def decisions_summary(p: Allow("fraudsense:read"), db: TenantDb, hours: Annotated[int, Query(ge=1, le=720)] = 24):
    d, since = PaymentDecision, utcnow() - timedelta(hours=hours)
    counts = dict((await db.execute(select(d.decision, func.count()).where(d.decided_at >= since).group_by(d.decision))).tuples().all())  # fmt: skip
    speed = (await db.execute(select(func.percentile_cont(0.95).within_group(d.latency_ms), func.count().filter(d.degraded)).where(d.decided_at >= since))).one()  # fmt: skip
    waiting = (await db.execute(select(func.count()).where(d.decision == "HOLD_FOR_REVIEW", d.resolution.is_(None)))).scalar_one()
    return envelope({"allowed": counts.get("ALLOW", 0), "step_up": counts.get("STEP_UP_MFA", 0), "held": counts.get("HOLD_FOR_REVIEW", 0), "waiting": waiting, "p95_ms": round(speed[0], 1) if speed[0] is not None else None, "incomplete": speed[1]})  # fmt: skip


@router.get("/decisions/by-ref/{external_tx_ref}")
async def decision_by_ref(external_tx_ref: str, p: Allow("fraudsense:ingest"), db: TenantDb):
    """The bank asks here whether a person has released a held payment."""
    found = await sync.lookup(p.org_id, external_tx_ref)
    if found is None:
        d = (await db.execute(select(PaymentDecision).where(PaymentDecision.external_tx_ref == external_tx_ref))).scalar_one_or_none()
        if d is None:
            raise not_found("Payment")
        effective = {"released": "ALLOW", "rejected": "HOLD_FOR_REVIEW"}.get(d.resolution or "", d.decision)
        found = {"decision": effective, "risk_score": d.risk_score, "reasons": d.reasons, "degraded": d.degraded, "evaluation_id": str(d.id), "resolution": d.resolution}  # fmt: skip
    return envelope({"external_tx_ref": external_tx_ref, **found})


@router.post("/decisions/{decision_id}/resolve")
async def resolve(decision_id: uuid.UUID, body: ResolveIn, p: Allow("fraudsense:review"), db: TenantDb):
    if body.outcome == "released":
        check_fresh_mfa(p)  # this lets money out
    d = await db.get(PaymentDecision, decision_id, with_for_update=True)
    if d is None:
        raise not_found("Payment")
    if d.decision != "HOLD_FOR_REVIEW":
        raise ApiError(409, "NOT_HELD", "This payment is not on hold.")
    if d.resolution:
        raise ApiError(409, "ALREADY_DECIDED", f"This payment was already {d.resolution}.")
    d.resolution, d.resolved_by, d.resolved_at, d.resolution_note = body.outcome, p.user_id, utcnow(), body.note
    await audit(db, f"payment.{body.outcome}", "payment_decision", d.id, **p.actor, details={"external_tx_ref": d.external_tx_ref, "amount": d.amount, "currency": d.currency, "note": body.note})  # fmt: skip
    await db.commit()
    await sync.resolved(p.org_id, d.external_tx_ref, body.outcome)
    return envelope(decision_view(d))


# --- blocked beneficiaries ------------------------------------------------------------------------------------------
def block_view(b: BeneficiaryCooldown) -> dict[str, Any]:
    return {"id": str(b.id), "beneficiary_ref": b.beneficiary_ref, "account_ref": None if b.account_ref == state.ANY_ACCOUNT else b.account_ref, "until": b.cooldown_until, "reason": b.reason, "created_at": b.created_at}  # fmt: skip


@router.get("/blocked-beneficiaries")
async def blocked(p: Allow("fraudsense:read"), db: TenantDb):
    b = BeneficiaryCooldown
    rows = (await db.execute(select(b).where((b.cooldown_until.is_(None)) | (b.cooldown_until > utcnow())).order_by(b.created_at.desc()).limit(1000))).scalars()  # fmt: skip
    return envelope([block_view(r) for r in rows])


@router.post("/blocked-beneficiaries", status_code=201)
async def block(body: BlockIn, p: Allow("fraudsense:review"), db: TenantDb):
    if find_violation(f"{body.beneficiary_ref} {body.account_ref} {body.reason}"):
        raise ApiError(422, "PII_PCI_DATA_PROHIBITED", "Use the pseudonym, not a card number.")
    values = {"cooldown_until": body.until, "reason": body.reason, "created_by": p.user_id, "created_at": utcnow()}
    stmt = insert(BeneficiaryCooldown).values(id=uuid.uuid4(), organization_id=p.org_id, account_ref=body.account_ref, beneficiary_ref=body.beneficiary_ref, is_blocked=True, **values)  # fmt: skip
    row = (await db.execute(stmt.on_conflict_do_update(constraint="uq_beneficiary_rule", set_=values).returning(BeneficiaryCooldown))).scalar_one()
    await audit(db, "payment.beneficiary_blocked", "beneficiary", row.id, **p.actor, details={"beneficiary": body.beneficiary_ref, "account": body.account_ref, "until": body.until, "reason": body.reason})  # fmt: skip
    data = block_view(row)
    await db.commit()
    await state.load_blocks(p.org_id)
    return envelope(data)


@router.delete("/blocked-beneficiaries/{block_id}")
async def unblock(block_id: uuid.UUID, p: Allow("fraudsense:review"), db: TenantDb):
    check_fresh_mfa(p)
    row = await db.get(BeneficiaryCooldown, block_id)
    if row is None:
        raise not_found("Entry")
    await db.delete(row)
    await audit(db, "payment.beneficiary_unblocked", "beneficiary", block_id, **p.actor, details={"beneficiary": row.beneficiary_ref, "account": row.account_ref})  # fmt: skip
    await db.commit()
    await state.load_blocks(p.org_id)
    return envelope({"deleted": True})


# --- possible mule rings --------------------------------------------------------------------------------------------
class RingDecision(Strict):
    status: Literal["confirmed_by_analyst", "dismissed", "open"]
    note: str = Field(min_length=10, max_length=2000)


class RingExport(Strict):
    format: Literal["json", "csv"] = "json"


def ring_view(m: MuleCluster) -> dict[str, Any]:
    return {
        "id": str(m.id), "hops": m.hops, "nodes": m.node_refs, "edges": m.edges, "signals": m.shared_signals, "total_amount": m.total_amount, "risk_score": m.risk_score, "status": m.status, "status_note": m.status_note,
        "export_status": m.export_status, "first_seen_at": m.first_seen_at, "last_seen_at": m.last_seen_at, "is_synthetic": m.is_synthetic,
    }  # fmt: skip


async def _ring(db: TenantDb, ring_id: uuid.UUID) -> MuleCluster:
    row = await db.get(MuleCluster, ring_id, with_for_update=True)
    if row is None:
        raise not_found("Group")
    return row


@router.get("/mule-clusters")
async def rings(p: Allow("fraudsense:read"), db: TenantDb, state_: Annotated[Literal["open", "confirmed_by_analyst", "dismissed", "all"], Query(alias="state")] = "open", cursor: str | None = None, limit: Limit = 25):  # fmt: skip
    m = MuleCluster
    stmt = select(m) if state_ == "all" else select(m).where(m.status == state_)
    rows, page = await paginate(db, stmt, m.risk_score, m.id, cursor, limit)
    return envelope([ring_view(r) for r in rows], page)


@router.get("/mule-clusters/signing-key")
async def signing_key(p: Allow("fraudsense:read")):
    """Give this to the other bank, so that it can check the signature of an export."""
    return envelope({"algorithm": "EdDSA or RS256, as the token header says", "public_key_pem": public_signing_key()})


@router.post("/mule-clusters/scan")
async def scan_rings(p: Allow("fraudsense:review"), response: Response, hours: Annotated[int, Query(ge=24, le=168)] = 72):
    await enforce(f"fs_rings:{p.org_id}", 6, 300, response)
    return envelope(await mules.scan(p.org_id, hours))


@router.get("/mule-clusters/{ring_id}")
async def ring(ring_id: uuid.UUID, p: Allow("fraudsense:read"), db: TenantDb):
    return envelope(ring_view(await _ring(db, ring_id)))


@router.post("/mule-clusters/{ring_id}/decision")
async def decide_ring(ring_id: uuid.UUID, body: RingDecision, p: Allow("fraudsense:review"), db: TenantDb):
    row = await _ring(db, ring_id)
    before, row.status, row.status_note, row.decided_by = row.status, body.status, body.note, p.user_id
    await audit(db, "fraudsense.ring.decided", "mule_cluster", ring_id, **p.actor, details={"before": before, "after": body.status, "note": body.note})
    return envelope(ring_view(row))


@router.post("/mule-clusters/{ring_id}/export")
async def export_ring(ring_id: uuid.UUID, body: RingExport, p: Allow("fraudsense:review"), db: TenantDb):
    """The list another bank needs to look at its own side. Only for groups that a person has confirmed."""
    from app.modules.reports.service import neutral

    check_fresh_mfa(p)
    row = await _ring(db, ring_id)
    if row.status != "confirmed_by_analyst":
        raise ApiError(409, "NOT_CONFIRMED", "A person has to confirm this group before it is shared.")
    head = {
        "format": "cybershield-mule-ring/1", "group_id": str(row.id), "created_at": utcnow().isoformat(), "currency": "INR", "risk_score": float(row.risk_score),
        "note": "Accounts are pseudonyms of the sending bank. This is a request to check, not proof of fraud.", "is_synthetic": row.is_synthetic,
    }  # fmt: skip
    if body.format == "json":
        content = json.dumps({**head, "accounts": row.node_refs, "transfers": row.edges, "findings": row.shared_signals}, sort_keys=True, default=str)
    else:
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerows([[k, neutral(v)] for k, v in head.items()])
        writer.writerow([])
        writer.writerow(["from_account", "to_account", "amount", "transfers", "first", "last"])
        writer.writerows([[neutral(e["from"]), neutral(e["to"]), e["amount"], e["count"], e["first"], e["last"]] for e in row.edges])
        content = out.getvalue()
    digest = sha256_hex(content)
    row.export_status = "exported"
    await audit(db, "fraudsense.ring.exported", "mule_cluster", ring_id, **p.actor, details={"format": body.format, "sha256": digest})
    signature = create_jwt({"sub": str(row.id), "sha256": digest}, timedelta(days=365), "mule_export")
    return envelope({"filename": f"mule-ring-{str(row.id)[:8]}.{body.format}", "content": content, "sha256": digest, "signature": signature})
