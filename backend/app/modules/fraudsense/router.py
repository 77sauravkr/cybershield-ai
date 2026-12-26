import random
import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query, Request, Response
from pydantic import Field, field_validator, model_validator
from sqlalchemy import select, update

from app.core.audit import audit, audit_now
from app.core.context import current_correlation_id, envelope, utcnow
from app.core.deps import Allow, TenantDb
from app.core.event_bus import TRANSACTIONS, get_bus
from app.core.exceptions import ApiError, not_found
from app.core.metrics import EVENTS_INGESTED
from app.core.pagination import paginate
from app.core.privacy_filter import find_violation, reject
from app.core.rate_limit import enforce
from app.db.models import ModelPrediction, ThreatAlert, TransactionMetadata
from app.modules.auth.schemas import Strict
from app.modules.fraudsense import service, simulator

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
