"""The check a bank makes before it releases a payment. Answers ALLOW, STEP_UP_MFA or HOLD_FOR_REVIEW.

A hold is a pause for a person to decide; it never says that a payment is fraud. Targets 50 ms. If the full check cannot finish
in time, the organisation's own rule for that case decides, and the answer says so."""

import asyncio
import json
import logging
import time
import uuid
from datetime import datetime, timedelta
from typing import Any, Literal

from pydantic import Field, model_validator
from redis.exceptions import RedisError
from sqlalchemy.exc import SQLAlchemyError

from app.core.context import current_correlation_id, utcnow
from app.core.event_bus import PAYMENTS, get_bus
from app.core.exceptions import ApiError
from app.core.metrics import PAYMENT_CHECK
from app.core.redis import get_redis
from app.ml.feature_extractor import fraud_features
from app.ml.registry import ready
from app.ml.rules_hybrid import context_score, hybrid_score
from app.modules.auth.schemas import Strict
from app.modules.bankshield.client_signals import rules as device_rules
from app.modules.fraudsense import state
from app.modules.fraudsense.rules import evaluate_rules
from app.modules.fraudsense.service import extra_rules

log = logging.getLogger("cybershield.payments")
Decision = Literal["ALLOW", "STEP_UP_MFA", "HOLD_FOR_REVIEW"]
RANK: dict[str, int] = {"ALLOW": 0, "STEP_UP_MFA": 1, "HOLD_FOR_REVIEW": 2}
DEADLINE = 0.040  # seconds; leaves room for reading the request and writing the answer inside 50 ms
KEEP = 86400


class PaymentPolicy(Strict):
    """Each organisation's own limits. Amounts are in INR."""

    step_up_amount: float = Field(default=50_000, ge=0, le=1e12)
    hold_amount: float = Field(default=500_000, ge=0, le=1e12)
    cooldown_hours: int = Field(default=24, ge=0, le=720)
    max_transfers_per_hour: int = Field(default=10, ge=1, le=1000)
    step_up_score: int = Field(default=70, ge=1, le=100)
    hold_score: int = Field(default=85, ge=1, le=100)
    on_timeout: Literal["allow", "step_up", "hold"] = "step_up"

    @model_validator(mode="after")
    def ordered(self) -> "PaymentPolicy":
        if self.hold_amount < self.step_up_amount:
            raise ValueError("The hold amount must not be below the step-up amount")
        if self.hold_score < self.step_up_score:
            raise ValueError("The hold score must not be below the step-up score")
        return self


def policy_of(settings: dict[str, Any]) -> PaymentPolicy:
    return PaymentPolicy(**(settings.get("payment_policy") or {}))


def _reason(code: str, text: str, effect: Decision) -> dict[str, str]:
    return {"code": code, "reason": text, "effect": effect}


def large(tx: dict[str, Any], limit: float) -> bool:
    """Limits are in INR. Another currency cannot be compared, so it counts as above the step-up amount."""
    return tx["currency"] != "INR" or tx["amount"] >= limit


def on_timeout(policy: PaymentPolicy, tx: dict[str, Any]) -> dict[str, Any]:
    decision: Decision = "ALLOW"
    if large(tx, policy.step_up_amount):
        decision = {"allow": "ALLOW", "step_up": "STEP_UP_MFA", "hold": "HOLD_FOR_REVIEW"}[policy.on_timeout]  # type: ignore[assignment]
        if decision == "STEP_UP_MFA" and tx["step_up_completed"]:
            decision = "ALLOW"
    return {"decision": decision, "risk_score": None, "reasons": [_reason("PAY_CHECK_INCOMPLETE", "The full check did not finish in time, so your rule for that case was used", decision)], "degraded": True}  # fmt: skip


async def decide(org: uuid.UUID, policy: PaymentPolicy, tx: dict[str, Any], vendor_hold: str | None) -> dict[str, Any]:
    account, beneficiary, amount, at = tx["account_pseudonym"], tx["beneficiary_pseudonym"], tx["amount"], tx["at"]
    known = await state.read(org, account, beneficiary, tx["channel"], tx["external_tx_ref"], at)
    if not known.warm:
        await state.load(org, account, beneficiary)
        known = await state.read(org, account, beneficiary, tx["channel"], tx["external_tx_ref"], at)
    known.history.pop(tx["external_tx_ref"], None)
    earlier = sorted(r for r in known.history.values() if r[0] <= at)
    fan_in = len(known.payers | {account}) if beneficiary else 0
    features = fraud_features(amount, tx["channel"], tx["beneficiary_age_hours"], at, earlier, fan_in, known.auth_risk)
    inflow = known.inflow_2h
    signals = {
        "tx_count_5m": 1.0 + sum(r[0] > at - timedelta(minutes=5) for r in earlier), "history": float(len(earlier)), "peer_ratio": amount / known.peer_median if known.peer_median else 0.0,
        "pass_through": min(amount / inflow, 1.0) if inflow >= 10_000 and amount <= inflow * 1.05 else 0.0,
    }  # fmt: skip
    hits = evaluate_rules(features) + extra_rules(features, signals)
    models = ready("fraudsense")
    prediction = models.champion.predict(features) if models and models.champion else None
    score, detail = hybrid_score(hits, prediction.anomaly if prediction else None, context_score(None))

    reasons = []
    if known.blocked:
        reasons.append(_reason("PAY_BENEFICIARY_BLOCKED", f"This beneficiary is on your block list: {known.blocked}", "HOLD_FOR_REVIEW"))  # fmt: skip
    if known.flag:
        reasons.append(_reason("PAY_APPROVAL_WARNING", known.flag, "HOLD_FOR_REVIEW"))
    if vendor_hold:
        reasons.append(_reason("PAY_VENDOR_LIMITED", vendor_hold, "HOLD_FOR_REVIEW"))
    if beneficiary:
        age = tx["beneficiary_age_hours"]
        if age is None:
            age = max(0.0, (at - known.first_paid).total_seconds() / 3600) if known.first_paid else 0.0
        if age < policy.cooldown_hours and large(tx, policy.step_up_amount):
            hold = tx["currency"] == "INR" and amount >= policy.hold_amount
            reasons.append(_reason("PAY_NEW_BENEFICIARY", f"Large transfer to a beneficiary that is less than {policy.cooldown_hours} hours old", "HOLD_FOR_REVIEW" if hold else "STEP_UP_MFA"))  # fmt: skip
    device = known.steered or next((h.reason for h in sorted(device_rules(tx.get("client_signals") or {}, None), key=lambda h: -h.score) if h.floor), None)
    if device:  # a second step does not help here: the caller on the phone asks the customer for the code
        fresh = any(r["code"] == "PAY_NEW_BENEFICIARY" for r in reasons) or beneficiary and not known.first_paid
        reasons.append(_reason("PAY_DEVICE_STEERED", device, "HOLD_FOR_REVIEW" if fresh or large(tx, policy.step_up_amount) else "STEP_UP_MFA"))  # fmt: skip
    hourly = int(features["tx_velocity_1h"])
    if hourly > policy.max_transfers_per_hour:
        reasons.append(_reason("PAY_VELOCITY", f"{hourly} transfers from this account within one hour", "HOLD_FOR_REVIEW" if hourly > 2 * policy.max_transfers_per_hour else "STEP_UP_MFA"))  # fmt: skip
    if score >= policy.step_up_score:
        effect: Decision = "HOLD_FOR_REVIEW" if score >= policy.hold_score else "STEP_UP_MFA"
        reasons += [_reason(h.code, h.reason, effect) for h in sorted(hits, key=lambda h: -h.score)[:3]] or [_reason("FS_ML_ANOMALY", "Unlike this account's usual transfers", effect)]  # fmt: skip
    decision = max((r["effect"] for r in reasons), key=RANK.__getitem__, default="ALLOW")
    if decision == "STEP_UP_MFA" and tx["step_up_completed"]:
        decision = "ALLOW"
    return {"decision": decision, "risk_score": score, "reasons": reasons, "degraded": False}


def _print(tx: dict[str, Any]) -> list[Any]:
    return [tx["account_pseudonym"], tx["beneficiary_pseudonym"], round(tx["amount"], 2), tx["currency"]]


def _effective(saved: dict[str, Any]) -> dict[str, Any]:
    """A person's answer replaces ours."""
    out = {k: saved[k] for k in ("decision", "risk_score", "reasons", "degraded", "evaluation_id", "resolution")}
    if saved["resolution"]:
        out["decision"] = "ALLOW" if saved["resolution"] == "released" else "HOLD_FOR_REVIEW"
    return out


def _key(org: uuid.UUID, ref: str) -> str:
    return f"fs:decision:{org}:{ref}"


async def evaluate(org: uuid.UUID, settings: dict[str, Any], tx: dict[str, Any], vendor: dict[str, Any] | None) -> tuple[dict[str, Any], bool]:  # fmt: skip
    """Returns the answer and whether the account still has to be loaded in the background."""
    from app.modules.vendors.runtime import check_payout

    started, policy, cold = time.perf_counter(), policy_of(settings), False
    try:
        async with asyncio.timeout(DEADLINE):
            raw = await get_redis().get(_key(org, tx["external_tx_ref"]))
            if raw:
                saved = json.loads(raw)
                if saved["print"] != _print(tx):
                    raise ApiError(409, "TX_REF_REUSED", "This reference was already used for a different payment.")
                if not (saved["decision"] == "STEP_UP_MFA" and tx["step_up_completed"] and not saved["resolution"]):
                    return {**_effective(saved), "repeated": True}, False
            vendor_hold = await check_payout(org, vendor, tx, settings) if vendor else None
            answer = await decide(org, policy, tx, vendor_hold)
    except (TimeoutError, RedisError, SQLAlchemyError, OSError) as exc:
        log.warning("payment_check_incomplete", extra={"fields": {"cause": type(exc).__name__}})
        answer, cold = on_timeout(policy, tx), True
    answer |= {"evaluation_id": str(uuid.uuid4()), "resolution": None}
    took = (time.perf_counter() - started) * 1000
    PAYMENT_CHECK.labels(answer["decision"], str(answer["degraded"]).lower()).observe(took / 1000)
    answer["latency_ms"] = round(took, 2)
    try:
        await asyncio.wait_for(_remember(org, tx, answer, vendor), 0.5)
    except (TimeoutError, RedisError, OSError):
        log.exception("payment_decision_not_recorded")  # the bank still gets its answer
    return answer, cold


async def _remember(org: uuid.UUID, tx: dict[str, Any], answer: dict[str, Any], vendor: dict[str, Any] | None) -> None:
    """Before the answer leaves, so that the next payment of a burst already sees this one. Three short Redis calls."""
    saved = {**{k: answer[k] for k in ("decision", "risk_score", "reasons", "degraded", "evaluation_id", "resolution")}, "print": _print(tx)}  # fmt: skip
    await get_redis().set(_key(org, tx["external_tx_ref"]), json.dumps(saved), ex=KEEP)
    event = {k: v for k, v in tx.items() if k not in ("at", "client_signals")} | answer | {"decided_at": utcnow().isoformat(), "vendor_id": vendor["id"] if vendor else None}  # fmt: skip
    await get_bus().publish(PAYMENTS, [{"org_id": str(org), "received_at": utcnow().isoformat(), "correlation_id": current_correlation_id(), "kind": "decision", "event": event}], str(org))  # fmt: skip
    if answer["decision"] != "HOLD_FOR_REVIEW":  # held money has not moved, so it must not shape the account's baseline
        await state.remember(org, [{"account": tx["account_pseudonym"], "beneficiary": tx["beneficiary_pseudonym"], "amount": tx["amount"], "channel": tx["channel"], "ref": tx["external_tx_ref"], "at": tx["at"]}])  # fmt: skip


async def lookup(org: uuid.UUID, ref: str) -> dict[str, Any] | None:
    raw = await get_redis().get(_key(org, ref))
    return _effective(json.loads(raw)) if raw else None


async def resolved(org: uuid.UUID, ref: str, resolution: str) -> None:
    raw = await get_redis().get(_key(org, ref))
    if raw:
        await get_redis().set(_key(org, ref), json.dumps({**json.loads(raw), "resolution": resolution}), ex=KEEP)


def moment(occurred_at: datetime) -> datetime:
    """A bank clock that runs ahead must not open a window in the future."""
    return min(occurred_at, utcnow())
