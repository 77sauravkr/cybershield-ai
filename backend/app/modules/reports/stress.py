"""Plays known attacks against this organisation's own detection and reports which of them raise the alarm.

Everything is made up, marked as synthetic, and removed again at the end. Nothing leaves the platform: no person is notified, no
webhook is called and no real account is used. It tests our rules, not the bank's own systems."""

import logging
import random
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import delete, select, text

from app.core.context import utcnow
from app.core.redis import get_redis
from app.db.models import ThreatAlert
from app.db.session import db_session
from app.modules.fraudsense import mules, state, sync
from app.modules.fraudsense.simulator import scenario as transfers
from app.modules.intelligence_hub.correlator import AssetMap, Signal, find_clusters
from app.modules.vendors import runtime as vendor_runtime

log = logging.getLogger("cybershield.stress")
DELHI, MOSCOW = {"lat": 28.61, "lon": 77.2, "country": "IN", "asn": 64500}, {"lat": 55.75, "lon": 37.61, "country": "RU", "asn": 64510}


class Busy(Exception):
    pass


@dataclass
class Stage:
    org: uuid.UUID
    tag: str
    now: datetime

    def wrap(self, event: dict[str, Any], **extra: Any) -> dict[str, Any]:
        return {"org_id": str(self.org), "received_at": self.now.isoformat(), "correlation_id": self.tag, "event": event, "synthetic": True, **extra}

    def ago(self, minutes: float) -> str:
        return (self.now - timedelta(minutes=minutes)).isoformat()

    def who(self, name: str) -> str:
        return f"acct_{self.tag}_{name}"

    # --- sign-ins
    def login(self, kind: str, who: str, minutes: float, ip: str = "198.51.100.20", agent: str = "Stress/1", mfa: bool = True, geo: dict[str, Any] | None = None, **attributes: Any) -> dict[str, Any]:  # fmt: skip
        return self.wrap({"external_event_id": uuid.uuid4().hex, "event_type": kind, "actor_ref": who, "source_ip": ip, "user_agent": agent, "mfa_used": mfa, "occurred_at": self.ago(minutes), "attributes": {**attributes, "geo": geo or DELHI}, "is_synthetic": True})  # fmt: skip

    async def logins(self, *events: dict[str, Any]) -> None:
        from app.workers.ingest import process_events

        await process_events(self.org, list(events))

    # --- payments
    def tx(self, account: str, beneficiary: str, amount: float, minutes: float, age: float | None = 900.0) -> dict[str, Any]:
        return {"external_tx_ref": f"{self.tag}_{uuid.uuid4().hex[:12]}", "account_pseudonym": account, "beneficiary_pseudonym": beneficiary, "amount": amount, "currency": "INR", "channel": "imps_api", "beneficiary_age_hours": age, "occurred_at": self.ago(minutes), "is_synthetic": True}  # fmt: skip

    async def pay(self, *rows: dict[str, Any]) -> None:
        from app.modules.fraudsense.service import process_transactions

        await process_transactions(self.org, [self.wrap(r) for r in sorted(rows, key=lambda r: r["occurred_at"])])

    async def play(self, name: str) -> None:
        rows = transfers(name, self.now, random.Random(7), self.who(name))  # noqa: S311
        for r in rows:
            r["external_tx_ref"] = f"{self.tag}_{uuid.uuid4().hex[:12]}"
            if "mule" in (r["beneficiary_pseudonym"] or ""):
                r["beneficiary_pseudonym"] = self.who("collector")
        await self.pay(*rows)

    async def ask(self, account: str, beneficiary: str, amount: float, hold: str | None = None, **extra: Any) -> set[str]:
        """The payment check itself, without storing its answer."""
        tx = self.tx(account, beneficiary, amount, 0, extra.pop("age", None)) | {"at": self.now, "step_up_completed": False, **extra}
        answer = await sync.decide(self.org, sync.PaymentPolicy(), tx, hold)
        return {r["code"] for r in answer["reasons"]} if answer["decision"] != "ALLOW" else set()

    # --- corporate approvals
    async def approval(self, *steps: tuple[str, str, str, dict[str, Any]], ref: str | None = None, account: str | None = None) -> None:
        from app.modules.bankshield.workflow import process_workflow

        ref = ref or f"{self.tag}_{uuid.uuid4().hex[:8]}"
        rows = [{"external_event_id": uuid.uuid4().hex, "step_type": kind, "tx_ref": ref, "actor_ref": who, "account_ref": account or self.who("corp"), "device_fingerprint_hash": device * 64 if device else None, "occurred_at": self.ago(10 - i), "is_synthetic": True, **extra} for i, (kind, who, device, extra) in enumerate(steps)]  # fmt: skip
        await process_workflow(self.org, [self.wrap(r) for r in rows])

    async def external(self, source: str, *events: dict[str, Any]) -> None:
        from app.modules.integrations.external import normalise, process_external

        await process_external(self.org, [self.wrap(i, source=source) for i in normalise(source, list(events))])

    async def traffic(self, *calls: tuple[str, str, int, str]) -> None:
        from app.modules.api_guardian.runtime import process_runtime

        await process_runtime(self.org, [self.wrap({"method": m, "path": p, "status": s, "host": f"{self.tag}.invalid", "actor_ref": self.who("caller"), "ids": i, "occurred_at": self.ago(1)}) for m, p, s, i in calls])  # fmt: skip


Play = Callable[[Stage], Awaitable[set[str] | None]]


@dataclass
class Attack:
    code: str
    title: str
    area: str
    expect: frozenset[str]
    play: Play


ATTACKS: list[Attack] = []


def attack(title: str, area: str, *expect: str) -> Callable[[Play], Play]:
    def add(play: Play) -> Play:
        ATTACKS.append(Attack(f"SIM-{len(ATTACKS) + 1:02d}", title, area, frozenset(expect), play))
        return play

    return add


SIGN, PAYS, CORP, APIS, INFRA = "Sign-in", "Payments", "Corporate approvals", "APIs and vendors", "Systems and cloud"


@attack("Password guessing against one account", SIGN, "BS_BRUTE_FORCE_ACCOUNT")
async def _(s: Stage) -> None:
    await s.logins(*(s.login("login_failed", s.who("guess"), 5 - i / 10, mfa=False) for i in range(14)))


@attack("Credential stuffing storm from one address", SIGN, "BS_CREDENTIAL_STUFFING_IP")
async def _(s: Stage) -> None:
    await s.logins(*(s.login("login_failed", s.who(f"st{i}"), 5 - i / 10, ip="198.51.100.77", mfa=False) for i in range(16)))


@attack("Guessed password finally works", SIGN, "BS_SUCCESS_AFTER_BURST")
async def _(s: Stage) -> None:
    who = s.who("burst")
    await s.logins(*(s.login("login_failed", who, 9 - i / 10, mfa=False) for i in range(8)), s.login("login_success", who, 7, mfa=False))


@attack("Impossible travel", SIGN, "BS_IMPOSSIBLE_TRAVEL")
async def _(s: Stage) -> None:
    await s.logins(s.login("login_success", s.who("fly"), 50), s.login("login_success", s.who("fly"), 20, ip="198.51.100.200", geo=MOSCOW))


@attack("Stolen session used from another device", SIGN, "BS_SESSION_HIJACK_INDICATOR")
async def _(s: Stage) -> None:
    sid = uuid.uuid4().hex
    await s.logins(s.login("session_activity", s.who("sess"), 9, session_id_hash=sid), s.login("session_activity", s.who("sess"), 5, ip="198.51.100.66", agent="Other/9", session_id_hash=sid))


@attack("Two-step verification switched off", SIGN, "BS_MFA_DISABLED")
async def _(s: Stage) -> None:
    await s.logins(s.login("mfa_disabled", s.who("mfa"), 4))


@attack("One device signs in to many accounts", SIGN, "BS_DEVICE_FANOUT")
async def _(s: Stage) -> None:
    await s.logins(*(s.login("login_success", s.who(f"fan{i}"), 8 - i / 10, agent=f"Farm/{s.tag}", ip="198.51.100.90") for i in range(9)))


@attack("Caller steers the customer's phone", SIGN, "BS_PASTED_WHILE_STEERED", "BS_REMOTE_ACCESS")
async def _(s: Stage) -> None:
    from app.modules.bankshield.client_signals import process_client_signals

    await process_client_signals(s.org, [s.wrap({"actor_ref": s.who("steer"), "signals": {"remote_access_active": True, "account_number_pasted": True}, "occurred_at": s.ago(2), "is_synthetic": True})])  # fmt: skip


@attack("Account takeover, then a large transfer", PAYS, "FS_AMOUNT_ZSCORE", "FS_NEW_BENEFICIARY_HIGH_RATIO", "FS_ML_ANOMALY", "FS_AUTH_RISK_LINKED")
async def _(s: Stage) -> None:
    await s.play("account_takeover")


@attack("Transfers just under a reporting limit", PAYS, "FS_STRUCTURING")
async def _(s: Stage) -> None:
    await s.play("structuring")


@attack("Burst of small transfers", PAYS, "FS_VELOCITY_1H", "FS_VELOCITY_5M")
async def _(s: Stage) -> None:
    await s.play("velocity_burst")


@attack("Silent account wakes up and pays out", PAYS, "FS_DORMANT_REACTIVATION", "FS_AMOUNT_ZSCORE", "FS_NEW_BENEFICIARY_HIGH_RATIO")
async def _(s: Stage) -> None:
    await s.play("dormant_reactivation")


@attack("Mule account collects from many", PAYS, "FS_MULE_FAN_IN")
async def _(s: Stage) -> None:
    await s.play("mule_fan_in")


@attack("Money passes straight through", PAYS, "FS_PASS_THROUGH")
async def _(s: Stage) -> None:
    await s.pay(s.tx(s.who("src"), s.who("pass"), 90_000, 60), s.tx(s.who("pass"), s.who("out"), 86_000, 20))


@attack("Mule ring: money goes round three accounts", PAYS, "FS_MULE_RING")
async def _(s: Stage) -> None:
    a, b, c = s.who("r1"), s.who("r2"), s.who("r3")
    await s.pay(s.tx(a, b, 70_000, 90), s.tx(b, c, 69_000, 60), s.tx(c, a, 68_000, 30))
    await mules.scan(s.org, 24)


@attack("Large payment to a brand-new beneficiary is held", PAYS, "PAY_NEW_BENEFICIARY")
async def _(s: Stage) -> set[str]:
    return await s.ask(s.who("fresh"), s.who("unknown"), 700_000)


@attack("Payment while the phone is being steered is held", PAYS, "PAY_DEVICE_STEERED")
async def _(s: Stage) -> set[str]:
    return await s.ask(s.who("victim"), s.who("caller"), 9_000, client_signals={"remote_access_active": True})


@attack("Rapid drain is stopped before it empties the account", PAYS, "PAY_VELOCITY")
async def _(s: Stage) -> set[str]:
    who = s.who("drain")
    await state.load(s.org, who, s.who("sink"))
    await state.remember(s.org, [{"account": who, "beneficiary": s.who("sink"), "amount": 4_000, "channel": "imps_api", "ref": f"{s.tag}_d{i}", "at": s.now - timedelta(seconds=20 * i)} for i in range(25)])  # fmt: skip
    return await s.ask(who, s.who("sink"), 4_000, age=900.0)


@attack("One person makes and approves a payment", CORP, "BS_MC_SAME_PERSON")
async def _(s: Stage) -> None:
    await s.approval(("maker_created", "maker", "a", {"amount": 50_000}), ("otp_challenge_passed", "maker", "a", {}), ("checker_approved", "maker", "a", {}))  # fmt: skip


@attack("Maker and checker share one device", CORP, "BS_MC_SAME_DEVICE")
async def _(s: Stage) -> None:
    await s.approval(("maker_created", "maker", "c", {"amount": 50_000}), ("otp_challenge_passed", "checker", "c", {}), ("checker_approved", "checker", "c", {}))  # fmt: skip


@attack("One-time code skipped in the payment portal", CORP, "BS_MC_OTP_BYPASSED")
async def _(s: Stage) -> None:
    await s.approval(("maker_created", "maker", "a", {"amount": 50_000}), ("otp_challenge_bypassed", "checker", "b", {}), ("checker_approved", "checker", "b", {}))  # fmt: skip


@attack("Limit raised just before a payout", CORP, "BS_MC_CHANGE_BEFORE_PAYOUT")
async def _(s: Stage) -> None:
    corp = s.who("corp2")
    await s.approval(("limit_modified", "admin", "d", {"amount": 5e7}), account=corp)
    await s.approval(("maker_created", "maker", "a", {"amount": 50_000}), ("otp_challenge_passed", "checker", "b", {}), ("checker_approved", "checker", "b", {}), account=corp)  # fmt: skip


@attack("Vendor drains money over its hourly limit", APIS, "PAY_VENDOR_LIMITED")
async def _(s: Stage) -> set[str]:
    vendor = {"id": str(uuid.uuid4()), "name": "Simulated vendor", "payout_cap": 100_000, "api_cap": None, "from_hour": None, "to_hour": None, "tz": "UTC", "limited_until": None, "limit_reason": None}  # fmt: skip
    hold = None
    for _ in range(4):
        hold = await vendor_runtime.check_payout(s.org, vendor, s.tx(s.who("v"), s.who("w"), 40_000, 0), {}) or hold
    return await s.ask(s.who("v"), s.who("w"), 1_000, hold, age=900.0) if hold else set()


@attack("Somebody walks through other customers' account numbers", APIS, "AG_RUNTIME_BOLA")
async def _(s: Stage) -> None:
    await s.traffic(*(("GET", "/v1/accounts/{id}", 200, uuid.uuid4().hex[:16]) for _ in range(60)))


@attack("Forgotten debug API answers", APIS, "AG_SHADOW_API")
async def _(s: Stage) -> None:
    await s.traffic(("GET", "/internal/debug/heap", 200, ""))


@attack("Bot flood at the firewall", INFRA, "BS_EDGE_BOT_FLOOD")
async def _(s: Stage) -> None:
    await s.external("cloudflare_waf", *({"Action": "block", "ClientIP": "198.51.100.9", "ClientRequestHost": f"{s.tag}.invalid", "Datetime": s.ago(1)} for _ in range(220)))  # fmt: skip


@attack("Ransomware behaviour on a server", INFRA, "EDR_RANSOMWARE")
async def _(s: Stage) -> None:
    await s.external("defender_endpoint", {"id": s.tag, "title": "Ransomware behaviour detected in the file system", "severity": "High", "alertCreationTime": s.ago(1), "computerDnsName": f"{s.tag}.invalid"})  # fmt: skip


@attack("Cloud audit log switched off", INFRA, "CLOUD_IAM_CHANGE")
async def _(s: Stage) -> None:
    await s.external("aws_cloudtrail", {"eventID": s.tag, "eventName": "StopLogging", "eventSource": "cloudtrail.amazonaws.com", "eventTime": s.ago(1)})


@attack("Administrator copies the customer database", INFRA, "PAM_BULK_EXPORT")
async def _(s: Stage) -> None:
    await s.external("pam", {"id": s.tag, "at": s.ago(1), "actor": s.who("dba"), "action": "select", "database": f"{s.tag}.invalid", "rows": 900_000})


@attack("Exploited weakness and sign-in attack on one system", INFRA, "CORR-003")
async def _(s: Stage) -> set[str]:
    """The joining of signals, tried on its own so that no case is opened."""
    from app.db.models import Asset

    asset = Asset(id=uuid.uuid4(), name="Simulated system", parent_asset_id=None, metadata_json={})
    pair = [Signal(kind, uuid.uuid4(), engine, rule, 90, "high", rule, s.now - timedelta(minutes=m), True, asset_id=asset.id, group=asset.id) for kind, engine, rule, m in (("vulnerability", "securebank_auditor", "SBA_KEV_CVE", 30), ("threat_alert", "bankshield", "BS_CREDENTIAL_STUFFING_IP", 5))]  # fmt: skip
    return {c.rule.code for c in find_clusters(pair, AssetMap([asset]))}


async def _new_alerts(org: uuid.UUID, known: set[uuid.UUID], since: datetime) -> dict[uuid.UUID, set[str]]:
    """Alerts since then, each with every rule that took part and not only the strongest one."""
    a = ThreatAlert
    async with db_session(org_id=org) as db:
        rows = (await db.execute(select(a.id, a.rule_code, a.explanation_json["rule_hits"]).where(a.is_synthetic, a.last_seen_at >= since - timedelta(hours=6)))).all()
    return {i: {rule} | {h["code"] for h in hits or []} for i, rule, hits in rows if i not in known}


CLEAN = (
    "DELETE FROM model_predictions WHERE organization_id = app_current_org_id() AND subject_id IN (SELECT id FROM transactions_metadata WHERE is_synthetic AND external_tx_ref LIKE :mine UNION SELECT id FROM security_events WHERE is_synthetic AND actor_ref LIKE :mine)",
    "DELETE FROM transactions_metadata WHERE is_synthetic AND external_tx_ref LIKE :mine AND organization_id = app_current_org_id()",
    "DELETE FROM security_events WHERE is_synthetic AND (actor_ref LIKE :mine OR normalized_attributes->>'external_tx_ref' LIKE :mine) AND organization_id = app_current_org_id()",
    "DELETE FROM workflow_audit_events WHERE is_synthetic AND (account_ref LIKE :mine OR tx_ref LIKE :mine) AND organization_id = app_current_org_id()",
    "DELETE FROM risk_scores WHERE entity_ref LIKE :mine AND organization_id = app_current_org_id()",
    "DELETE FROM mule_clusters WHERE is_synthetic AND node_refs::text LIKE :mine AND organization_id = app_current_org_id()",
    "DELETE FROM discovered_shadow_apis WHERE host LIKE :mine AND organization_id = app_current_org_id()",
)


async def run(org: uuid.UUID) -> list[dict[str, Any]]:
    redis, tag = get_redis(), f"sim{uuid.uuid4().hex[:8]}"
    # The same lock as filling a demo workspace: while it is held, synthetic alerts notify nobody.
    if not await redis.set(f"seeding:{org}", "1", nx=True, ex=600):
        raise Busy
    await redis.set(f"simulating:{org}", "1", ex=600)  # no cases from made-up alerts
    started, known, mine, results = utcnow(), set(await _new_alerts(org, set(), utcnow())), [], []
    try:
        for a in ATTACKS:
            clock, error = time.perf_counter(), None
            stage = Stage(org, f"{tag}{a.code[-2:]}", utcnow())
            try:
                found = await a.play(stage) or set()
            except Exception as exc:
                log.exception("simulation_failed", extra={"fields": {"attack": a.code}})
                found, error = set(), type(exc).__name__
            fresh = await _new_alerts(org, known | set(mine), started)
            mine += list(fresh)
            found = found.union(*fresh.values())
            results.append({"code": a.code, "title": a.title, "area": a.area, "caught": bool(found & a.expect), "expected": sorted(a.expect), "seen": sorted(found), "error": error, "ms": round((time.perf_counter() - clock) * 1000)})  # fmt: skip
    finally:
        async with db_session(org_id=org) as db:
            if mine:
                await db.execute(delete(ThreatAlert).where(ThreatAlert.id.in_(mine)))
            for statement in CLEAN:
                await db.execute(text(statement), {"mine": f"%{tag}%"})
        await redis.delete(f"seeding:{org}", f"simulating:{org}")
    return results
