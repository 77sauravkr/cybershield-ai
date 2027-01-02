"""Fill one workspace with invented data so every screen has something to show. Every row is marked synthetic."""

import logging
import random
import uuid
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select, text

from app.core.context import utcnow
from app.core.redis import get_redis
from app.db.models import ApiEndpoint, Asset, Domain, Organization, RiskScore, ScanJob
from app.db.session import db_session
from app.modules.api_guardian.checks import OWASP
from app.modules.findings.service import Finding, store_findings

log = logging.getLogger("cybershield.seed")
AGENTS = ("Mozilla/5.0 (Windows NT 10.0) Demo/1", "Mozilla/5.0 (Macintosh) Demo/2", "Mozilla/5.0 (Linux; Android 14) Demo/3")


async def seed_sandbox(org_id: str, user_id: str | None = None) -> dict[str, Any]:
    org, redis = uuid.UUID(org_id), get_redis()
    if not await redis.set(f"seeding:{org_id}", "1", nx=True, ex=300):
        return {"status": "already_running"}
    started = utcnow()
    try:
        await redis.set(f"seed_status:{org_id}", "running", ex=86400)
        done = await _seed(org, uuid.UUID(user_id) if user_id else None)
        await redis.set(f"seed_status:{org_id}", "completed", ex=86400)
        seconds = round((utcnow() - started).total_seconds(), 1)
        log.info("sandbox_seeded", extra={"fields": {"seconds": seconds}})
        return {"status": "completed", "seconds": seconds, **done}
    except Exception:
        await redis.set(f"seed_status:{org_id}", "failed", ex=86400)
        raise
    finally:
        await redis.delete(f"seeding:{org_id}")


async def _seed(org: uuid.UUID, user: uuid.UUID | None) -> dict[str, Any]:
    from app.modules.fraudsense.service import process_transactions
    from app.modules.fraudsense.simulator import scenario
    from app.modules.intelligence_hub.correlator import correlate_org
    from app.modules.intelligence_hub.posture import forget, store_snapshot
    from app.modules.leakwatch.service import queue_scan, run_leakwatch
    from app.workers.ingest import process_events

    rng, now = random.Random(org.int), utcnow()
    async with db_session(org_id=org) as db:
        if (await db.execute(select(Asset.id).where(Asset.is_synthetic).limit(1))).first():
            return {"note": "already seeded"}
        slug = (await db.get(Organization, org)).slug
        host = f"{slug}.demo-bank.example"

        def asset(name: str, kind: str, parent: uuid.UUID | None = None, criticality: str = "high", exposure: str = "internet_facing", **meta: Any) -> Asset:  # fmt: skip
            row = Asset(id=uuid.uuid4(), organization_id=org, parent_asset_id=parent, name=name, asset_type=kind, criticality=criticality, exposure=exposure, environment="sandbox", owner_team="Demo team", metadata_json={"tags": ["demo"], **meta}, is_synthetic=True)  # fmt: skip
            db.add(row)
            return row

        platform = asset("Demo payments platform", "application", criticality="critical")
        await db.flush()
        api = asset("Demo payments API", "api_service", platform.id, "critical")
        site = asset(host, "domain", platform.id)
        asset("Demo DevOps team", "identity_group", platform.id, exposure="internal", members=["usr_demo_devops", f"devops-lead@{host}"])  # fmt: skip
        netbank = asset("Demo net banking", "application", criticality="critical")
        portal = asset("Demo partner portal", "application", criticality="medium", exposure="partner_facing")
        repo = asset("Demo portal repository", "repository", portal.id, "medium", "internal")
        await db.flush()
        domain = Domain(id=uuid.uuid4(), organization_id=org, asset_id=site.id, domain_name=host, verification_method="dns_txt", verification_token="demo", verification_status="verified", verified_at=now, is_synthetic=True)  # noqa: S106  # fmt: skip
        db.add(domain)
        await db.flush()
        base, ends = f"https://api.{host}", []
        for method, path, auth in (("GET", "/v1/accounts/{accountId}", "bearer"), ("POST", "/v1/transfers", "bearer"), ("GET", "/v1/statements/{statementId}", "bearer"), ("GET", "/v1/status", "none")):  # fmt: skip
            row = ApiEndpoint(id=uuid.uuid4(), organization_id=org, asset_id=api.id, domain_id=domain.id, method=method, path_pattern=path, base_url=base, auth_scheme=auth, is_internet_facing=True, last_scanned_at=now)  # fmt: skip
            ends.append(row)
            db.add(row)
        jobs = {}
        for engine, target, kind in (("api_guardian", api, "full_owasp_authorised"), ("securebank_auditor", repo, "dependencies")):  # fmt: skip
            jobs[engine] = ScanJob(id=uuid.uuid4(), organization_id=org, asset_id=target.id, engine=engine, job_type=kind, target_summary=f"{target.name} (demo)", authorized_by=user, status="completed", progress=100, started_at=now - timedelta(minutes=4), completed_at=now, findings_count=3, config_json={"synthetic": True, "base_url": base, "scan_profile": kind})  # fmt: skip
            db.add(jobs[engine])
        jobs["securebank_auditor"].config_json = {**jobs["securebank_auditor"].config_json, "filename": "demo-requirements.txt", "report": {"format": "requirements.txt", "source": "synthetic", "total_packages": 3, "vulnerable_packages": 2, "packages": [{"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core", "version": "2.14.1", "advisories": ["CVE-2021-44228"], "upgrade_to": "2.17.1"}, {"ecosystem": "PyPI", "name": "pyyaml", "version": "5.3", "advisories": ["CVE-2020-14343"], "upgrade_to": "5.4"}, {"ecosystem": "PyPI", "name": "requests", "version": "2.32.4", "advisories": [], "upgrade_to": None}]}}  # fmt: skip
        await db.flush()
        await store_findings(db, jobs["api_guardian"], api, [
            Finding("api", "Another customer's account can be read: GET /v1/accounts/{accountId}", "high", 81, "Check on the server that the account belongs to the signed-in customer before returning it.", "demo-bola", "AG_BOLA", owasp=OWASP[1], cvss=8.1, endpoint_id=ends[0].id, evidence={"role_a_status": 200, "role_b_status": 200, "auth_header": "[REDACTED]"}),
            Finding("api", "No rate limit on GET /v1/status", "medium", 53, "Limit requests per client and answer 429 when the limit is passed.", "demo-rate", "AG_RATE_LIMIT", owasp=OWASP[4], cvss=5.3, endpoint_id=ends[3].id, evidence={"requests": 30, "throttled": 0}),
            Finding("api", "Security headers are missing", "low", 31, "Send Strict-Transport-Security and X-Content-Type-Options.", "demo-headers", "AG_HEADERS", owasp=OWASP[8], cvss=3.1, evidence={"missing": ["strict-transport-security"]}),
        ], complete=False)  # fmt: skip
        await store_findings(db, jobs["securebank_auditor"], repo, [
            Finding("cve", "log4j-core 2.14.1: remote code execution (CVE-2021-44228)", "critical", 100, "Upgrade org.apache.logging.log4j:log4j-core to 2.17.1 or later.", "demo-log4j", "SBA_KEV_CVE", cve_id="CVE-2021-44228", package="org.apache.logging.log4j:log4j-core", installed="2.14.1", fixed="2.17.1", cvss=10.0, kev=True),
            Finding("cve", "PyYAML 5.3: unsafe loading (CVE-2020-14343)", "critical", 88, "Upgrade PyYAML to 5.4 or later.", "demo-pyyaml", "SBA_CVE", cve_id="CVE-2020-14343", package="pyyaml", installed="5.3", fixed="5.4", cvss=9.8),
            Finding("iac_misconfig", "Storage bucket allows public reads", "high", 72, "Block public access on the bucket and serve files through signed links.", "demo-bucket", "SBA_MISCONFIG", evidence={"scanner": "builtin_config", "resource": "aws_s3_bucket.demo", "file": "main.tf", "line": 12}),
        ], complete=False)  # fmt: skip
        for days in range(30, 0, -1):  # a believable past, so the trend line is not one dot
            score = round(min(95, max(12, 34 + (30 - days) * 0.9 + rng.uniform(-5, 5))), 1)
            db.add(RiskScore(organization_id=org, entity_type="organization", entity_ref=str(org), engine_scope="enterprise", score=score, risk_level="medium" if score >= 40 else "low", contributing_factors=[{"synthetic": True}], calculated_at=now - timedelta(days=days)))  # fmt: skip

    await run_leakwatch(str(org), str(domain.id), await queue_scan(org, domain, user))
    events = _sign_ins(org, now, rng, platform.name, netbank.name)
    for at in range(0, len(events), 200):
        await process_events(org, events[at : at + 200])
    transfers: list[dict[str, Any]] = []
    victim = "acct_demo_7f31c2"
    for name, account in (("account_takeover", victim), ("structuring", None), ("mule_fan_in", None), ("normal", None), ("normal", None)):  # fmt: skip
        transfers += scenario(name, now, rng, account)
    for item in transfers:
        item["asset_name"] = netbank.name
    transfers.sort(key=lambda t: t["occurred_at"])
    await process_transactions(org, [_wrap(org, t, now) for t in transfers])
    await _banking(org, now, netbank.id)
    await _fusion(org, now, domain.id, host, transfers[-1]["asset_name"])
    cases = await correlate_org(org)
    await store_snapshot(org)
    await forget(org)
    return {"events": len(events), "transactions": len(transfers), "correlated_cases": len({c["incident_id"] for c in cases if c["incident_id"]})}  # fmt: skip


async def _fusion(org: uuid.UUID, now: datetime, domain: uuid.UUID, host: str, asset: str) -> None:
    """A small mule ring, an API nobody wrote down, two imitated addresses and alerts from other tools."""
    from app.db.models import LookalikeDomain
    from app.modules.api_guardian.runtime import process_runtime
    from app.modules.fraudsense import mules
    from app.modules.fraudsense.service import process_transactions
    from app.modules.integrations.external import normalise, process_external

    def pay(a: str, b: str, amount: float, minutes: int) -> dict[str, Any]:
        event = {"external_tx_ref": f"syn_{uuid.uuid4().hex[:16]}", "account_pseudonym": a, "beneficiary_pseudonym": b, "amount": amount, "currency": "INR", "channel": "imps_api", "beneficiary_age_hours": 40.0, "occurred_at": (now - timedelta(minutes=minutes)).isoformat(), "is_synthetic": True}  # fmt: skip
        return _wrap(org, event, now)

    ring = ["acct_demo_ring1", "acct_demo_ring2", "acct_demo_ring3"]
    await process_transactions(org, [pay(ring[0], ring[1], 84_000, 200), pay(ring[1], ring[2], 82_500, 150), pay(ring[2], ring[0], 80_000, 95)])
    await mules.scan(org)
    at = (now - timedelta(minutes=12)).isoformat()
    calls = [("GET", "/v1/accounts/{id}", 200), ("GET", "/internal/export/customers", 200), ("POST", "/v1/beta-offers", 201)]
    await process_runtime(org, [{**_wrap(org, {"method": m, "path": path, "status": code, "host": f"api.{host}", "occurred_at": at, "ids": ""}, now), "synthetic": True} for m, path, code in calls])  # fmt: skip
    async with db_session(org_id=org) as db:
        slug = host.split(".")[0]
        for name, why, score in ((f"{slug}-kyc-update.example", "Your name together with 'kyc'", 86), (f"{slug}.demo-bank.example.secure-check.example", "Starts with your full address and ends somewhere else", 92)):  # fmt: skip
            db.add(LookalikeDomain(id=uuid.uuid4(), organization_id=org, source_domain_id=domain, lookalike_domain=name, reason=why, score=score, issuer_ca="Demo CA", certificate_from=now - timedelta(days=2), detected_at=now, is_synthetic=True))  # fmt: skip
    found = normalise("pam", [{"id": "demo-pam-1", "at": at, "actor": "dba_demo_2", "action": "select", "database": asset, "rows": 180_000}])
    await process_external(org, [{**_wrap(org, item, now), "source": "pam", "synthetic": True} for item in found])


async def _banking(org: uuid.UUID, now: datetime, asset: uuid.UUID) -> None:
    """Two vendors, a corporate payment whose one-time code was skipped, and a few answers of the payment check."""
    from app.db.models import VendorPartner
    from app.modules.bankshield.workflow import process_workflow
    from app.modules.fraudsense.decisions import store_decisions

    async with db_session(org_id=org) as db:
        today = now.date()
        db.add(VendorPartner(id=uuid.uuid4(), organization_id=org, name="Demo payout partner", slug="demo-payout-partner", risk_tier="high", linked_asset_ids=[str(asset)], hourly_payout_cap=2_500_000, hourly_api_cap=5000, active_from_hour=7, active_to_hour=22, sla_attested_at=today - timedelta(days=120), vapt_valid_until=today - timedelta(days=12)))  # fmt: skip
        db.add(VendorPartner(id=uuid.uuid4(), organization_id=org, name="Demo KYC service", slug="demo-kyc-service", risk_tier="medium", hourly_api_cap=2000, sla_attested_at=today - timedelta(days=30), vapt_valid_until=today + timedelta(days=200)))  # fmt: skip

    def step(kind: str, ref: str, actor: str, minutes: int, device: str, **extra: Any) -> dict[str, Any]:
        event = {"external_event_id": f"syn_{uuid.uuid4().hex[:20]}", "step_type": kind, "tx_ref": ref, "actor_ref": actor, "account_ref": "corp_demo_4410", "device_fingerprint_hash": device * 64, "source_ip": "198.51.100.40", "occurred_at": (now - timedelta(minutes=minutes)).isoformat(), "is_synthetic": True, **extra}  # fmt: skip
        return {**_wrap(org, event, now), "kind": "workflow"}

    await process_workflow(org, [
        step("maker_created", "pay_demo_1001", "corp_demo_maker", 300, "a", amount=240_000, currency="INR"), step("otp_challenge_passed", "pay_demo_1001", "corp_demo_checker", 296, "b"), step("checker_approved", "pay_demo_1001", "corp_demo_checker", 295, "b"),
        step("maker_created", "pay_demo_1002", "corp_demo_maker", 50, "a", amount=1_850_000, currency="INR"), step("otp_challenge_bypassed", "pay_demo_1002", "corp_demo_checker", 47, "a"), step("checker_approved", "pay_demo_1002", "corp_demo_checker", 46, "a"),
    ])  # fmt: skip
    answers = (
        ("acct_demo_55aa10", "ben_demo_rent", 18_000, "ALLOW", 9.4, []),
        ("acct_demo_19be04", "ben_demo_new1", 72_000, "STEP_UP_MFA", 31.0, [("PAY_NEW_BENEFICIARY", "Large transfer to a beneficiary that is less than 24 hours old")]),
        ("corp_demo_4410", "ben_demo_new2", 1_850_000, "HOLD_FOR_REVIEW", 64.0, [("PAY_APPROVAL_WARNING", "The one-time code was skipped shortly before the approval"), ("PAY_NEW_BENEFICIARY", "Large transfer to a beneficiary that is less than 24 hours old")]),
    )  # fmt: skip
    await store_decisions(org, [{"event": {
        "external_tx_ref": "pay_demo_1002" if who.startswith("corp") else f"syn_{uuid.uuid4().hex[:16]}", "account_pseudonym": who, "beneficiary_pseudonym": to, "amount": amount, "currency": "INR", "channel": "imps_api", "decision": decision, "risk_score": score,
        "reasons": [{"code": c, "reason": r, "effect": decision} for c, r in why], "degraded": False, "latency_ms": 8.5, "evaluation_id": str(uuid.uuid4()), "vendor_id": None, "is_synthetic": True, "decided_at": (now - timedelta(minutes=40)).isoformat(),
    }} for who, to, amount, decision, score, why in answers])  # fmt: skip


def _wrap(org: uuid.UUID, event: dict[str, Any], now: datetime) -> dict[str, Any]:
    return {"org_id": str(org), "received_at": now.isoformat(), "correlation_id": "seed", "event": event}


def _sign_ins(org: uuid.UUID, now: datetime, rng: random.Random, platform: str, netbank: str) -> list[dict[str, Any]]:
    out = []

    def add(kind: str, actor: str, ip: str, at: datetime, asset: str, agent: str = AGENTS[0], mfa: bool = True) -> None:
        event = {"external_event_id": f"syn_{uuid.uuid4().hex[:20]}", "event_type": kind, "actor_ref": actor, "source_ip": ip, "user_agent": agent, "mfa_used": mfa, "occurred_at": at.isoformat(), "asset_name": asset, "attributes": {}, "is_synthetic": True}  # fmt: skip
        out.append(_wrap(org, event, now))

    people = [("usr_demo_devops", platform), ("usr_demo_ops1", platform), ("usr_demo_ops2", platform), ("acct_demo_7f31c2", netbank), ("acct_demo_19be04", netbank), ("acct_demo_55aa10", netbank)]  # fmt: skip
    for index, (actor, asset) in enumerate(people):
        for day in range(12, 0, -1):
            at = now - timedelta(days=day, minutes=rng.randrange(0, 240))
            add("login_success", actor, f"198.51.100.{index * 30 + 3}", at, asset, AGENTS[index % 3])
    # An exposed DevOps identity: many failures from a Tor exit, then a success from another country.
    for i in range(12):
        add("login_failed", "usr_demo_devops", "203.0.113.7", now - timedelta(minutes=38, seconds=-9 * i), platform, "curl/8.5 Demo", False)  # fmt: skip
    add("login_success", "usr_demo_devops", "198.51.100.3", now - timedelta(minutes=70), platform, AGENTS[0])
    add("login_success", "usr_demo_devops", "203.0.113.7", now - timedelta(minutes=34), platform, "curl/8.5 Demo", False)
    # Credential stuffing against net banking.
    for i in range(14):
        add("login_failed", f"acct_demo_st{i:02d}", "203.0.113.70", now - timedelta(minutes=55, seconds=-7 * i), netbank, "python-requests/2 Demo", False)  # fmt: skip
    # A customer account is taken over shortly before the large transfer.
    add("login_success", "acct_demo_7f31c2", "198.51.100.93", now - timedelta(minutes=80), netbank, AGENTS[0])
    add("login_success", "acct_demo_7f31c2", "203.0.113.100", now - timedelta(minutes=22), netbank, "Mozilla/5.0 (X11) Demo/9", False)  # fmt: skip
    return out


async def seed_indicators() -> None:
    """Demo indicators from ranges reserved for documentation; they can never match a real address."""
    async with db_session() as db:
        for value, score, tags in (("203.0.113.7", 95, ["tor_exit"]), ("203.0.113.70", 82, ["credential_stuffing"]), ("203.0.113.100", 60, ["vpn"])):  # fmt: skip
            await db.execute(text("INSERT INTO threat_indicators (ioc_type, value, source, reputation_score, tags, is_synthetic) VALUES ('ip', :v, 'demo_feed', :s, CAST(:t AS jsonb), true) ON CONFLICT DO NOTHING"), {"v": value, "s": score, "t": str(tags).replace("'", '"')})  # fmt: skip
