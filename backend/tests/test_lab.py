"""Signals from the customer's device, decoys, the attack simulation, the CERT-In draft and own encryption keys."""

import json
import uuid
from datetime import UTC, datetime

import pytest
from botocore.exceptions import ClientError
from sqlalchemy import text

from app.core import deps, security
from app.core.config import get_settings
from app.core.event_bus import PAYMENTS
from app.core.redis import get_redis
from app.core.signature import signed_headers
from app.db.session import db_session
from app.ml.registry import warm_up
from app.modules.bankshield.client_signals import rules
from app.modules.fraudsense import sync
from app.modules.intelligence_hub.correlator import correlate_org
from app.modules.reports import stress
from app.workers.ingest import drain
from tests.conftest import login_event, make_client, make_tenant


@pytest.fixture(scope="module")
async def bank(app):
    await warm_up("fraudsense")
    return await make_tenant(app)


@pytest.fixture(autouse=True)
def patient(monkeypatch):
    monkeypatch.setattr(sync, "DEADLINE", 5)


async def send(app, key: str, path: str, body: dict, status: int = 202, ip: str = "203.0.113.50") -> dict:
    async with make_client(app, ip) as c:
        r = await c.post(f"/api/v1{path}", json=body, headers={"X-API-Key": key})
        assert r.status_code == status, r.text[:400]
        return r.json()


def now() -> str:
    return datetime.now(UTC).isoformat()


# --- signals from the device ----------------------------------------------------------------------------------------
def codes(signals: dict, usual=None) -> set[str]:
    return {h.code for h in rules(signals, usual)}


def test_device_rules():
    assert codes({}) == set() and codes({"account_number_pasted": True}) == set()  # people paste account numbers every day
    assert codes({"typing_cadence_var": 0.5}) == set()
    assert codes({"remote_access_active": True, "account_number_pasted": True}) == {"BS_REMOTE_ACCESS", "BS_PASTED_WHILE_STEERED"}
    assert codes({"typing_cadence_var": 0.01}) == {"BS_TYPING_ROBOT"}
    steady = (20, 0.5, 20 * 0.05**2)
    assert codes({"typing_cadence_var": 0.55}, steady) == set()
    assert codes({"typing_cadence_var": 1.6}, steady) == {"BS_TYPING_CHANGED"}
    assert codes({"typing_cadence_var": 1.6}, (3, 0.5, 0.01)) == set()  # too little known about this customer


async def test_steered_session_raises_an_alert_and_holds_the_payment(app, bank):
    key, who = await bank.key("bankshield:ingest", "fraudsense:ingest"), f"acct_{uuid.uuid4().hex[:8]}"
    pay = lambda **x: {"external_tx_ref": uuid.uuid4().hex, "account_pseudonym": who, "beneficiary_pseudonym": "ben_caller", "amount": 9000, "currency": "INR", "channel": "upi", "occurred_at": now(), **x}  # noqa: E731
    assert (await send(app, key, "/fraudsense/evaluate-sync", pay(), 200))["data"]["decision"] == "ALLOW"
    inline = (await send(app, key, "/fraudsense/evaluate-sync", pay(beneficiary_pseudonym="ben_new", client_signals={"remote_access_active": True}, step_up_completed=True), 200))["data"]
    assert inline["decision"] == "HOLD_FOR_REVIEW" and "PAY_DEVICE_STEERED" in {r["code"] for r in inline["reasons"]}
    await send(app, key, "/bankshield/client-signals", {"events": [{"actor_ref": who, "remote_access_active": True, "account_number_pasted": True, "occurred_at": now()}]})
    await drain(PAYMENTS)
    alerts = (await bank.owner.get(f"/bankshield/alerts?actor_ref={who}"))["data"]
    assert alerts[0]["rule_code"] == "BS_PASTED_WHILE_STEERED" and "Call the customer back" in alerts[0]["description"]
    later = (await send(app, key, "/fraudsense/evaluate-sync", pay(beneficiary_pseudonym="ben_other", step_up_completed=True), 200))["data"]
    assert later["decision"] == "HOLD_FOR_REVIEW"  # the code is no help: the caller asks for it
    found = {c["rule"] for c in await correlate_org(uuid.UUID(bank.id))}
    await drain(PAYMENTS)
    found |= {c["rule"] for c in await correlate_org(uuid.UUID(bank.id))}
    assert "CORR-015" in found


@pytest.mark.parametrize("extra", [{"keystrokes": "hunter2"}, {"typed_text": "x"}, {"clipboard": "123"}])
async def test_what_was_typed_is_refused(app, bank, extra):
    key = await bank.key("bankshield:ingest")
    await send(app, key, "/bankshield/client-signals", {"events": [{"actor_ref": "a", "occurred_at": now(), **extra}]}, 422)
    event = login_event("login_success", "a") | {"attributes": extra}
    got = await send(app, key, "/bankshield/events", {"events": [event]}, 422)
    assert got["error"]["code"] == "PROHIBITED_CREDENTIAL_FIELD"


async def test_signals_can_travel_with_a_sign_in(app, bank):
    key, who = await bank.key("bankshield:ingest"), f"usr_{uuid.uuid4().hex[:6]}"
    await send(app, key, "/bankshield/events", {"events": [login_event("login_success", who) | {"client_signals": {"accessibility_overlay": True}}]})
    await drain(PAYMENTS)
    assert (await bank.owner.get(f"/bankshield/alerts?actor_ref={who}"))["data"][0]["rule_code"] == "BS_SCREEN_OVERLAY"


# --- decoys ---------------------------------------------------------------------------------------------------------
async def test_a_decoy_key_looks_wrong_and_raises_an_urgent_case(app, bank, other):
    made = (await bank.owner.post("/deception/canaries", {"trap_type": "api_key", "label": "Old CI key", "placed_at": "wiki page Deployment"}, 201))["data"]
    assert made["value"].startswith("cs_live_")
    event = {"events": [login_event()]}
    wrong = await send(app, "cs_live_00000000_" + "x" * 43, "/bankshield/events", event, 401)
    caught = [await send(app, made["value"], "/bankshield/events", event, 401, ip="203.0.113.66") for _ in range(2)]
    assert all(c["error"] == wrong["error"] for c in caught)  # nothing gives the decoy away
    row = (await bank.owner.get("/deception/canaries"))["data"][0]
    assert row["trigger_count"] == 2 and row["last_source_ip"] == "203.0.113.66" and "value" not in row
    alert = (await bank.owner.get("/intelligence/alerts?rule_code=DECEPTION_TRIGGERED"))["data"][0]
    assert alert["risk_score"] == 98 and alert["severity"] == "critical" and "wiki page Deployment" in alert["description"]
    await correlate_org(uuid.UUID(bank.id))
    cases = [c for c in (await bank.owner.get("/incidents?limit=100"))["data"] if c["correlation_rule"] == "CORR-014"]
    assert len(cases) == 1 and cases[0]["priority"] == "P1"
    assert (await other.owner.get("/deception/canaries"))["data"] == []
    await other.owner.call("DELETE", f"/deception/canaries/{made['id']}", 404)
    await bank.owner.call("DELETE", f"/deception/canaries/{made['id']}")
    await deps.invalidate_policy(key_hash=security.sha256_hex(made["value"]))
    await send(app, made["value"], "/bankshield/events", event, 401)
    assert (await bank.owner.get("/intelligence/alerts?rule_code=DECEPTION_TRIGGERED"))["data"][0]["occurrence_count"] == 2


async def test_a_decoy_address_answers_like_any_other(app, bank):
    made = (await bank.owner.post("/deception/canaries", {"trap_type": "url", "label": "Backup link", "placed_at": "shared drive"}, 201))["data"]
    path = made["value"].split("/api/v1")[1]
    async with make_client(app, "203.0.113.67") as c:
        real, fake = await c.get(f"/api/v1{path}"), await c.get("/api/v1/backup/" + "z" * 32 + "/customers.csv")
        assert real.status_code == fake.status_code == 403 and real.json()["error"] == fake.json()["error"]
    row = next(t for t in (await bank.owner.get("/deception/canaries"))["data"] if t["id"] == made["id"])
    assert row["trigger_count"] == 1 and row["last_source_ip"] == "203.0.113.67"
    analyst = await bank.member("security_analyst")
    await analyst.get("/deception/canaries")
    await analyst.post("/deception/canaries", {"trap_type": "url", "label": "Mine", "placed_at": "here"}, 403)


# --- attack simulation ----------------------------------------------------------------------------------------------
TABLES = ("threat_alerts", "transactions_metadata", "security_events", "workflow_audit_events", "risk_scores", "mule_clusters", "discovered_shadow_apis", "payment_decisions", "incidents", "notifications", "model_predictions")


async def test_every_known_attack_is_noticed_and_nothing_is_left_behind(app):
    t = await make_tenant(app)

    async def rows() -> dict[str, int]:
        async with db_session(org_id=t.id) as db:
            return {n: await db.scalar(text(f"SELECT count(*) FROM {n}")) for n in TABLES}  # noqa: S608

    assert len(stress.ATTACKS) >= 24 and len({a.code for a in stress.ATTACKS}) == len(stress.ATTACKS)
    before = await rows()
    made = (await t.owner.post("/reports/rbi-stress-test", {"format": "json"}, 202))["data"]
    report = (await t.owner.get(f"/reports/{made['report_id']}"))["data"]
    assert report["status"] == "completed", report
    missed = [(r["code"], r["title"], r["seen"], r["error"]) for r in report["results"] if not r["caught"]]
    assert missed == [], missed
    after = await rows()
    after["notifications"] -= 1  # "your report is ready"
    assert after == before
    assert not await get_redis().exists(f"seeding:{t.id}")
    link = (await t.owner.get(f"/reports/{made['report_id']}/export"))["data"]["download_url"]
    file = (await t.owner.client.get(link)).json()
    assert file["facts"]["Attacks played"] == len(stress.ATTACKS) and "does not test the bank's own systems" in file["facts"]["What this shows"]


async def test_a_sweep_during_the_simulation_opens_no_case(app, monkeypatch):
    t = await make_tenant(app)
    org, seen = uuid.UUID(t.id), []
    decoy = (await t.owner.post("/deception/canaries", {"trap_type": "api_key", "label": "Key", "placed_at": "wiki"}, 201))["data"]
    await get_redis().set(f"correlate_debounce:{org}", "1", ex=60)  # only the sweep below looks for cases
    await send(app, decoy["value"], "/bankshield/events", {"events": [login_event()]}, 401)

    async def sweep(_):
        seen.append(await correlate_org(org))

    monkeypatch.setattr(stress, "ATTACKS", [stress.Attack("SIM-01", "x", "x", frozenset({"x"}), sweep)])
    await stress.run(org)
    assert seen == [[]]
    assert [c["rule"] for c in await correlate_org(org)] == ["CORR-014"]  # the real one is only later, not lost


async def test_simulation_reports_a_rule_that_is_switched_off(app, monkeypatch):
    """A simulation that always says yes would be worthless."""
    t = await make_tenant(app)
    monkeypatch.setattr(stress, "ATTACKS", [a for a in stress.ATTACKS if "BS_MFA_DISABLED" in a.expect])
    async with db_session(org_id=t.id) as db:
        await db.execute(text("INSERT INTO suppression_rules (organization_id, rule_code, reason, created_by, expires_at) VALUES (:o, 'BS_MFA_DISABLED', 'off', :u, now() + interval '1 day')"), {"o": t.id, "u": t.owner.user_id})
    [result] = await stress.run(uuid.UUID(t.id))
    assert not result["caught"] and result["error"] is None
    await get_redis().set(f"seeding:{t.id}", "1", ex=60)
    with pytest.raises(stress.Busy):
        await stress.run(uuid.UUID(t.id))
    await get_redis().delete(f"seeding:{t.id}")


async def test_certin_draft_names_what_is_missing(app, bank):
    case = (await bank.owner.post("/incidents", {"title": "=Ransomware on a server", "severity": "critical"}, 201))["data"]
    from app.modules.intelligence_hub.alerts import raise_alert

    async with db_session(org_id=bank.id) as db:
        alert, _ = await raise_alert(db, uuid.UUID(bank.id), engine="intelligence_hub", rule="EDR_RANSOMWARE", target=uuid.uuid4().hex, title="Files are being encrypted", description="x", score=95, confidence=0.9, explanation={"source_ip": "45.9.1.2"}, at=datetime.now(UTC))
        alert.incident_id = uuid.UUID(case["id"])
    today = datetime.now(UTC).date().isoformat()
    body = {"report_type": "certin_annex", "format": "json", "date_from": today, "date_to": today}
    await bank.owner.post("/reports", body, 422)
    made = (await bank.owner.post("/reports", body | {"incident_id": case["id"]}, 202))["data"]
    link = (await bank.owner.get(f"/reports/{made['report_id']}/csite-export"))["data"]["download_url"]
    facts = (await bank.owner.client.get(link)).json()["facts"]
    assert facts["Status of this document"].startswith("DRAFT") and facts["Suggested type, to be confirmed"] == "Malicious code attack (ransomware)"
    assert facts["Contact person, role, telephone, email"] == "TO BE FILLED IN" and facts["Source addresses seen"] == "45.9.1.2" and "India)" in facts["Six hours after noticing"]


# --- own encryption key ---------------------------------------------------------------------------------------------
class Kms:
    """AWS KMS with the few behaviours that matter: a key can be unknown or switched off."""

    def __init__(self, *keys: str):
        self.on, self.calls = dict.fromkeys(keys, True), []

    def _check(self, key: str, call: str) -> None:
        self.calls.append((call, key))
        if not self.on.get(key):
            raise ClientError({"Error": {"Code": "DisabledException" if key in self.on else "AccessDeniedException", "Message": "no"}}, call)

    def generate_data_key(self, KeyId, KeySpec, EncryptionContext):  # noqa: N803
        self._check(KeyId, "GenerateDataKey")
        plain = uuid.uuid4().bytes + uuid.uuid4().bytes
        return {"Plaintext": plain, "CiphertextBlob": json.dumps([KeyId, plain.hex(), EncryptionContext]).encode()}

    def decrypt(self, CiphertextBlob, EncryptionContext):  # noqa: N803
        key, plain, context = json.loads(CiphertextBlob)
        self._check(key, "Decrypt")
        assert context == EncryptionContext
        return {"Plaintext": bytes.fromhex(plain)}


async def test_own_encryption_key(app, monkeypatch):
    from app.core import request_signing
    from app.db import rotate_keys

    t = await make_tenant(app)
    url = f"/organizations/{t.id}/encryption-key"
    own, strange = (f"arn:aws:kms:ap-south-1:{n * 12}:key/{uuid.uuid4()}" for n in "12")
    assert (await t.owner.call("PUT", url, 409, json={"key_arn": own}))["error"]["code"] == "KMS_NOT_AVAILABLE"
    await t.owner.call("PUT", url, 422, json={"key_arn": "arn:aws:s3:::bucket"})
    kms = Kms("local-dev", own)
    monkeypatch.setattr(get_settings(), "kms_provider", "aws")
    monkeypatch.setattr(security, "_kms_client", lambda: kms)
    made = (await t.owner.post(f"/organizations/{t.id}/ingestion-keys", {"label": "signed", "scopes": ["bankshield:ingest"], "require_signature": True}, 201))["data"]

    async def signed(status: int) -> dict:
        body = json.dumps({"events": [login_event()]}).encode()
        request_signing._secret.cache_clear()
        async with make_client(app) as c:
            r = await c.post("/api/v1/bankshield/events", content=body, headers={"X-API-Key": made["api_key"], "Content-Type": "application/json", **signed_headers(made["signing_secret"], "POST", "/api/v1/bankshield/events", body)})
            assert r.status_code == status, r.text
            return r.json()

    await signed(202)
    assert (await t.owner.call("PUT", url, 422, json={"key_arn": strange}))["error"]["code"] == "KEY_REFUSED"
    assert (await t.owner.get(url))["data"]["key_arn"] is None  # nothing changed
    assert (await t.owner.call("PUT", url, json={"key_arn": own}))["data"]["moved"] == 1
    await deps.invalidate_policy(key_hash=security.sha256_hex(made["api_key"]))
    kms.calls.clear()
    await signed(202)
    assert kms.calls == [("Decrypt", own)]
    checked = await rotate_keys._own_keys()
    assert checked[uuid.UUID(t.id)] == own  # a rotation of our key leaves theirs alone

    kms.on[own] = False  # the customer switches the key off
    assert (await signed(409))["error"]["code"] == "ENCRYPTION_KEY_UNAVAILABLE"
    kms.on[own] = True
    await signed(202)
    lead = await t.member("org_admin")
    await lead.call("PUT", url, 403, json={"key_arn": None})
    assert (await t.owner.call("PUT", url, json={"key_arn": None}))["data"]["moved"] == 1
    kms.on[own] = False
    await deps.invalidate_policy(key_hash=security.sha256_hex(made["api_key"]))
    await signed(202)  # back on our key


def test_production_refuses_open_search_without_tls():
    from app.core.config import Settings

    with pytest.raises(ValueError, match="opensearch must use https and a login"):
        Settings(app_env="production", opensearch_enabled=True, opensearch_url="http://search:9200")
