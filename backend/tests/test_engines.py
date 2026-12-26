import asyncio
import io
import json
import time
import uuid

import httpx
import pytest

from app.core.event_bus import TRANSACTIONS
from app.workers.ingest import drain
from tests.conftest import PORT, ago, login_event, make_client, make_tenant
from tests.vulnerable_api import Handler, serve


async def send(app, key, events, status=202, path="/api/v1/bankshield/events"):
    async with make_client(app) as c:
        r = await c.post(path, json={"events": events}, headers={"X-API-Key": key})
        assert r.status_code == status, r.text[:500]
        return r.json()


# --- BankShield -----------------------------------------------------------------------------------------------------
async def test_twelve_failures_one_alert(app, tenant):
    key = await tenant.key("bankshield:ingest")
    start = time.monotonic()
    events = [login_event(actor="usr_brute", ip="198.51.100.140", at=ago(seconds=120 - i)) for i in range(12)]
    await send(app, key, events + events[:3])  # a client retry inside the same batch
    await drain()
    assert time.monotonic() - start < 5
    alerts = [a for a in (await tenant.owner.get("/bankshield/alerts"))["data"] if a["rule_code"] == "BS_BRUTE_FORCE_ACCOUNT"]
    assert len(alerts) == 1 and alerts[0]["occurrence_count"] == 12
    await send(app, key, events)
    await drain()
    again = [a for a in (await tenant.owner.get("/bankshield/alerts"))["data"] if a["rule_code"] == "BS_BRUTE_FORCE_ACCOUNT"]
    assert len(again) == 1 and again[0]["occurrence_count"] == 12
    done = await tenant.owner.patch(f"/bankshield/alerts/{alerts[0]['id']}", {"action": "acknowledge"})
    assert done["data"]["status"] == "acknowledged"


async def test_a_failed_event_waits_and_can_be_replayed(app, tenant, monkeypatch):
    from app.cli import dead_letters
    from app.workers import ingest

    key, real = await tenant.key("bankshield:ingest"), ingest.process_events

    async def broken(org_id, bodies):
        if any("usr_poison" in json.dumps(b) for b in bodies):
            raise ValueError("a bug")
        return await real(org_id, bodies)

    monkeypatch.setattr(ingest, "process_events", broken)
    await send(app, key, [login_event(actor="usr_poison"), login_event(actor="usr_healthy")])
    await drain()
    seen = lambda who: tenant.owner.get(f"/intelligence/events?search={who}")  # noqa: E731
    assert len((await seen("usr_healthy"))["data"]) == 1 and not (await seen("usr_poison"))["data"]
    assert await dead_letters() == {f"ValueError in stream:events:ingest for {tenant.id}": 1}
    monkeypatch.setattr(ingest, "process_events", real)
    await dead_letters("replay")
    await drain()
    assert len((await seen("usr_poison"))["data"]) == 1 and await dead_letters() == {}


async def test_impossible_travel_and_explanation(app, tenant):
    key = await tenant.key("bankshield:ingest")
    await send(app, key, [login_event("login_success", "usr_travel", "198.51.100.3", ago(minutes=40), mfa_used=True), login_event("login_success", "usr_travel", "203.0.113.7", ago(minutes=5))])
    await drain()
    alert = next(a for a in (await tenant.owner.get("/bankshield/alerts"))["data"] if "usr_travel" in a["title"])
    assert alert["risk_score"] >= 70 and alert["explanation"]["computed_velocity_kmh"] > 900
    assert alert["explanation"]["top_features"]


async def test_ordinary_sign_in_is_quiet(app, tenant):
    key = await tenant.key("bankshield:ingest")
    await send(app, key, [login_event("login_success", "usr_quiet", "198.51.100.3", ago(hours=h), mfa_used=True) for h in (30, 20, 10, 1)])
    await drain()
    assert not [a for a in (await tenant.owner.get("/bankshield/alerts"))["data"] if "usr_quiet" in a["title"]]


async def test_secrets_are_refused(app, tenant):
    key = await tenant.key("bankshield:ingest")
    bad = await send(app, key, [login_event(attributes={"password": "hunter2"})], 422)
    assert "hunter2" not in json.dumps(bad) and bad["error"]["code"] == "PROHIBITED_CREDENTIAL_FIELD"
    await send(app, key, [login_event(actor="4111 1111 1111 1111")], 422)
    await send(app, await tenant.key("fraudsense:ingest"), [login_event()], 403)


async def test_live_stream_is_isolated(app, tenant, other):
    """Two tenants listen; only the owner of an event sees it."""
    import httpx_ws
    from httpx_ws.transport import ASGIWebSocketTransport

    async def listen(who):
        ticket = (await who.owner.post("/auth/ws-ticket"))["data"]["ticket"]
        got = []
        async with httpx.AsyncClient(transport=ASGIWebSocketTransport(app), base_url="http://test") as c:
            async with httpx_ws.aconnect_ws(f"/ws/v1/live-events?ticket={ticket}", c) as ws:
                ready.release()
                try:
                    async with asyncio.timeout(3):
                        while True:
                            got.append(await ws.receive_json())
                except TimeoutError:
                    pass
        return got

    ready = asyncio.Semaphore(0)
    a, b = asyncio.create_task(listen(tenant)), asyncio.create_task(listen(other))
    await ready.acquire(), await ready.acquire()
    await asyncio.sleep(0.3)
    await send(app, await tenant.key("bankshield:ingest"), [login_event("login_success", "usr_live_only_a", "198.51.100.3")])
    await drain()
    seen_a, seen_b = await a, await b
    assert "usr_live_only_a" in json.dumps(seen_a) and "usr_live_only_a" not in json.dumps(seen_b)
    assert not [m for m in seen_b if m["type"] not in ("ready", "ping")]


# --- API Guardian ---------------------------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def weak_api():
    server = serve(PORT)
    yield f"http://127.0.0.1:{PORT}"
    server.shutdown()


async def test_scan_guards(tenant):
    asset = await tenant.asset("Guarded API", "api_service")
    body = {"asset_id": asset, "base_url": "https://169.254.169.254/latest", "scan_profile": "passive_headers", "authorization_confirmed": True}
    for target in ("https://169.254.169.254/latest", "https://localhost/", "https://10.0.0.5/", "https://[::1]/", "https://2130706433/", "https://[::ffff:10.0.0.1]/"):
        assert (await tenant.owner.post("/api-guardian/scans", {**body, "base_url": target}, 422))["error"]["code"] == "SSRF_TARGET_BLOCKED", target
    assert (await tenant.owner.post("/api-guardian/scans", {**body, "base_url": "https://1.1.1.1/"}, 403))["error"]["code"] == "DOMAIN_NOT_VERIFIED"
    assert (await tenant.owner.post("/api-guardian/scans", {**body, "authorization_confirmed": False}, 422))["error"]["code"] == "AUTHORIZATION_REQUIRED"


async def test_full_scan_finds_and_resolves(tenant, weak_api):
    asset = await tenant.asset("Weak API", "api_service")
    await tenant.verified_domain("127.0.0.1", asset)
    await tenant.owner.post("/api-guardian/endpoints", {"asset_id": asset, "base_url": weak_api, "endpoints": [
        {"method": "GET", "path_pattern": "/accounts/{id}", "auth_scheme": "bearer"}, {"method": "GET", "path_pattern": "/public", "auth_scheme": "none"},
        {"method": "GET", "path_pattern": "/admin/users", "auth_scheme": "bearer"}, {"method": "POST", "path_pattern": "/transfers", "auth_scheme": "bearer"}]}, 201)  # fmt: skip
    body = {"asset_id": asset, "base_url": weak_api, "scan_profile": "full_owasp_authorised", "rate_limit_rps": 10, "authorization_confirmed": True, "test_auth_headers": {"role_a": "Bearer AAA", "role_b": "Bearer BBB"}, "test_object_ids": {"id": "A1"}}
    scan = (await tenant.owner.post("/api-guardian/scans", body, 202))["data"]
    done = (await tenant.owner.get(f"/api-guardian/scans/{scan['scan_id']}"))["data"]
    assert done["status"] == "completed", done
    found = (await tenant.owner.get(f"/api-guardian/vulnerabilities?asset_id={asset}&limit=100"))["data"]
    titles = " | ".join(v["title"] for v in found)
    for part in ("Another user's object", "without authentication", "CORS reflects any origin with credentials", "Environment file", "Malformed input reveals", "No rate limit", "sensitive field"):
        assert part in titles, titles
    assert "AAA" not in json.dumps(found) and not [p for p in Handler.seen if "DELETE" in p]
    summary = (await tenant.owner.get("/api-guardian/summary"))["data"]
    assert summary


async def test_import_openapi(tenant):
    asset = await tenant.asset("Imported API", "api_service")
    spec = {"openapi": "3.0.0", "info": {"title": "x", "version": "1"}, "servers": [{"url": "https://api.bank-one.co.in"}], "paths": {"/a/{id}": {"get": {"operationId": "getA", "responses": {}}}, "/b": {"post": {"responses": {}}}}}
    up = {"files": {"file": ("s.json", json.dumps(spec).encode())}, "data": {"asset_id": asset}}
    made = await tenant.owner.post("/api-guardian/endpoints", status=201, **up)
    assert "2" in json.dumps(made["data"])
    spec["paths"]["/c"] = {"$ref": "http://169.254.169.254/x"}
    await tenant.owner.post("/api-guardian/endpoints", status=422, files={"file": ("s.json", json.dumps(spec).encode())}, data={"asset_id": asset})
    bomb = b"a: &a [x,x,x]\nb: &b [*a,*a,*a]\nc: [*b,*b,*b]\n"
    await tenant.owner.post("/api-guardian/endpoints", status=422, files={"file": ("s.yaml", bomb)}, data={"asset_id": asset})


# --- LeakWatch ------------------------------------------------------------------------------------------------------
async def test_leakwatch_stores_metadata_only(app, tenant, monkeypatch):
    from app.modules.leakwatch import adapters, service

    class Feed(adapters.BreachFeedAdapter):
        async def fetch_domain_exposures(self, domain, since=None):
            raw = [{"identifier": f"admin@{domain}", "breach_name": "Vendor Leak", "breach_date": ago(days=20).date().isoformat(), "data_classes": ["Email", "Passwords"], "password": "S3cret!", "hash": "5f4dcc3b5aa765d61d8327deb882cf99"},
                   {"identifier": f"clerk@{domain}", "breach_name": "Old Forum", "breach_date": "2019-01-01", "data_classes": ["Email"]}]  # fmt: skip
            return [adapters.sanitize(r, "test_feed") for r in raw]

    monkeypatch.setattr(service, "get_adapter", lambda *_: Feed())
    asset = await tenant.asset("leak.bank-one.co.in", "domain")
    domain = await tenant.verified_domain("leak.bank-one.co.in", asset)
    await tenant.owner.post(f"/leakwatch/domains/{domain}/refresh", status=202)
    rows = (await tenant.owner.get(f"/leakwatch/exposures?domain_id={domain}"))["data"]
    assert len(rows) == 2 and rows and "S3cret" not in json.dumps(rows) and "5f4dcc" not in json.dumps(rows)
    top = max(rows, key=lambda r: r["exposure_score"])
    assert top["severity"] == "critical"
    changed = await tenant.owner.patch(f"/leakwatch/exposures/{top['id']}", {"remediation_status": "password_reset_confirmed", "note": "Reset by IT"})
    assert changed["data"]["remediation_status"] == "password_reset_confirmed"
    admin = await tenant.member("auditor_readonly")
    assert "admin@" not in json.dumps((await admin.get("/leakwatch/exposures"))["data"])


async def test_domain_ownership_proof(tenant, monkeypatch):
    from app.modules.assets import domains

    made = (await tenant.owner.post("/leakwatch/domains", {"domain_name": "proof.bank-one.co.in"}, 201))["data"]

    async def none(_):
        return set()

    monkeypatch.setattr(domains, "txt_values", none)
    assert (await tenant.owner.post(f"/leakwatch/domains/{made['domain_id']}/verify", {}, 400))["error"]["code"] == "DNS_CHALLENGE_MISMATCH"

    async def right(_):
        return {made["txt_record_value"]}

    monkeypatch.setattr(domains, "txt_values", right)
    assert (await tenant.owner.post(f"/leakwatch/domains/{made['domain_id']}/verify", {}))["data"]["verification_status"] == "verified"


# --- FraudSense -----------------------------------------------------------------------------------------------------
def tx(account="acct_1", amount=1500, at=None, **extra):
    return {"external_tx_ref": uuid.uuid4().hex, "account_pseudonym": account, "beneficiary_pseudonym": "ben_known", "amount": amount, "currency": "INR", "channel": "upi", "beneficiary_age_hours": 3000, "occurred_at": (at or ago(minutes=1)).isoformat(), **extra}


async def test_fraudsense_flags_and_feedback(app, tenant):
    key = await tenant.key("fraudsense:ingest")
    items = [tx(amount=1400 + 90 * (i % 5), at=ago(days=28 - i)) for i in range(27)]
    items.append(tx(amount=245_000, beneficiary_pseudonym="ben_new", beneficiary_age_hours=0.3, channel="imps_api"))
    async with make_client(app) as c:
        r = await c.post("/api/v1/fraudsense/transactions", json={"is_synthetic": False, "transactions": items}, headers={"X-API-Key": key})
        assert r.status_code == 202, r.text
        bad = await c.post("/api/v1/fraudsense/transactions", json={"is_synthetic": False, "transactions": [tx(account="4111111111111111")]}, headers={"X-API-Key": key})
        assert bad.status_code == 422
    await drain(TRANSACTIONS)
    cases = (await tenant.owner.get("/fraudsense/cases"))["data"]
    assert len(cases) == 1 and cases[0]["amount"] == 245_000 and cases[0]["anomaly_risk_score"] >= 70
    assert "fraud confirmed" not in json.dumps(cases).lower()
    detail = (await tenant.owner.get(f"/fraudsense/cases/{cases[0]['case_id']}"))["data"]
    assert detail
    analyst = await tenant.member("fraud_analyst")
    await analyst.post(f"/fraudsense/cases/{cases[0]['case_id']}/feedback", {"disposition": "legitimate_exception", "rationale": "Customer confirmed a property payment"})
    assert not (await tenant.owner.get("/fraudsense/cases"))["data"]
    assert (await tenant.owner.get("/fraudsense/summary"))["data"]["dispositions"]
    await tenant.owner.post("/fraudsense/analyze", {"window_hours": 720})


async def test_simulator(app):
    tenant = await make_tenant(app)
    for name in ("structuring", "mule_fan_in", "velocity_burst", "dormant_reactivation"):
        await tenant.owner.post("/fraudsense/simulate", {"scenario": name}, 202)
        await drain(TRANSACTIONS)
        rows = (await tenant.owner.get("/fraudsense/cases"))["data"]
        assert rows and all(r["is_synthetic"] for r in rows), name


# --- SecureBank Auditor ---------------------------------------------------------------------------------------------
@pytest.fixture
async def advisory():
    from sqlalchemy import text

    from app.db.session import db_session
    from app.modules.securebank_auditor.vulndb import store_advisory

    doc = {"id": "GHSA-8q59-q68h-6hv4", "aliases": ["CVE-2020-14343"], "summary": "Unsafe loading", "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
           "affected": [{"package": {"ecosystem": "PyPI", "name": "pyyaml"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.4"}]}]}]}  # fmt: skip
    async with db_session() as db:
        await db.execute(text("INSERT INTO kev_catalog (cve_id, vendor, product, name, date_added) VALUES ('CVE-2020-14343','PyYAML','PyYAML','test','2024-01-01') ON CONFLICT DO NOTHING"))
        await store_advisory(db, doc, "osv")


async def test_dependency_audit(tenant, advisory):
    repo = await tenant.asset("Repo", "repository")
    up = {"files": {"file": ("requirements.txt", b"pyyaml==5.3\nrequests==2.32.3\n")}, "data": {"asset_id": repo, "job_type": "dependencies"}}
    job = (await tenant.owner.post("/auditor/jobs", status=202, **up))["data"]
    done = (await tenant.owner.get(f"/auditor/jobs/{job['job_id']}"))["data"]
    assert done["status"] in ("completed", "partial_failed"), done
    rows = (await tenant.owner.get("/auditor/findings/cves"))["data"]
    hit = next(r for r in rows if r["cve_id"] == "CVE-2020-14343")
    assert hit["is_kev_listed"] and hit["priority_score"] == 100 and hit["fixed_version"] == "5.4"
    bad = await tenant.owner.post("/auditor/jobs", status=422, files={"file": ("requirements.txt", b"\x00\x01==")}, data={"asset_id": repo, "job_type": "dependencies"})
    assert bad["error"]["code"]


async def test_code_and_iac_audit(tenant):
    import zipfile

    repo = await tenant.asset("Code repo", "repository")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("app/run.py", "import subprocess\nsubprocess.call(input(), shell=True)\n")
        z.writestr("Dockerfile", "FROM python:latest\nADD . /app\n")
        z.writestr("main.tf", 'resource "aws_security_group" "x" {\n ingress {\n from_port = 22\n to_port = 22\n cidr_blocks = ["0.0.0.0/0"]\n }\n}\n')
    job = (await tenant.owner.post("/auditor/jobs", status=202, files={"file": ("code.zip", buf.getvalue())}, data={"asset_id": repo, "job_type": "iac_code"}))["data"]
    done = (await tenant.owner.get(f"/auditor/jobs/{job['job_id']}"))["data"]
    assert done["status"] in ("completed", "partial_failed"), done
    rows = (await tenant.owner.get("/auditor/findings/misconfigurations"))["data"]
    text = json.dumps(rows).lower()
    assert "shell" in text and "0.0.0.0/0" in text or "internet" in text
    evil = io.BytesIO()
    with zipfile.ZipFile(evil, "w") as z:
        z.writestr("../../etc/evil.py", "x=1")
    job = await tenant.owner.post("/auditor/jobs", status=None, files={"file": ("code.zip", evil.getvalue())}, data={"asset_id": repo, "job_type": "iac_code"})
    if job.get("data"):
        assert (await tenant.owner.get(f"/auditor/jobs/{job['data']['job_id']}"))["data"]["status"] in ("failed", "completed", "partial_failed")
    import os

    assert not os.path.exists("/etc/evil.py")


async def test_image_reference_injection(tenant):
    repo = await tenant.asset("Image", "container_image")
    for bad in ("nginx; rm -rf /", "--config=/etc/passwd", "a b", "$(id)"):
        await tenant.owner.post("/auditor/jobs", {"asset_id": repo, "job_type": "container_image", "target_ref": bad}, 422)
