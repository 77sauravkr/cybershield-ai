"""Mule rings, APIs nobody wrote down, other tools' alerts, imitated domains, own feeds and direct containment."""

import json
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import jwt
import pytest
from sqlalchemy import text

from app.core import security
from app.core.event_bus import PAYMENTS, TRANSACTIONS
from app.db.session import db_session
from app.modules.api_guardian.runtime import shape
from app.modules.fraudsense import mules
from app.modules.integrations import external
from app.modules.intelligence_hub import stix
from app.modules.intelligence_hub.correlator import correlate_org
from app.modules.intelligence_hub.enrichment import ip_reputation
from app.modules.leakwatch import lookalikes
from app.modules.soar import adapters
from app.workers.ingest import drain
from tests.conftest import make_client, make_tenant

NOW = datetime.now(UTC)


@pytest.fixture(scope="module")
async def bank(app):
    return await make_tenant(app)


def at(minutes: float) -> datetime:
    return NOW - timedelta(minutes=minutes)


def iso(minutes: float = 1) -> str:
    return at(minutes).isoformat()


async def send(app, key: str, path: str, body: dict, status: int = 202) -> dict:
    async with make_client(app) as c:
        r = await c.post(f"/api/v1{path}", json=body, headers={"X-API-Key": key})
        assert r.status_code == status, r.text[:500]
        return r.json()


# --- mule rings -----------------------------------------------------------------------------------------------------
def kinds(rows, devices=None, addresses=None) -> dict[str, list[str]]:
    flows = mules.build(rows)
    return {f.kind + str(f.hops): f.nodes for f in mules.find(flows, devices or {}, addresses or {})}


def test_circles_and_chains_need_order_time_and_amount():
    assert kinds([("a", "b", 50_000, at(60)), ("b", "a", 49_000, at(30))]) == {"circle2": ["a", "b"]}
    three = kinds([("a", "b", 50_000, at(90)), ("b", "c", 48_000, at(60)), ("c", "a", 47_000, at(30))])
    assert set(three["circle3"]) == {"a", "b", "c"}
    chain = kinds([("a", "b", 90_000, at(90)), ("b", "c", 88_000, at(60)), ("c", "d", 85_000, at(30))])
    assert chain == {"chain3": ["a", "b", "c", "d"]}
    split = kinds([("a", "b", 90_000, at(90)), ("b", "c", 45_000, at(60)), ("b", "c", 44_000, at(59))])
    assert split == {"chain2": ["a", "b", "c"]}
    for harmless in (
        [("a", "b", 50_000, at(30)), ("b", "c", 49_000, at(60))],  # the second step came first
        [("a", "b", 50_000, at(5000)), ("b", "c", 49_000, at(60))],  # days apart
        [("a", "b", 50_000, at(60)), ("b", "c", 9_000, at(30))],  # most of it stayed
        [("a", "b", 900, at(60)), ("b", "c", 900, at(30))],  # small change
        [(f"x{i}", "shop", 20_000, at(60 + i)) for i in range(60)] + [("shop", "supplier", 20_000, at(30))],  # a busy shop pays a bill
    ):
        assert kinds(harmless) == {}, harmless[:2]


def test_shared_devices_count_only_with_money_between_them():
    dev = {"d1": {"a", "b", "c", "z"}}
    assert kinds([("a", "shop1", 500, at(9)), ("b", "shop2", 500, at(8)), ("c", "shop3", 500, at(7))], dev) == {}  # a family
    assert "device1" in kinds([("a", "m", 500, at(9)), ("b", "m", 500, at(8)), ("c", "m", 500, at(7))], dev)
    assert "address1" not in kinds([("a", "m", 500, at(9)), ("b", "m", 500, at(8)), ("c", "m", 500, at(7))], None, {"ip": {"a", "b", "c"}})


async def test_ring_from_transactions_to_signed_export(app, bank, other):
    key, tag = await bank.key("fraudsense:ingest"), uuid.uuid4().hex[:5]
    a, b, c = (f"ring_{tag}_{x}" for x in "abc")

    async def pay(*steps) -> None:
        rows = [{"external_tx_ref": uuid.uuid4().hex, "account_pseudonym": x, "beneficiary_pseudonym": y, "amount": v, "currency": "INR", "channel": "imps_api", "occurred_at": iso(m)} for x, y, v, m in steps]
        await send(app, key, "/fraudsense/transactions", {"is_synthetic": False, "transactions": rows})
        await drain(TRANSACTIONS)

    await pay((a, b, 80_000, 90), (b, c, 78_000, 60), (c, a, 76_000, 30))
    assert (await bank.owner.post("/fraudsense/mule-clusters/scan"))["data"]["new"] == 1
    ring = next(r for r in (await bank.owner.get("/fraudsense/mule-clusters"))["data"] if a in r["nodes"])
    assert ring["nodes"] == [a, b, c] and ring["hops"] == 3 and ring["total_amount"] == 234_000
    alerts = (await bank.owner.get("/intelligence/alerts?rule_code=FS_MULE_RING"))["data"]
    assert alerts and "Possible" in alerts[0]["title"]
    again = (await bank.owner.post("/fraudsense/mule-clusters/scan"))["data"]
    assert again["new"] == 0 and again["updated"] == 0  # the same group is not reported twice
    await pay((c, f"ring_{tag}_d", 75_000, 20))
    grown = (await bank.owner.post("/fraudsense/mule-clusters/scan"))["data"]
    assert grown["new"] == 0 and grown["updated"] == 1

    url = f"/fraudsense/mule-clusters/{ring['id']}"
    assert (await bank.owner.post(f"{url}/export", {"format": "json"}, 409))["error"]["code"] == "NOT_CONFIRMED"
    await other.owner.get(url, 404)
    await bank.owner.post(f"{url}/decision", {"status": "confirmed_by_analyst", "note": "Checked the three accounts by hand."})
    made = (await bank.owner.post(f"{url}/export", {"format": "json"}))["data"]
    content = json.loads(made["content"])
    assert content["accounts"][:3] == [a, b, c] and "not proof of fraud" in content["note"]
    pem = (await bank.owner.get("/fraudsense/mule-clusters/signing-key"))["data"]["public_key_pem"]
    signed = jwt.decode(made["signature"], pem, algorithms=["EdDSA"], audience="mule_export")
    assert signed["sha256"] == made["sha256"] == security.sha256_hex(made["content"])
    sheet = (await bank.owner.post(f"{url}/export", {"format": "csv"}))["data"]["content"]
    assert "from_account,to_account" in sheet


async def test_spreadsheet_formula_in_an_export_is_harmless(app, bank):
    async with db_session(org_id=bank.id) as db:
        await db.execute(text("INSERT INTO mule_clusters (id, organization_id, cluster_hash, hops, node_refs, edges, total_amount, risk_score, status, first_seen_at, last_seen_at) VALUES (:i, :o, :h, 1, '[\"x\"]', :e, 1, 70, 'confirmed_by_analyst', now(), now())"), {"i": (i := uuid.uuid4()), "o": bank.id, "h": uuid.uuid4().hex * 2, "e": json.dumps([{"from": "=HYPERLINK(1)", "to": "b", "amount": 1, "count": 1, "first": "", "last": ""}])})  # fmt: skip
    assert "'=HYPERLINK" in (await bank.owner.post(f"/fraudsense/mule-clusters/{i}/export", {"format": "csv"}))["data"]["content"]


# --- shadow APIs ----------------------------------------------------------------------------------------------------
@pytest.mark.parametrize(("path", "expected"), [
    ("/v1/accounts/88123/cards?x=1", "/v1/accounts/{id}/cards"), ("/v2/users/3f2b8c1e-1111-4222-8333-abcdefabcdef", "/v2/users/{id}"), ("/orders/ORD20270102A991", "/orders/{id}"),
    ("/v1/accounts/{accountId}", "/v1/accounts/{id}"), ("/v1/transfers", "/v1/transfers"), ("/health", "/health"), ("/customer-statements/export", "/customer-statements/export"), ("/", "/"),
])  # fmt: skip
def test_path_shapes(path, expected):
    assert shape(path)[0] == expected


async def test_shadow_apis_and_an_id_walker(app, bank):
    key, asset = await bank.key("api_guardian:ingest"), await bank.asset("Runtime API", "api_service")
    await bank.owner.post("/api-guardian/endpoints", {"asset_id": asset, "base_url": "https://api.bank.example.in", "endpoints": [{"method": "GET", "path_pattern": "/v1/accounts/{accountId}", "auth_scheme": "bearer"}]}, None)
    async with db_session(org_id=bank.id) as db:
        await db.execute(text("INSERT INTO api_endpoints (organization_id, asset_id, method, path_pattern, base_url) VALUES (:o, :a, 'GET', '/v1/accounts/{accountId}', 'https://api.bank.example.in') ON CONFLICT DO NOTHING"), {"o": bank.id, "a": asset})

    def hit(path: str, status: int = 200, who: str = "usr_9", method: str = "GET") -> dict:
        return {"method": method, "path": path, "status": status, "host": "api.bank.example.in", "actor_ref": who, "occurred_at": iso()}

    await send(app, key, "/api-guardian/runtime-events", {"events": [hit("/v1/accounts/1001"), hit("/internal/debug/dump"), hit("/old/thing", 404), hit("/v1/new-offer?card=secret-value")]})
    await drain(PAYMENTS)
    seen = {d["path"]: d for d in (await bank.owner.get("/api-guardian/shadow-endpoints"))["data"]}
    assert set(seen) == {"/internal/debug/dump", "/v1/new-offer"}
    async with db_session(org_id=bank.id) as db:
        assert "secret-value" not in str((await db.execute(text("SELECT * FROM discovered_shadow_apis"))).all())
    alerts = {a["rule_code"] + a["severity"] for a in (await bank.owner.get("/intelligence/alerts?engine=api_guardian&limit=100"))["data"]}
    assert {"AG_SHADOW_APIhigh", "AG_SHADOW_APImedium"} <= alerts

    dump = seen["/internal/debug/dump"]
    await bank.owner.patch(f"/api-guardian/shadow-endpoints/{dump['id']}", {"status": "retired"})
    await send(app, key, "/api-guardian/runtime-events", {"events": [hit("/internal/debug/dump")]})
    await drain(PAYMENTS)
    assert (await bank.owner.get("/intelligence/alerts?rule_code=AG_ZOMBIE_API"))["data"]

    await send(app, key, "/api-guardian/runtime-events", {"events": [hit(f"/v1/accounts/{5000 + i}", who="usr_calm") for i in range(20)]})
    await send(app, key, "/api-guardian/runtime-events", {"events": [hit(f"/v1/accounts/{7000 + i}", 403 if i % 2 else 200, "usr_walker") for i in range(40)]})
    await drain(PAYMENTS)
    walkers = (await bank.owner.get("/intelligence/alerts?rule_code=AG_RUNTIME_BOLA"))["data"]
    assert len(walkers) == 1 and "usr_walker" in walkers[0]["description"] and walkers[0]["asset_id"] == asset
    await send(app, await bank.key("bankshield:ingest"), "/api-guardian/runtime-events", {"events": [hit("/x")]}, 403)


# --- other tools ----------------------------------------------------------------------------------------------------
MS = int(NOW.timestamp() * 1000)
SAMPLES = {
    "entra_id": ({"id": "e1", "activityDisplayName": "Add member to role", "activityDateTime": iso(), "result": "success", "initiatedBy": {"user": {"userPrincipalName": "admin@bank.in", "ipAddress": "1.2.3.4"}}, "targetResources": [{"userPrincipalName": "new@bank.in"}], "unknownField": 1}, "CLOUD_IAM_CHANGE"),
    "defender_cloud": ({"properties": {"alertDisplayName": "Suspicious process", "severity": "High", "systemAlertId": "s1", "timeGeneratedUtc": iso(), "compromisedEntity": "srv-pay-1"}}, "CLOUD_ALERT"),
    "gcp_scc": ({"notificationConfigName": "n", "finding": {"name": "organizations/1/sources/2/findings/3", "category": "PUBLIC_BUCKET_ACL", "severity": "HIGH", "state": "ACTIVE", "eventTime": iso(), "resourceName": "//storage.googleapis.com/b1"}}, "CLOUD_ALERT"),
    "aws_cloudtrail": ({"eventID": "c1", "eventName": "StopLogging", "eventSource": "cloudtrail.amazonaws.com", "eventTime": iso(), "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::1:user/x"}, "sourceIPAddress": "1.2.3.4"}, "CLOUD_IAM_CHANGE"),
    "crowdstrike": ({"metadata": {"eventType": "DetectionSummaryEvent", "eventCreationTime": MS}, "event": {"DetectId": "ldt:1", "DetectName": "Ransomware behaviour", "SeverityName": "Medium", "ComputerName": "srv-pay-1"}}, "EDR_RANSOMWARE"),
    "defender_endpoint": ({"id": "d1", "title": "Suspicious PowerShell", "severity": "High", "alertCreationTime": iso(), "computerDnsName": "srv-pay-1"}, "EDR_ALERT"),
    "wazuh": ({"id": "1.2", "timestamp": iso(), "rule": {"level": 12, "description": "Rootkit detected", "id": "510"}, "agent": {"name": "srv-pay-1"}}, "EDR_ALERT"),
    "pam": ({"id": "p1", "at": iso(), "actor": "dba_7", "action": "select", "database": "core", "rows": 250_000}, "PAM_BULK_EXPORT"),
}  # fmt: skip
QUIET = {
    "entra_id": {"id": "e2", "activityDisplayName": "Update user", "activityDateTime": iso()}, "aws_cloudtrail": {"eventID": "c2", "eventName": "DescribeInstances", "eventSource": "ec2.amazonaws.com", "eventTime": iso()},
    "wazuh": {"id": "2", "timestamp": iso(), "rule": {"level": 3, "description": "Login", "id": "1"}}, "pam": {"id": "p2", "at": iso(), "actor": "a", "action": "select", "database": "core", "rows": 5},
    "gcp_scc": {"finding": {"name": "x", "category": "Y", "state": "INACTIVE", "eventTime": iso()}},
}  # fmt: skip


@pytest.mark.parametrize("source", SAMPLES)
def test_adapters_read_vendor_records(source):
    raw, rule = SAMPLES[source]
    [item] = external.normalise(source, [raw])
    assert item["rule"] == rule and item["score"] >= 55 and datetime.fromisoformat(item["at"]).tzinfo
    assert "unknownField" not in json.dumps(item)
    with pytest.raises(Exception, match="does not look like"):
        external.normalise(source, [{"hello": "world"}])


@pytest.mark.parametrize("source", QUIET)
def test_adapters_leave_out_everyday_records(source):
    assert external.normalise(source, [QUIET[source]]) == []


async def test_external_alerts_arrive_once_and_floods_are_counted(app, bank, other):
    key = await bank.key("integrations:ingest")
    done = await send(app, key, "/integrations/waf-edr-cloud/ingest", {"source": "pam", "events": [SAMPLES["pam"][0], QUIET["pam"]]})
    assert done["data"]["accepted_count"] == 2 and done["data"]["relevant_count"] == 1
    await send(app, key, "/integrations/waf-edr-cloud/ingest", {"source": "pam", "events": [SAMPLES["pam"][0]]})
    await drain(PAYMENTS)
    alerts = (await bank.owner.get("/intelligence/alerts?rule_code=PAM_BULK_EXPORT"))["data"]
    assert len(alerts) == 1 and "250,000 rows" in alerts[0]["description"]
    assert (await other.owner.get("/intelligence/alerts?rule_code=PAM_BULK_EXPORT"))["data"] == []
    await send(app, key, "/integrations/waf-edr-cloud/ingest", {"source": "nothing", "events": [{}]}, 422)

    def block(ip: str) -> dict:
        return {"Action": "block", "ClientIP": ip, "ClientRequestHost": "login.bank.example.in", "Datetime": iso(), "RayID": uuid.uuid4().hex}

    await send(app, key, "/integrations/waf-edr-cloud/ingest", {"source": "cloudflare_waf", "events": [block(f"9.9.{i % 250}.1") for i in range(150)]})
    await drain(PAYMENTS)
    assert (await bank.owner.get("/intelligence/alerts?rule_code=BS_EDGE_BOT_FLOOD"))["data"] == []
    aws = {"timestamp": MS, "action": "BLOCK", "httpRequest": {"clientIp": "8.8.4.4", "headers": [{"name": "Host", "value": "login.bank.example.in"}]}}
    await send(app, key, "/integrations/waf-edr-cloud/ingest", {"source": "aws_waf", "events": [aws] * 60})
    await drain(PAYMENTS)
    flood = (await bank.owner.get("/intelligence/alerts?rule_code=BS_EDGE_BOT_FLOOD"))["data"]
    assert [f["entity_ref"] for f in flood] == ["login.bank.example.in"] and flood[0]["occurrence_count"] >= 200


async def test_attacked_computer_with_weak_software_and_odd_transfers_becomes_one_case(app):
    t = await make_tenant(app)
    asset = await t.asset("srv-pay-1")
    key = await t.key("integrations:ingest")
    await send(app, key, "/integrations/waf-edr-cloud/ingest", {"source": "crowdstrike", "events": [SAMPLES["crowdstrike"][0]]})
    await drain(PAYMENTS)
    from app.modules.intelligence_hub.alerts import raise_alert

    async with db_session(org_id=t.id) as db:
        for engine, rule in (("securebank_auditor", "SBA_CVE"), ("fraudsense", "FS_VELOCITY_5M")):
            await raise_alert(db, uuid.UUID(t.id), engine=engine, rule=rule, target="x", title=rule, description="x", score=80, confidence=0.8, explanation={}, at=NOW, asset_id=uuid.UUID(asset))
    found = {c["rule"]: c for c in await correlate_org(uuid.UUID(t.id))}
    assert found["CORR-013"]["incident_id"] and found["CORR-013"]["severity"] == "critical"


# --- imitated domains -----------------------------------------------------------------------------------------------
@pytest.mark.parametrize(("other", "at_least"), [
    ("examplebank.com", 78), ("examp1ebank.in", 90), ("exarnplebank.in", 90), ("examplbank.in", 84), ("examplebank-login.in", 86), ("ex\u0430mplebank.in".encode("idna").decode(), 90), ("examplebank.in.secure-check.net", 92), ("kyc-examplebank.co.in", 86),
])  # fmt: skip
def test_imitations_are_recognised(other, at_least):
    verdict = lookalikes.judge("examplebank.in", other)
    assert verdict and verdict[0] >= at_least, (other, verdict)


@pytest.mark.parametrize("other", ["examplebank.in", "www.examplebank.in", "otherbank.in", "sample.com", "bank.in", "hdfc.com"])
def test_other_sites_are_left_alone(other):
    assert lookalikes.judge("examplebank.in", other) is None


def test_variants_are_plausible_names():
    names = lookalikes.variants("my-bank.co.in")
    assert len(names) <= 150 and "my-bank.com" in names and "my-bank-login.co.in" in names and "my-bank.co.in" not in names
    missed = [n for n in names if not lookalikes.judge("my-bank.co.in", n)]
    assert missed == [], missed


async def test_certificate_log_to_alert(app, bank, monkeypatch):
    from app.core.ssrf_guard import GuardedClient

    name = f"examplebank{uuid.uuid4().hex[:4]}.in"
    domain = await bank.verified_domain(name, await bank.asset(name, "domain"))
    label = name.split(".")[0]
    answer = [
        {"issuer_name": "C=US, O=Let's Encrypt, CN=R3", "name_value": f"{name}\nwww.{name}", "not_before": "2026-12-01T00:00:00"},
        {"issuer_name": "C=US, O=Free CA, CN=X", "name_value": f"*.{label}-login.com", "not_before": "2026-12-30T00:00:00"},
        {"issuer_name": "C=US, O=Free CA, CN=X", "name_value": "unrelated.example", "not_before": "bad"},
    ]
    asked = []

    async def log(query):
        asked.append(query)
        return answer

    async def dns(candidate):
        return candidate == f"{label}.com"

    monkeypatch.setattr(lookalikes, "certificates", log)
    monkeypatch.setattr(lookalikes, "exists", dns)
    got = await lookalikes.check_domain(uuid.UUID(bank.id), uuid.UUID(domain))
    assert got["new"] == 2 and got["error"] is None and asked == [f"%{label}%"]
    rows = {r["domain"]: r for r in (await bank.owner.get("/leakwatch/lookalike-domains"))["data"]}
    assert rows[f"{label}-login.com"]["issuer"] == "Free CA" and rows[f"{label}.com"]["issuer"] is None
    assert (await lookalikes.check_domain(uuid.UUID(bank.id), uuid.UUID(domain)))["new"] == 0
    assert (await bank.owner.get("/intelligence/alerts?rule_code=LW_NEW_CERT_ISSUER"))["data"] == []  # the first look only learns
    answer.append({"issuer_name": "C=XX, O=Strange CA", "name_value": name, "not_before": "2027-01-01T00:00:00"})
    await lookalikes.check_domain(uuid.UUID(bank.id), uuid.UUID(domain))
    assert "Strange CA" in (await bank.owner.get("/intelligence/alerts?rule_code=LW_NEW_CERT_ISSUER"))["data"][0]["description"]
    one = rows[f"{label}.com"]["id"]
    await bank.owner.patch(f"/leakwatch/lookalike-domains/{one}", {"takedown_status": "ours"})
    assert one not in {r["id"] for r in (await bank.owner.get("/leakwatch/lookalike-domains"))["data"]}

    monkeypatch.undo()

    def broken(self, *a, **k):
        raise httpx.ConnectError("down")

    monkeypatch.setattr(GuardedClient, "stream", broken)
    monkeypatch.setattr(lookalikes, "exists", dns)
    assert "did not answer" in (await lookalikes.check_domain(uuid.UUID(bank.id), uuid.UUID(domain)))["error"]


# --- own feeds ------------------------------------------------------------------------------------------------------
def indicator(pattern: str, **extra) -> dict:
    return {"type": "indicator", "id": f"indicator--{uuid.uuid4()}", "pattern_type": "stix", "pattern": pattern, **extra}


def test_stix_patterns():
    assert stix.terms("[ipv4-addr:value = '45.9.1.2'] OR [domain-name:value = 'Evil.example.com']") == [("ip", "45.9.1.2"), ("domain", "evil.example.com")]
    assert stix.terms("[file:hashes.'SHA-256' = '" + "A" * 64 + "']") == [("hash", "a" * 64)]
    for left_out in ("[ipv4-addr:value = '45.9.1.2' AND network-traffic:dst_port = 1]", "[ipv4-addr:value = '10.0.0.1']", "[ipv4-addr:value = '45.9.0.0/16']", "[domain-name:value LIKE '%bank%']", "nonsense"):
        assert stix.terms(left_out) == [], left_out
    items, skipped = stix.read_objects([indicator("[ipv4-addr:value = '45.9.1.2']", confidence=90), indicator("[ipv4-addr:value = '45.9.1.3']", revoked=True), indicator("[ipv4-addr:value = '45.9.1.4']", valid_until="2020-01-01T00:00:00Z"), {"type": "malware"}, "junk"])
    assert [(i["value"], i["reputation_score"]) for i in items] == [("45.9.1.2", 90)] and skipped == 2


async def test_own_feed_stays_with_its_organisation(app, bank, other):
    ip = f"45.9.{uuid.uuid4().int % 250}.{uuid.uuid4().int % 250}"
    bundle = {"type": "bundle", "objects": [indicator(f"[ipv4-addr:value = '{ip}']", confidence=95, indicator_types=["malicious-activity"])]}
    assert (await bank.owner.post("/intelligence/feeds/stix-import?source=CERT-In", bundle))["data"] == {"stored": 1, "skipped": 0}
    await bank.owner.post("/intelligence/feeds/stix-import?source=CERT-In", {"no": "bundle"}, 422)
    async with db_session(org_id=bank.id) as db:
        assert await ip_reputation(db, ip) == {"score": 95, "sources": ["CERT-In"], "tags": ["malicious-activity"]}
    async with db_session(org_id=other.id) as db:
        assert (await ip_reputation(db, ip))["score"] is None
    assert (await bank.owner.get(f"/intelligence/threat-intel?ioc_type=ip&value={ip}"))["data"]["verdict"] == "malicious"
    assert (await bank.owner.get("/intelligence/feeds/own"))["data"][0]["count"] == 1
    await bank.owner.call("DELETE", "/intelligence/feeds/own?source=CERT-In")
    async with db_session(org_id=bank.id) as db:
        assert (await ip_reputation(db, ip))["score"] is None


class Web:
    """Stands in for the other system and keeps what it was asked."""

    def __init__(self, answer):
        self.calls, self.answer = [], answer

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        return self.answer(request)


@pytest.fixture
def web(monkeypatch):
    def use(module, answer) -> Web:
        fake = Web(answer)
        monkeypatch.setattr(module, "GuardedClient", lambda *, timeout=5, **kw: httpx.AsyncClient(transport=httpx.MockTransport(fake), **kw))
        return fake

    return use


async def test_taxii_pull_reads_pages_and_continues_next_time(app, bank, web, monkeypatch):
    from app.modules.integrations import router as integrations

    async def fine(*_a, **_k):
        return "1.1.1.1"

    monkeypatch.setattr(integrations, "check_url", fine)
    made = (await bank.owner.post("/integrations", {"provider_name": "taxii", "display_name": "MISP", "config": {"collection_url": "https://taxii.example.org/c/1"}, "credentials": {"username": "feed-user", "password": "feed-password"}}, 201))["data"]
    assert "feed-password" not in json.dumps(made)

    def answer(r: httpx.Request) -> httpx.Response:
        last = r.url.params.get("next") == "p2"
        page = {"objects": [indicator(f"[ipv4-addr:value = '45.8.1.{2 if last else 1}']")], "more": not last, **({} if last else {"next": "p2"})}
        return httpx.Response(200, json=page, headers={"X-TAXII-Date-Added-Last": "2027-01-01T00:00:00Z"})

    fake = web(stix, answer)
    assert (await bank.owner.post("/intelligence/feeds/stix-sync", {"integration_id": made["id"]}))["data"] == {"stored": 2, "skipped": 0, "error": None}
    assert fake.calls[0].headers["accept"].startswith("application/taxii+json") and fake.calls[0].headers["authorization"].startswith("Basic ")
    await bank.owner.post("/intelligence/feeds/stix-sync", {"integration_id": made["id"]})
    assert fake.calls[2].url.params["added_after"] == "2027-01-01T00:00:00Z"
    web(stix, lambda _: httpx.Response(401))
    assert "401" in (await bank.owner.post("/intelligence/feeds/stix-sync", {"integration_id": made["id"]}))["data"]["error"]


# --- direct containment ---------------------------------------------------------------------------------------------
TENANT, CLIENT = str(uuid.uuid4()), str(uuid.uuid4())
TOOLS = {
    "okta": ({"org_url": "https://demo-bank.okta.com"}, {"api_token": "okta-token-123"}), "entra": ({"tenant_id": TENANT, "client_id": CLIENT}, {"client_secret": "entra-secret-123"}),
    "cloudflare": ({"account_id": "a" * 32}, {"api_token": "cf-token-12345"}),
}  # fmt: skip


async def tool(t, provider: str) -> dict:
    config, credentials = TOOLS[provider]
    return (await t.owner.post("/integrations", {"provider_name": provider, "display_name": provider, "config": config, "credentials": credentials}, 201))["data"]


async def contain(t, sink: dict, playbook: str, target: str) -> dict:
    case = (await t.owner.post("/incidents", {"title": "Containment", "severity": "high"}, 201))["data"]["id"]
    analyst, lead = await t.member("security_analyst"), await t.member("security_lead")
    asked = (await analyst.post("/soar/actions", {"incident_id": case, "integration_id": sink["id"], "playbook": playbook, "target_ref": target, "justification": "Agreed with the shift lead on the phone."}, 201))["data"]
    return (await lead.post(f"/soar/actions/{asked['id']}/decision", {"decision": "approve"}))["data"]


async def test_okta_entra_and_cloudflare_get_the_right_calls(app, bank, web):
    fake = web(adapters, lambda r: httpx.Response(200, json={"access_token": "graph-token"}))
    okta, entra, cloudflare = [await tool(bank, n) for n in ("okta", "entra", "cloudflare")]
    assert (await contain(bank, okta, "revoke_sessions", "a/b@bank.in"))["status"] == "executed"
    assert fake.calls[-1].method == "DELETE" and str(fake.calls[-1].url) == "https://demo-bank.okta.com/api/v1/users/a%2Fb%40bank.in/sessions?oauthTokens=true"
    await contain(bank, okta, "disable_account", "x@bank.in")
    assert fake.calls[-1].url.path.endswith("/lifecycle/suspend")
    await contain(bank, entra, "disable_account", "x@bank.in")
    login, off, end = fake.calls[-3:]
    assert login.url.host == "login.microsoftonline.com" and off.method == "PATCH" and json.loads(off.content) == {"accountEnabled": False} and end.url.path.endswith("/revokeSignInSessions")
    assert end.headers["authorization"] == "Bearer graph-token"
    await contain(bank, cloudflare, "block_ip", "45.9.1.2")
    assert json.loads(fake.calls[-1].content)["configuration"] == {"target": "ip", "value": "45.9.1.2"}


async def test_containment_limits_and_failures(app, bank, web):
    web(adapters, lambda r: httpx.Response(403))
    okta, cloudflare = await tool(bank, "okta"), await tool(bank, "cloudflare")
    failed = await contain(bank, okta, "revoke_sessions", "x@bank.in")
    assert failed["status"] == "failed" and "403" in failed["result"]["error"] and "okta-token" not in json.dumps(failed)
    case = (await bank.owner.post("/incidents", {"title": "Limits", "severity": "high"}, 201))["data"]["id"]
    ask = {"incident_id": case, "justification": "Trying what must not be possible."}
    await bank.owner.post("/soar/actions", {**ask, "integration_id": okta["id"], "playbook": "block_ip", "target_ref": "45.9.1.2"}, 422)
    for private in ("10.0.0.5", "192.168.1.1", "203.0.113.9"):
        await bank.owner.post("/soar/actions", {**ask, "integration_id": cloudflare["id"], "playbook": "block_ip", "target_ref": private}, 422)
    web(adapters, lambda r: httpx.Response(200, text="not json"))
    entra = await tool(bank, "entra")
    assert (await contain(bank, entra, "revoke_sessions", "x@bank.in"))["status"] == "failed"  # never left half done


async def test_tool_settings_cannot_point_elsewhere(app, bank):
    for provider, config in (("okta", {"org_url": "https://evil.example/okta.com"}), ("okta", {"org_url": "https://x.okta.com.evil.example"}), ("entra", {"tenant_id": "../../x", "client_id": CLIENT}), ("cloudflare", {"account_id": "../" + "a" * 29})):
        credentials = TOOLS[provider][1]
        await bank.owner.post("/integrations", {"provider_name": provider, "display_name": "bad", "config": config, "credentials": credentials}, 422)


async def test_aws_waf_list_keeps_what_others_added(monkeypatch):
    class Locked(Exception): ...

    class Waf:
        addresses, token, clashes = ["1.1.1.1/32"], 1, 1

        class exceptions:
            WAFOptimisticLockException = Locked

        def get_ip_set(self, **_):
            return {"IPSet": {"Addresses": list(self.addresses)}, "LockToken": str(self.token)}

        def update_ip_set(self, Addresses, LockToken, **_):  # noqa: N803
            if self.clashes:
                self.clashes, self.addresses, self.token = 0, [*self.addresses, "2.2.2.2/32"], 2
                raise Locked
            assert LockToken == str(self.token)
            self.addresses = Addresses

    waf = Waf()
    from app.modules.integrations import aws

    monkeypatch.setattr(aws, "session_for", lambda *_: type("S", (), {"client": lambda *_: waf})())
    adapters._waf_block({"role_arn": "r", "external_id": "e", "region": "ap-south-1", "ip_set_name": "n", "ip_set_id": "i", "scope": "REGIONAL"}, "45.9.1.2/32")
    assert waf.addresses == ["1.1.1.1/32", "2.2.2.2/32", "45.9.1.2/32"]


