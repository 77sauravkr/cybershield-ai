import base64
import json
import uuid
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import text, update

from app.core.config import get_settings
from app.core.redis import get_redis
from app.db.models import User
from app.db.session import db_session
from tests.conftest import PASSWORD, PORT, Person, ago, make_client, make_tenant, outbox, register_person


@pytest.fixture(scope="module")
async def admin(app):
    p = await register_person(app)
    async with db_session(user_id=p.user_id) as db:
        await db.execute(update(User).where(User.id == uuid.UUID(p.user_id)).values(is_platform_admin=True))
    from app.core.deps import invalidate_policy

    await invalidate_policy(user_id=p.user_id)
    return p


# --- platform admin -------------------------------------------------------------------------------------------------
async def test_admin_console_and_isolation(app, admin, tenant):
    denied = await tenant.owner.get("/admin/tenants", 403)
    assert denied["error"]
    rows = (await admin.get(f"/admin/tenants?search={tenant.slug}"))["data"]
    assert len(rows) == 1 and set(rows[0]) == {"id", "name", "slug", "industry_type", "plan_tier", "status", "eps_limit", "created_at", "members", "assets", "events_24h"}
    for path in ("/incidents", "/assets", "/bankshield/events", "/intelligence/risk-posture"):
        assert (await admin.client.get(f"/api/v1{path}")).status_code == 403
    health = (await admin.get("/admin/system-health"))["data"]
    assert health["database"]["event_partitions"] and "events_lag" in health["streams"]
    victim = await make_tenant(app)
    await admin.patch(f"/admin/tenants/{victim.id}", {"status": "suspended", "reason": "Unpaid invoice"})
    assert (await victim.owner.get("/assets", 403))["error"]["code"] == "ORG_SUSPENDED"
    await admin.patch(f"/admin/tenants/{victim.id}", {"status": "active", "eps_limit": 1, "reason": "Paid now"})
    key = await victim.key("bankshield:ingest")
    from tests.conftest import login_event

    async with make_client(app) as c:
        r = await c.post("/api/v1/bankshield/events", json={"events": [login_event() for _ in range(30)]}, headers={"X-API-Key": key})
        assert r.status_code == 429


async def test_model_gates_and_drift(admin):
    models = (await admin.get("/admin/ml-models"))["data"]
    live = next(m for m in models if m["engine"] == "bankshield")
    assert live["deployment_stage"] == "production" and not live["failed_gates"]
    assert (await admin.post(f"/admin/ml-models/{live['id']}/stage", {"action": "retire", "reason": "testing"}, 409))["error"]["code"] == "CHAMPION_IN_USE"
    async with db_session() as db:
        for version, auc in (("v-bad", 0.4), ("v-good", 0.9)):
            await db.execute(text("INSERT INTO model_versions (model_name, engine, version, algorithm, artifact_s3_key, artifact_sha256, metrics_json, training_data_note) VALUES ('bankshield-iforest','bankshield',:v,'x','x',repeat('0',64),CAST(:m AS jsonb),'test')"), {"v": version, "m": json.dumps({"pr_auc": auc, "roc_auc": 0.95, "recall_at_fpr_2pct": 0.9})})
    ids = {m["version"]: m["id"] for m in (await admin.get("/admin/ml-models"))["data"] if m["engine"] == "bankshield"}
    act = lambda v, a, s=200: admin.post(f"/admin/ml-models/{ids[v]}/stage", {"action": a, "reason": "testing"}, s)  # noqa: E731
    assert (await act("v-good", "promote", 409))["error"]["code"] == "SHADOW_REQUIRED"
    await act("v-bad", "shadow"), await act("v-good", "shadow")
    assert (await act("v-bad", "promote", 409))["error"]["code"] == "PROMOTION_GATE_FAILED"
    await act("v-good", "promote")
    stages = {m["version"]: m["deployment_stage"] for m in (await admin.get("/admin/ml-models"))["data"] if m["engine"] == "bankshield"}
    assert stages["v-good"] == "production" and stages["v1.0.0"] == "retired"
    # A model whose file does not match the registry never scores: rules carry on alone.
    from app.ml.registry import reset_cache, serving

    reset_cache()
    assert (await serving("bankshield")).champion is None
    await act("v1.0.0", "rollback")
    reset_cache()
    assert (await serving("bankshield")).champion is not None
    assert (await admin.post("/admin/ml-models/drift-check"))["data"]


# --- integrations, SOAR, agent --------------------------------------------------------------------------------------
@pytest.fixture
def sink():
    """Catches webhook posts on the one address that the guard permits during tests."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    got = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            got.append((dict(self.headers), self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200), self.end_headers()

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", PORT), H)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield got, f"http://127.0.0.1:{PORT}/hook"
    server.shutdown(), server.server_close()


async def test_integration_secrets_and_ssrf(tenant):
    body = {"provider_name": "slack", "display_name": "SOC channel", "credentials": {"webhook_url": "https://10.0.0.1/hook"}}
    assert (await tenant.owner.post("/integrations", body, 422))["error"]["code"] == "SSRF_TARGET_BLOCKED"
    await tenant.owner.post("/integrations", {"provider_name": "hibp", "display_name": "Feed", "credentials": {"api_key": "abcdefgh12345678"}}, 201)
    listed = json.dumps(await tenant.owner.get("/integrations"))
    assert "abcdefgh" not in listed and "****5678" in listed
    async with db_session(org_id=tenant.id) as db:
        raw = (await db.execute(text("SELECT encrypted_credentials FROM integrations WHERE provider_name = 'hibp'"))).scalar()
    assert b"abcdefgh" not in raw
    aws = {"provider_name": "aws", "display_name": "Prod AWS", "config": {"role_arn": "arn:aws:iam::123456789012:role/cs-read", "region": "ap-south-1", "services": ["securityhub"]}}
    made = (await tenant.owner.post("/integrations", aws, 201))["data"]
    assert made["config"]["external_id"].startswith("cs-")
    await tenant.owner.post("/integrations", {**aws, "config": {**aws["config"], "external_id": "mine"}}, 422)


async def test_soar_needs_two_people(tenant, sink):
    got, url = sink
    hook = (await tenant.owner.post("/integrations", {"provider_name": "soar_webhook", "display_name": "IdP bridge", "config": {"webhook_url": url}}, 201))["data"]
    secret = hook["shown_once"]["signing_secret"]
    lead = await tenant.member("security_lead")
    case = (await lead.post("/incidents", {"title": "Contain this", "severity": "critical"}, 201))["data"]
    ask = {"incident_id": case["id"], "integration_id": hook["id"], "playbook": "revoke_sessions", "target_ref": "usr_9", "justification": "Impossible travel followed by an API key change"}
    first = (await lead.post("/soar/actions", ask, 201))["data"]
    assert not got
    assert (await lead.post(f"/soar/actions/{first['id']}/decision", {"decision": "approve"}, 403))["error"]["code"] == "FOUR_EYES_REQUIRED"
    done = (await tenant.owner.post(f"/soar/actions/{first['id']}/decision", {"decision": "approve"}))["data"]
    assert done["status"] == "executed" and len(got) == 1
    headers, raw = got[0]
    from app.core.security import hmac_signature

    assert headers["X-CyberShield-Signature"] == hmac_signature(secret, headers["X-CyberShield-Timestamp"].encode() + b"." + raw)
    await tenant.owner.post(f"/soar/actions/{first['id']}/decision", {"decision": "approve"}, 409)
    assert len(got) == 1


async def test_an_agent_pinned_to_its_certificate(app, tenant, monkeypatch, tmp_path):
    """The agent makes a real mutual TLS connection. What the load balancer would pass on is then given to the API."""
    import hashlib
    import ssl
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from ipaddress import ip_address
    from urllib.parse import quote

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    from app.agent.__main__ import main

    def certificate(name: str) -> bytes:
        key, subject = ec.generate_private_key(ec.SECP256R1()), x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
        now = datetime.now(UTC)
        cert = (
            x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), False).sign(key, hashes.SHA256())
        )  # fmt: skip
        (tmp_path / f"{name}.key").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        (tmp_path / f"{name}.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        return cert.public_bytes(serialization.Encoding.DER)

    der = certificate("agent")
    certificate("server"), certificate("stranger")
    seen = []

    class Front(BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append(ssl.DER_cert_to_PEM_cert(self.connection.getpeercert(binary_form=True)))
            self.send_response(200), self.end_headers(), self.wfile.write(b'{"data": null}')

    front = HTTPServer(("127.0.0.1", 0), Front)
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile=str(tmp_path / "agent.crt"))
    context.load_cert_chain(tmp_path / "server.crt", tmp_path / "server.key")
    context.verify_mode = ssl.CERT_REQUIRED
    front.socket = context.wrap_socket(front.socket, server_side=True)
    threading.Thread(target=front.serve_forever, daemon=True).start()
    for name in ("agent", "stranger"):
        for k, v in {"CYBERSHIELD_URL": f"https://127.0.0.1:{front.server_port}", "AGENT_KEY": "csa_x", "AGENT_ALLOWED_NETWORKS": "10.1.0.0/16", "AGENT_CA_FILE": str(tmp_path / "server.crt"), "AGENT_CLIENT_CERT": str(tmp_path / f"{name}.crt"), "AGENT_CLIENT_KEY": str(tmp_path / f"{name}.key")}.items():
            monkeypatch.setenv(k, v)
        await main(once=True)
    front.shutdown(), front.server_close()
    assert len(seen) == 1  # the stranger did not get through

    body = {"name": "Pinned agent", "allowed_networks": ["10.1.0.0/16"], "allowed_hosts": ["127.0.0.1"], "cert_fingerprint_sha256": hashlib.sha256(der).hexdigest()}
    agent = (await tenant.owner.post("/agents", body, 201))["data"]
    monkeypatch.setattr(get_settings(), "trusted_proxy_count", 1)
    passed_on, other = quote(seen[0], safe="+=/"), quote((tmp_path / "stranger.crt").read_text(), safe="+=/")
    async with make_client(app) as c:
        c.headers["X-Agent-Key"] = agent["agent_key"]
        got = [(await c.post("/api/v1/agents/pull", headers=h)).status_code for h in ({}, {"X-Amzn-Mtls-Clientcert": other}, {"X-Amzn-Mtls-Clientcert": passed_on})]
    assert got == [401, 401, 200]


async def test_private_network_agent(app, tenant, monkeypatch):
    from app.agent.__main__ import narrow, step
    from tests.vulnerable_api import serve

    assert narrow(["10.1.0.0/16"], ["10.1.2.0/24", "192.168.0.0/24"]) == ["10.1.2.0/24"]
    await tenant.owner.post("/agents", {"name": "DC agent", "allowed_networks": ["8.8.8.0/24"], "allowed_hosts": ["x.corp"]}, 422)
    lead = await tenant.member("security_lead")
    await lead.post("/agents", {"name": "DC agent", "allowed_networks": ["10.1.0.0/16"], "allowed_hosts": ["127.0.0.1"]}, 403)
    agent = (await tenant.owner.post("/agents", {"name": "DC agent", "allowed_networks": ["10.1.0.0/16"], "allowed_hosts": ["127.0.0.1"]}, 201))["data"]
    asset = await tenant.asset("Core banking API", "api_service", exposure="internal")
    base = f"http://127.0.0.1:{PORT}"
    await tenant.owner.post("/api-guardian/endpoints", {"asset_id": asset, "base_url": base, "endpoints": [{"method": "GET", "path_pattern": "/admin/users", "auth_scheme": "bearer"}]}, 201)
    body = {"asset_id": asset, "base_url": base, "scan_profile": "auth_and_cors", "rate_limit_rps": 10, "authorization_confirmed": True, "agent_id": agent["id"]}
    scan = (await tenant.owner.post("/api-guardian/scans", body, 202))["data"]
    assert (await tenant.owner.get(f"/api-guardian/scans/{scan['scan_id']}"))["data"]["status"] == "queued"
    server = serve(PORT)
    try:
        async with make_client(app) as c:
            assert (await c.post("/api/v1/agents/pull", headers={"X-Agent-Key": "csa_wrong"})).status_code == 401
            c.headers["X-Agent-Key"] = agent["agent_key"]
            assert await step(c, ["10.1.0.0/16"]) is True
            assert await step(c, ["10.1.0.0/16"]) is False
    finally:
        server.shutdown(), server.server_close()
    done = (await tenant.owner.get(f"/api-guardian/scans/{scan['scan_id']}"))["data"]
    assert done["status"] == "completed" and done["findings_count"] >= 2, done
    await tenant.owner.call("DELETE", f"/agents/{agent['id']}")
    async with make_client(app) as c:
        assert (await c.post("/api/v1/agents/pull", headers={"X-Agent-Key": agent["agent_key"]})).status_code == 401


async def test_aws_findings_become_alerts(tenant, monkeypatch):
    from moto import mock_aws

    from app.modules.integrations import aws

    made = next(i for i in (await tenant.owner.get("/integrations"))["data"] if i["provider_name"] == "aws")
    account = await tenant.asset("AWS 123456789012", "cloud_account")
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    finding = {"SchemaVersion": "2018-10-08", "Id": "f-1", "ProductArn": "arn:aws:securityhub:ap-south-1::product/aws/guardduty", "GeneratorId": "g", "AwsAccountId": "123456789012", "Types": ["TTPs"], "CreatedAt": now, "UpdatedAt": now, "Severity": {"Label": "HIGH"}, "Title": "Root key used", "Description": "d", "Resources": [{"Type": "AwsAccount", "Id": "AWS::::Account:123456789012"}], "RecordState": "ACTIVE", "Workflow": {"Status": "NEW"}}
    for k, v in {"AWS_ACCESS_KEY_ID": "x", "AWS_SECRET_ACCESS_KEY": "x"}.items():
        monkeypatch.setenv(k, v)
    with mock_aws():
        import boto3

        session = aws.session_for(made["config"]["role_arn"], made["config"]["external_id"], "ap-south-1")
        assert session.get_credentials().token
        boto3.client("securityhub", region_name="ap-south-1")
        monkeypatch.setattr(aws, "session_for", lambda *_: _FakeSession(finding))
        assert await aws.sync(uuid.UUID(tenant.id), uuid.UUID(made["id"])) == 1
        assert await aws.sync(uuid.UUID(tenant.id), uuid.UUID(made["id"])) == 1
    alerts = [a for a in (await tenant.owner.get("/intelligence/alerts?engine=intelligence_hub"))["data"] if a["title"] == "Root key used"]
    assert len(alerts) == 1 and alerts[0]["asset_id"] == account and alerts[0]["severity"] == "high"


class _FakeSession:
    def __init__(self, finding):
        self.finding = finding

    def client(self, _):
        return self

    def get_paginator(self, _):
        return self

    def paginate(self, **_):
        return [{"Findings": [self.finding]}]


# --- notifications --------------------------------------------------------------------------------------------------
async def test_email_retry_and_escalation(app, tenant, monkeypatch):
    from app.modules.notifications import delivery

    lead = await tenant.member("security_lead")

    async def down(*_a, **_k):
        raise OSError("mail server is down")

    monkeypatch.setattr(delivery, "send_email", down)
    case = (await tenant.owner.post("/incidents", {"title": "Mail outage case", "severity": "critical", "asset_id": await tenant.asset("Critical thing")}, 201))["data"]
    assert case["priority"] == "P1"
    async with db_session(org_id=tenant.id) as db:
        rows = (await db.execute(text("SELECT id, delivery_status, retry_count FROM notifications WHERE channel='email' AND source_id = :i AND user_id = :u"), {"i": case["id"], "u": lead.user_id})).all()
    assert rows and rows[0][1] == "retrying" and rows[0][2] == 1
    for _ in range(4):
        await delivery.deliver_notification(tenant.id, str(rows[0][0]))
    async with db_session(org_id=tenant.id) as db:
        assert (await db.execute(text("SELECT delivery_status FROM notifications WHERE id = :i"), {"i": rows[0][0]})).scalar() == "failed_dlq"
        await db.execute(text("UPDATE incidents SET created_at = now() - interval '16 minutes' WHERE id = :i"), {"i": case["id"]})
    monkeypatch.undo()
    assert await delivery.escalate(uuid.UUID(tenant.id)) == 1
    assert await delivery.escalate(uuid.UUID(tenant.id)) == 0
    inbox = (await lead.get("/notifications"))["data"]["items"]
    assert any("waited 15 minutes" in n["title"] for n in inbox)
    await lead.post("/notifications/read-all")
    assert (await lead.get("/notifications?unread=true"))["data"]["unread_count"] == 0


# --- single sign-on and passkeys ------------------------------------------------------------------------------------
async def test_oidc_sign_in(app, monkeypatch):
    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa

    from app.modules.auth import sso

    t = await make_tenant(app)
    domain = f"sso-{uuid.uuid4().hex[:6]}.co.in"
    body = {"protocol": "oidc", "display_name": "Okta", "email_domain": domain, "issuer": "https://idp.co.in", "client_id": "cid", "client_secret": "topsecret-value"}
    assert (await t.owner.post("/sso/connections", body, 403))["error"]["code"] == "DOMAIN_NOT_VERIFIED"
    await t.verified_domain(domain, await t.asset(domain, "domain"))
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key())) | {"kid": "k1", "alg": "RS256"}

    async def fake_json(url):
        return {"keys": [jwk]} if url.endswith("/jwks") else {"issuer": "https://idp.co.in", "authorization_endpoint": "https://idp.co.in/auth", "token_endpoint": "https://idp.co.in/token", "jwks_uri": "https://idp.co.in/jwks"}

    monkeypatch.setattr(sso, "_get_json", fake_json)
    made = (await t.owner.post("/sso/connections", body, 201))["data"]
    assert "topsecret" not in json.dumps(made)
    state = {}

    class Provider:
        def __init__(self, **_): ...
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_): ...
        async def post(self, _url, data):
            import httpx

            now = datetime.now(UTC)
            claims = {"iss": "https://idp.co.in", "aud": "cid", "sub": "1", "iat": now, "exp": now + timedelta(minutes=5), "email": state["email"], "nonce": state["nonce"], "amr": ["mfa"], **({"auth_time": state["auth_time"]} if state.get("auth_time") else {})}
            return httpx.Response(200, json={"id_token": jwt.encode(claims, key, "RS256", headers={"kid": "k1"})}, request=httpx.Request("POST", "https://idp.co.in/token"))

    monkeypatch.setattr(sso, "GuardedClient", Provider)

    async def sign_in(email, nonce=None, client=None):
        c = client or make_client(app)
        go = await c.post("/api/v1/auth/sso/start", json={"email": f"any@{domain}"})
        q = parse_qs(urlsplit(go.json()["data"]["redirect_url"]).query)
        state.update(email=email, nonce=nonce or q["nonce"][0])
        return c, await c.get(f"/api/v1/auth/sso/oidc/callback?state={q['state'][0]}&code=abc"), q

    c, r, q = await sign_in(f"new.person@{domain}")
    assert r.status_code == 303 and r.headers["location"].endswith("/sso-complete"), r.headers["location"]
    tokens = (await c.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": c.cookies["cs_csrf"]})).json()["data"]
    assert tokens["organization_id"] == t.id and tokens["roles"] == ["security_analyst"]

    def mfa_time(access):
        return jwt.decode(access, options={"verify_signature": False})["last_mfa_at"]

    assert mfa_time(tokens["access_token"]) is None  # the provider did not say when, so it does not count as fresh
    now = int(datetime.now(UTC).timestamp())
    for said, kept in ((now - 7200, now - 7200), (now + 9999, now)):  # an old sign-in stays old; the future becomes now
        state["auth_time"] = said
        c, _, _ = await sign_in(f"new.person@{domain}")
        tokens = (await c.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": c.cookies["cs_csrf"]})).json()["data"]
        assert abs(mfa_time(tokens["access_token"]) - kept) < 5
    methods = await c.get("/api/v1/auth/mfa/step-up", headers={"Authorization": f"Bearer {tokens['access_token']}"})
    assert methods.json()["data"]["methods"] == ["sso"]
    go = await c.post("/api/v1/auth/sso/start", json={"email": f"any@{domain}", "reauthenticate": True})
    again = parse_qs(urlsplit(go.json()["data"]["redirect_url"]).query)
    assert again["max_age"] == ["0"] and again["prompt"] == ["login"]
    assert "sso_error" in (await c.get(f"/api/v1/auth/sso/oidc/callback?state={q['state'][0]}&code=abc")).headers["location"]
    assert "SSO_TOKEN_INVALID" in (await sign_in(f"x@{domain}", nonce="wrong"))[1].headers["location"]
    assert "SSO_DOMAIN_MISMATCH" in (await sign_in("ceo@other-bank.co.in"))[1].headers["location"]
    async with make_client(app) as thief:  # someone else's browser cannot finish this sign-in
        go = await make_client(app).post("/api/v1/auth/sso/start", json={"email": f"any@{domain}"})
        s = parse_qs(urlsplit(go.json()["data"]["redirect_url"]).query)["state"][0]
        assert "SSO_STATE_INVALID" in (await thief.get(f"/api/v1/auth/sso/oidc/callback?state={s}&code=a")).headers["location"]


async def test_saml_sign_in(app):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from lxml import etree
    from signxml import XMLSigner

    t = await make_tenant(app)
    domain = f"saml-{uuid.uuid4().hex[:6]}.co.in"
    await t.verified_domain(domain, await t.asset(domain, "domain"))
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "idp")])
    cert = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1).not_valid_before(ago(days=1)).not_valid_after(datetime.now(UTC) + timedelta(days=9)).add_extension(x509.BasicConstraints(ca=True, path_length=None), True).sign(key, hashes.SHA256())
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    from app.modules.auth import sso

    async def fine(*_a, **_k):
        return "1.1.1.1"

    original, sso.check_url = sso.check_url, fine
    try:
        made = (await t.owner.post("/sso/connections", {"protocol": "saml", "display_name": "ADFS", "email_domain": domain, "idp_entity_id": "urn:idp", "idp_sso_url": "https://idp.co.in/sso", "idp_certificate_pem": pem}, 201))["data"]
    finally:
        sso.check_url = original

    def build(request_id, email, audience=None, sign=True, authn=None):
        later, now = (datetime.now(UTC) + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ"), datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        a = etree.fromstring(f'<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a1" Version="2.0" IssueInstant="{now}"><saml:Issuer>urn:idp</saml:Issuer><saml:Subject><saml:NameID>{email}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData Recipient="{made["acs_url"]}" InResponseTo="{request_id}" NotOnOrAfter="{later}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{now}" NotOnOrAfter="{later}"><saml:AudienceRestriction><saml:Audience>{audience or made["entity_id"]}</saml:Audience></saml:AudienceRestriction></saml:Conditions></saml:Assertion>')
        if authn:
            ns = "urn:oasis:names:tc:SAML:2.0:assertion"
            a.append(etree.fromstring(f'<s:AuthnStatement xmlns:s="{ns}" AuthnInstant="{authn}"><s:AuthnContext><s:AuthnContextClassRef>https://refeds.org/profile/multi-factor</s:AuthnContextClassRef></s:AuthnContext></s:AuthnStatement>'))
        if sign:
            a = XMLSigner(c14n_algorithm="http://www.w3.org/2001/10/xml-exc-c14n#").sign(a, key=key, cert=pem, reference_uri="_a1")
        r = etree.Element("{urn:oasis:names:tc:SAML:2.0:protocol}Response")
        r.append(a)
        return r

    async def attempt(change=None, **kw):
        c = make_client(app)
        go = (await c.post("/api/v1/auth/sso/start", json={"email": f"a@{domain}"})).json()["data"]["redirect_url"]
        q = parse_qs(urlsplit(go).query)
        import re
        import zlib

        request_id = re.search(r'ID="(_\w+)"', zlib.decompress(base64.b64decode(q["SAMLRequest"][0]), -15).decode()).group(1)
        doc = build(kw.pop("request_id", request_id), kw.pop("email", f"saml.user@{domain}"), **kw)
        if change:
            change(doc)
        r = await c.post(urlsplit(made["acs_url"]).path, data={"SAMLResponse": base64.b64encode(etree.tostring(doc)).decode(), "RelayState": q["RelayState"][0]})
        return r.headers["location"]

    assert (await attempt()).endswith("/sso-complete")
    # When the provider says it checked a second step, and when, that time is kept.
    for said in ("2027-01-01T10:00:00Z", "2027-01-01T10:00:00"):
        assert (await attempt(authn=said)).endswith("/sso-complete")
        async with db_session(org_id=t.id) as db:
            row = (await db.execute(text("SELECT mfa_verified, last_mfa_at FROM user_sessions ORDER BY created_at DESC LIMIT 1"))).one()
        assert row.mfa_verified and abs((row.last_mfa_at - datetime(2027, 1, 1, 10, tzinfo=UTC)).total_seconds()) < 86400
    c = make_client(app)
    go = (await c.post("/api/v1/auth/sso/start", json={"email": f"a@{domain}", "reauthenticate": True})).json()["data"]["redirect_url"]
    import zlib

    assert b'ForceAuthn="true"' in zlib.decompress(base64.b64decode(parse_qs(urlsplit(go).query)["SAMLRequest"][0]), -15)

    def tamper(doc):
        doc.find(".//{*}NameID").text = f"boss@{domain}"

    def wrap(doc):  # signature wrapping: an extra unsigned assertion in front of the signed one
        doc.insert(0, build("_x", f"boss@{domain}", sign=False)[0])

    assert "SSO_ASSERTION_INVALID" in await attempt(tamper)
    assert "SSO_ASSERTION_INVALID" in await attempt(sign=False)
    assert "SSO_ASSERTION_INVALID" in await attempt(audience="urn:other")
    assert "SSO_ASSERTION_INVALID" in await attempt(request_id="_old")
    await attempt(wrap)
    async with db_session(lookup_email=f"boss@{domain}") as db:
        assert (await db.execute(text("SELECT count(*) FROM users WHERE email = :e"), {"e": f"boss@{domain}"})).scalar() == 0


async def test_passkey_as_second_step(app, monkeypatch):
    """A software authenticator goes through the real WebAuthn verification."""
    import hashlib

    import cbor2
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    p = await register_person(app)
    key, cid = ec.generate_private_key(ec.SECP256R1()), b"credential-1-" + uuid.uuid4().bytes
    b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()  # noqa: E731
    origin, rp = "http://localhost:5173", hashlib.sha256(b"localhost").digest()

    def client_data(kind, challenge):
        return json.dumps({"type": f"webauthn.{kind}", "challenge": challenge, "origin": origin}).encode()

    options = (await p.post("/auth/passkeys/register/options"))["data"]
    pub = key.public_key().public_numbers()
    cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: pub.x.to_bytes(32, "big"), -3: pub.y.to_bytes(32, "big")})
    auth = rp + bytes([0x45]) + (1).to_bytes(4, "big") + b"\0" * 16 + len(cid).to_bytes(2, "big") + cid + cose
    made = {"id": b64(cid), "rawId": b64(cid), "type": "public-key", "response": {"clientDataJSON": b64(client_data("create", options["challenge"])), "attestationObject": b64(cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth}))}}
    await p.post("/auth/passkeys/register/verify", {"label": "Laptop", "credential": made}, 201)
    c = Person(make_client(app), p.email)
    step = (await c.post("/auth/login", {"email": p.email, "password": PASSWORD}))["data"]["mfa_challenge_token"]

    async def answer(signer, counter, kind="login", who=None):
        who, extra = who or c, {"mfa_challenge_token": step} if kind == "login" else {}
        o = (await who.post(f"/auth/passkeys/{kind}/options", extra or None))["data"]
        data, info = client_data("get", o["challenge"]), rp + bytes([0x05]) + counter.to_bytes(4, "big")
        sig = signer.sign(info + hashlib.sha256(data).digest(), ec.ECDSA(hashes.SHA256()))
        cred = {"id": b64(cid), "rawId": b64(cid), "type": "public-key", "response": {"clientDataJSON": b64(data), "authenticatorData": b64(info), "signature": b64(sig)}}
        return await who.post(f"/auth/passkeys/{kind}/verify", {**extra, "credential": cred}, None)

    assert (await answer(ec.generate_private_key(ec.SECP256R1()), 2))["error"]["code"] == "PASSKEY_INVALID"
    assert (await answer(key, 2))["data"]["access_token"]
    assert (await answer(key, 1))["error"]["code"] == "PASSKEY_INVALID"  # a cloned key shows an old counter
    # The same key confirms a critical action in an open session.
    assert "passkey" in (await p.get("/auth/mfa/step-up"))["data"]["methods"]
    assert (await answer(key, 3, "step-up", p))["data"]["access_token"]
    await get_redis().delete(f"rl:mfa:{p.user_id}")  # five tries in five minutes are used up
    assert (await answer(ec.generate_private_key(ec.SECP256R1()), 4, "step-up", p))["error"]["code"] == "PASSKEY_INVALID"


async def test_storage_and_search_fallback(tmp_path, monkeypatch):
    from app.core import storage

    await storage.put("evidence", "o/a.txt", b"x")
    assert await storage.get("evidence", "o/a.txt") == b"x"
    with pytest.raises(Exception, match=".*"):
        await storage.put("evidence", "../../../etc/x", b"x")
    from app.workers.search_index import queue_documents, search_events

    monkeypatch.setattr(get_settings(), "opensearch_url", "http://127.0.0.1:9")
    item = {"id": "1", "occurred_at": "2026-12-01T00:00:00+00:00", "actor_ref": "a", "normalized_attributes": {}}
    await queue_documents(uuid.uuid4(), [item])
    assert await get_redis().llen("search:pending") >= 1
    assert await search_events(uuid.uuid4(), "a", ["bankshield"], None, 5) is None


async def test_invite_and_demo_request(app, tenant, anon):
    assert (await anon.post("/api/v1/public/demo-request", json={"full_name": "A B", "work_email": "a@bank-one.co.in", "organization_name": "B", "industry_vertical": "bank"})).status_code in (201, 422)
    email = f"inv-{uuid.uuid4().hex[:6]}@bank-one.co.in"
    await tenant.owner.post(f"/organizations/{tenant.id}/members", {"email": email, "full_name": "In Vited", "role_names": ["security_analyst"]}, 201)
    token = (await outbox(email))[0]["link"].split("token=")[1]
    await Person(anon, email).post("/auth/accept-invite", {"token": token, "full_name": "In Vited", "password": PASSWORD})
    await Person(anon, email).post("/auth/accept-invite", {"token": token, "full_name": "In Vited", "password": PASSWORD}, 400)
