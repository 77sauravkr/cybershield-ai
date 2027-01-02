"""Key limits, signed requests, fresh second steps and master key rotation."""

import base64
import hashlib
import json
import time
import uuid
from datetime import UTC, datetime, timedelta
from urllib.parse import quote

import httpx
import pyotp
import pytest
from cryptography.exceptions import InvalidTag
from sqlalchemy import text

from app.core import deps, security
from app.core.config import get_settings
from app.core.signature import canonical, signed_headers
from app.db.session import db_session
from tests.conftest import PASSWORD, Person, login_event, make_client, make_tenant, register_person

EVENTS = "/api/v1/bankshield/events"


def feed(raw: bytes | None = None) -> bytes:
    return raw or json.dumps({"events": [login_event()]}).encode()


async def make_key(tenant, **extra) -> dict:
    body = {"label": "Core banking", "scopes": ["bankshield:ingest"], **extra}
    return (await tenant.owner.post(f"/organizations/{tenant.id}/ingestion-keys", body, 201))["data"]


async def call(app, key: str, ip: str = "203.0.113.7", path: str = EVENTS, body: bytes | None = None, **headers) -> tuple[int, str | None]:
    async with make_client(app, ip) as c:
        sent = {"X-API-Key": key, "Content-Type": "application/json", **{k.replace("_", "-"): v for k, v in headers.items()}}
        r = await c.post(path, content=body or feed(), headers=sent)
        return r.status_code, (r.json().get("error") or {}).get("code")


def later(monkeypatch, **kw) -> None:
    """Moves the clock that the guards read."""
    monkeypatch.setattr(deps, "utcnow", lambda: datetime.now(UTC) + timedelta(**kw))


# --- caller address -------------------------------------------------------------------------------------------------
async def test_refresh_limit_counts_callers_not_the_proxy(app, monkeypatch):
    monkeypatch.setattr(get_settings(), "trusted_proxy_count", 1)
    proxy = f"10.250.{uuid.uuid4().int % 250}.1"
    bad = f"198.51.100.{uuid.uuid4().int % 250}"

    async def guess(caller: str, forged: str = "") -> int:
        async with make_client(app, proxy) as c:
            c.cookies.update({"cs_refresh": "wrong", "cs_csrf": "x"})
            hops = f"{forged}, {caller}" if forged else caller
            return (await c.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": "x", "X-Forwarded-For": hops})).status_code

    assert [await guess(bad) for _ in range(30)] == [401] * 30
    assert await guess(bad) == 429
    assert await guess(bad, forged="192.0.2.55") == 429  # an invented hop in front changes nothing
    assert await guess("198.51.101.9") == 401  # somebody else behind the same proxy is not locked out


# --- key limits -----------------------------------------------------------------------------------------------------
async def test_key_works_only_from_its_networks(app, tenant, other):
    made = await make_key(tenant, allowed_cidrs=["203.0.113.9/24", "2001:db8::/32"])
    assert made["allowed_cidrs"] == ["2001:db8::/32", "203.0.113.0/24"]
    key = made["api_key"]
    assert await call(app, key, "203.0.113.200") == (202, None)
    assert await call(app, key, "::ffff:203.0.113.200") == (202, None)
    assert await call(app, key, "2001:db8::5") == (202, None)
    assert [await call(app, key, ip) for ip in ("198.51.100.1", "2001:db9::1", "198.51.100.1")] == [(403, "IP_NOT_ALLOWED")] * 3
    rows = (await tenant.owner.get("/audit-logs?action=org.ingestion_key.refused&limit=100"))["data"]
    mine = [r for r in rows if r["resource_id"] == made["id"]]
    assert sorted(r["ip_address"].split("/")[0] for r in mine) == ["198.51.100.1", "2001:db9::1"]  # the repeat is not written again
    url = f"/organizations/{tenant.id}/ingestion-keys/{made['id']}"
    await other.owner.patch(url, {"allowed_cidrs": []}, 404)
    await other.owner.patch(f"/organizations/{other.id}/ingestion-keys/{made['id']}", {"allowed_cidrs": []}, 404)
    await tenant.owner.patch(url, {"allowed_cidrs": []})
    assert await call(app, key, "198.51.100.1") == (202, None)  # takes effect at once
    for bad in (["0.0.0.0/0"], ["::/0"], ["nonsense"]):
        await tenant.owner.patch(url, {"allowed_cidrs": bad}, 422)


async def test_keys_expire(app, tenant, monkeypatch):
    made = await make_key(tenant)
    days = (datetime.fromisoformat(made["expires_at"]) - datetime.now(UTC)).total_seconds() / 86400
    assert 89.9 < days <= 90
    url = f"/organizations/{tenant.id}/ingestion-keys"
    now = datetime.now(UTC)
    for bad in (now - timedelta(minutes=1), now + timedelta(days=370)):
        await tenant.owner.post(url, {"label": "bad", "scopes": ["bankshield:ingest"], "expires_at": bad.isoformat()}, 422)
    await tenant.owner.patch(f"{url}/{made['id']}", {"expires_at": None}, 422)
    async with db_session(org_id=tenant.id) as db:
        await db.execute(text("UPDATE integrations SET expires_at = now() - interval '1 second' WHERE id = :i"), {"i": made["id"]})
    await deps.invalidate_policy(key_hash=security.sha256_hex(made["api_key"]))
    assert await call(app, made["api_key"]) == (401, "KEY_EXPIRED")
    listed = {k["id"]: k["status"] for k in (await tenant.owner.get(url))["data"]}
    assert listed[made["id"]] == "expired"
    await tenant.owner.patch(f"{url}/{made['id']}", {"expires_at": (now + timedelta(days=5)).isoformat()})
    assert await call(app, made["api_key"]) == (202, None)
    async with db_session(org_id=tenant.id) as db:  # a key from before this release has no end date and keeps working
        await db.execute(text("UPDATE integrations SET expires_at = NULL WHERE id = :i"), {"i": made["id"]})
    await deps.invalidate_policy(key_hash=security.sha256_hex(made["api_key"]))
    assert await call(app, made["api_key"]) == (202, None)


# --- signed requests ------------------------------------------------------------------------------------------------
async def test_signed_requests(app, tenant, monkeypatch):
    made = await make_key(tenant, require_signature=True)
    key, secret = made["api_key"], made["signing_secret"]
    url = f"/organizations/{tenant.id}/ingestion-keys/{made['id']}"
    assert secret not in json.dumps((await tenant.owner.get(f"/organizations/{tenant.id}/ingestion-keys"))["data"])
    body = feed()

    def at(offset: int, **change) -> dict:
        stamp, nonce = str(int(time.time()) + offset), uuid.uuid4().hex
        part = {"method": "POST", "target": EVENTS, "secret": secret, "body": body} | change
        message = canonical(part["method"], part["target"], stamp, nonce, hashlib.sha256(part["body"]).hexdigest())
        return {"X_CyberShield_Timestamp": stamp, "X_CyberShield_Nonce": nonce, "X_CyberShield_Signature": security.hmac_signature(part["secret"], message)}

    assert await call(app, key, body=body) == (401, "SIGNATURE_REQUIRED")
    good = at(0)
    assert await call(app, key, body=body, **good) == (202, None)
    assert await call(app, key, body=body, **good) == (401, "SIGNATURE_REPLAYED")
    assert await call(app, key, body=body, **at(-290)) == (202, None)
    for headers, code in (
        (at(-310), "SIGNATURE_EXPIRED"), (at(310), "SIGNATURE_EXPIRED"), (at(0, body=feed()), "SIGNATURE_INVALID"),
        (at(0, method="PUT"), "SIGNATURE_INVALID"), (at(0, target="/api/v1/fraudsense/transactions"), "SIGNATURE_INVALID"),
        (at(0, target=f"{EVENTS}?a=1"), "SIGNATURE_INVALID"), (at(0, secret="css_guess"), "SIGNATURE_INVALID"),
        ({**at(0), "X_CyberShield_Nonce": "short"}, "SIGNATURE_INVALID"), ({**at(0), "X_CyberShield_Signature": "sha256=é"[:-1]}, "SIGNATURE_INVALID"),
    ):  # fmt: skip
        assert await call(app, key, body=body, **headers) == (401, code), (headers, code)
    assert await call(app, key, path=f"{EVENTS}?a=1", body=body, **at(0, target=f"{EVENTS}?a=1")) == (202, None)

    # A refused request must not use up the nonce of the genuine one that it copied.
    headers = at(0)
    assert await call(app, key, body=feed(), **headers) == (401, "SIGNATURE_INVALID")
    assert await call(app, key, body=body, **headers) == (202, None)

    replaced = (await tenant.owner.post(f"{url}/signing-secret"))["data"]["signing_secret"]
    assert await call(app, key, body=body, **at(0)) == (401, "SIGNATURE_INVALID")
    assert await call(app, key, body=body, **at(0, secret=replaced)) == (202, None)
    await tenant.owner.patch(url, {"require_signature": False})
    assert await call(app, key, body=body) == (202, None)
    assert await call(app, key, body=body, **at(0)) == (401, "SIGNATURE_INVALID")  # optional, yet checked when present

    plain = await make_key(tenant)
    assert plain["signing_secret"] is None
    await tenant.owner.patch(f"/organizations/{tenant.id}/ingestion-keys/{plain['id']}", {"require_signature": True}, 409)


async def test_signed_request_is_refused_when_replays_cannot_be_checked(app, tenant, monkeypatch):
    from redis.exceptions import ConnectionError as Down

    from app.core import request_signing

    made, body = await make_key(tenant, require_signature=True), feed()

    class NoRedis:
        async def set(self, *_, **__):
            raise Down("down")

    monkeypatch.setattr(request_signing, "get_redis", lambda: NoRedis())
    headers = {"X-API-Key": made["api_key"], "Content-Type": "application/json", **signed_headers(made["signing_secret"], "POST", EVENTS, body)}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, raise_app_exceptions=False), base_url="http://test") as c:
        assert (await c.post(EVENTS, content=body, headers=headers)).status_code == 503


async def test_signed_upload_and_certificate(app, tenant, monkeypatch):
    """A file upload is signed over the exact bytes on the wire. A pinned key needs the certificate the load balancer saw."""
    made = await make_key(tenant, scopes=["auditor:scan"], require_signature=True)
    asset = await tenant.asset("Signed repo", "repository")
    async with make_client(app) as c:
        draft = c.build_request("POST", "/api/v1/auditor/jobs", data={"asset_id": asset, "job_type": "sbom"}, files={"file": ("requirements.txt", b"flask==0.5\n")}, headers={"X-API-Key": made["api_key"]})  # fmt: skip
        raw = draft.read()
        unsigned = await c.post("/api/v1/auditor/jobs", content=raw, headers={"X-API-Key": made["api_key"], "Content-Type": draft.headers["content-type"]})  # fmt: skip
        assert unsigned.json()["error"]["code"] == "SIGNATURE_REQUIRED"
        ok = signed_headers(made["signing_secret"], "POST", "/api/v1/auditor/jobs", raw)
        for body, refused in ((raw.replace(b"0.5", b"0.6"), True), (raw, False)):
            r = await c.post("/api/v1/auditor/jobs", content=body, headers={"X-API-Key": made["api_key"], "Content-Type": draft.headers["content-type"], **ok})  # fmt: skip
            assert (r.status_code == 401) == refused, r.text

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    private, name = ec.generate_private_key(ec.SECP256R1()), x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "bank")])
    now = datetime.now(UTC)
    cert = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(private.public_key()).serial_number(7).not_valid_before(now).not_valid_after(now + timedelta(days=1)).sign(private, hashes.SHA256())  # fmt: skip
    header = quote(cert.public_bytes(serialization.Encoding.PEM).decode(), safe="+=/")
    pinned = (await make_key(tenant, cert_fingerprint_sha256=cert.fingerprint(hashes.SHA256()).hex()))["api_key"]
    assert await call(app, pinned, X_Amzn_Mtls_Clientcert=header) == (401, "CLIENT_CERT_REQUIRED")  # no proxy, so nobody checked it
    monkeypatch.setattr(get_settings(), "trusted_proxy_count", 1)
    assert await call(app, pinned) == (401, "CLIENT_CERT_REQUIRED")
    assert await call(app, pinned, X_Amzn_Mtls_Clientcert=header) == (202, None)


async def test_agent_signs_its_calls(app, tenant):
    from app.agent.__main__ import Signed, step

    body = {"name": "Signing agent", "allowed_networks": ["10.1.0.0/16"], "allowed_hosts": ["127.0.0.1"], "require_signature": True}
    agent = (await tenant.owner.post("/agents", body, 201))["data"]
    async with make_client(app) as c:
        c.headers["X-Agent-Key"] = agent["agent_key"]
        assert (await c.post("/api/v1/agents/pull")).json()["error"]["code"] == "SIGNATURE_REQUIRED"
        c.auth = Signed(agent["signing_secret"])
        assert await step(c, ["10.1.0.0/16"]) is False
        assert await step(c, ["10.1.0.0/16"]) is False
        c.auth = Signed("css_wrong")
        with pytest.raises(httpx.HTTPStatusError):
            await step(c, ["10.1.0.0/16"])


# --- fresh second step ----------------------------------------------------------------------------------------------
async def test_critical_actions_need_a_fresh_second_step(app, monkeypatch):
    t = await make_tenant(app)
    owner, org = t.owner, f"/organizations/{t.id}"
    made = await make_key(t)
    window = {"date_from": "2026-12-01", "date_to": "2026-12-31"}
    nothing = str(uuid.uuid4())
    sso = {"protocol": "oidc", "display_name": "Okta", "email_domain": "a.co.in", "issuer": "https://idp.co.in", "client_id": "c", "client_secret": "s"}
    guarded = [
        ("POST", f"{org}/ingestion-keys", {"label": "x1", "scopes": ["bankshield:ingest"]}),
        ("PATCH", f"{org}/ingestion-keys/{made['id']}", {"label": "renamed"}),
        ("POST", f"{org}/ingestion-keys/{made['id']}/signing-secret", None),
        ("DELETE", f"{org}/ingestion-keys/{made['id']}", None),
        ("PATCH", org, {"settings": {"admin_ip_allowlist": ["10.0.0.0/8"]}}),
        ("PATCH", org, {"settings": {"mfa_required_all": True}}),
        ("POST", "/sso/connections", sso),
        ("DELETE", f"/sso/connections/{nothing}", None),
        ("POST", f"/soar/actions/{nothing}/decision", {"decision": "approve"}),
        ("POST", "/reports", {"report_type": "executive_posture", "format": "csv", **window}),
        ("POST", "/reports/schedules", {"report_type": "executive_posture", "format": "json", "cadence": "weekly"}),
        ("GET", "/audit-logs/export", None),
    ]
    later(monkeypatch, minutes=14)
    for method, path, body in guarded[1:2] + guarded[-1:]:
        assert (await owner.client.request(method, f"/api/v1{path}", json=body)).status_code == 200, path
    later(monkeypatch, minutes=16)
    for method, path, body in guarded:
        r = await owner.client.request(method, f"/api/v1{path}", json=body)
        assert r.status_code == 403 and r.json()["error"]["code"] == "STEP_UP_REQUIRED", (path, r.text)
    # Ordinary work goes on, also when the form sends unchanged security settings along.
    await owner.patch(org, {"settings": {"admin_ip_allowlist": [], "session_timeout_minutes": 45}})
    await owner.post(f"/soar/actions/{nothing}/decision", {"decision": "reject"}, 404)
    # A refresh gives a new token and keeps the old time.
    r = await owner.client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": owner.client.cookies["cs_csrf"]})
    owner.use(r.json()["data"])
    await owner.call("GET", "/audit-logs/export", 403)
    # So does changing organisation.
    owner.use((await owner.post("/auth/switch-org", {"organization_id": t.id}))["data"])
    await owner.call("GET", "/audit-logs/export", 403)


async def test_model_promotion_needs_a_fresh_second_step(monkeypatch):
    from app.core.exceptions import ApiError
    from app.modules.admin.router import ModelAction, model_stage

    stale = deps.Principal(kind="user", org_id=None, user_id=uuid.uuid4(), mfa=True, mfa_at=int(time.time()) - 16 * 60)
    for action in ("promote", "rollback"):
        with pytest.raises(ApiError) as refused:
            await model_stage(uuid.uuid4(), ModelAction(action=action, reason="testing"), stale)
        assert refused.value.code == "STEP_UP_REQUIRED"
    with pytest.raises(ApiError) as missing:
        await model_stage(uuid.uuid4(), ModelAction(action="retire", reason="testing"), stale)
    assert missing.value.code != "STEP_UP_REQUIRED"


async def test_step_up(app):
    t = await make_tenant(app)
    owner = t.owner

    async def age() -> None:
        async with db_session(user_id=owner.user_id) as db:
            await db.execute(text("UPDATE user_sessions SET last_mfa_at = now() - interval '1 hour' WHERE user_id = :u"), {"u": owner.user_id})
        r = await owner.client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": owner.client.cookies["cs_csrf"]})
        owner.use(r.json()["data"])
        await owner.call("GET", "/audit-logs/export", 403)

    await age()
    assert (await owner.get("/auth/mfa/step-up"))["data"]["methods"] == ["totp", "backup_code"]
    await owner.post("/auth/mfa/step-up", {"totp_code": "000000"}, 400)
    await owner.post("/auth/mfa/step-up", {}, 422)
    cookie = owner.client.cookies["cs_refresh"]
    step = pyotp.TOTP(owner.secret).at(int(time.time()) + 30)  # this period's code was used at sign-in
    data = (await owner.post("/auth/mfa/step-up", {"totp_code": step}))["data"]
    assert owner.client.cookies["cs_refresh"] == cookie and "refresh" not in json.dumps(data)
    owner.use(data)
    await owner.call("GET", "/audit-logs/export", 200)
    r = await owner.client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": owner.client.cookies["cs_csrf"]})
    owner.use(r.json()["data"])
    await owner.call("GET", "/audit-logs/export", 200)  # the session remembers it
    rows = (await owner.get("/audit-logs?action=auth.mfa.step_up"))["data"]
    assert len(rows) == 1


async def test_step_up_without_a_second_step(app):
    """Someone who never set one up is told so, and a password alone is never enough."""
    p = await register_person(app, mfa=False)
    assert (await p.get("/auth/mfa/step-up"))["data"]["methods"] == []
    assert (await p.post("/auth/mfa/step-up", {"totp_code": "123456"}, 403))["error"]["code"] == "MFA_ENROLLMENT_REQUIRED"
    secret = (await p.post("/auth/mfa/enroll"))["data"]["secret"]  # started and never confirmed
    assert (await p.post("/auth/mfa/step-up", {"totp_code": pyotp.TOTP(secret).now()}, 403))["error"]["code"] == "MFA_ENROLLMENT_REQUIRED"


async def test_backup_code_and_signed_out_session(app):
    p = await register_person(app, mfa=False)
    enrolled = (await p.post("/auth/mfa/enroll"))["data"]
    p.use((await p.post("/auth/mfa/verify", {"totp_code": pyotp.TOTP(enrolled["secret"]).now()}))["data"])
    code = enrolled["backup_codes"][0]
    assert (await p.post("/auth/mfa/step-up", {"backup_code": code}))["data"]["access_token"]
    await p.post("/auth/mfa/step-up", {"backup_code": code}, 400)  # works once


# --- master key rotation --------------------------------------------------------------------------------------------
def version_one(plaintext: str, context: str) -> bytes:
    """A value as the previous release wrote it, without the key's name."""
    new = security.encrypt_secret(plaintext, context)
    return b"\x01" + new[9:]


@pytest.fixture
def master_keys(tmp_path, monkeypatch):
    def reset() -> None:
        from app.core import request_signing

        for cached in (security._local_master_key, security._local_keys, request_signing._secret):
            cached.cache_clear()

    settings = get_settings()
    before = settings.local_master_key_path
    new = tmp_path / "new.key"

    def use(current: str, read: str = "") -> None:
        monkeypatch.setattr(settings, "local_master_key_path", current)
        monkeypatch.setattr(settings, "local_master_key_read_paths", read)
        reset()

    new.write_bytes(base64.b64encode(hashlib.sha256(uuid.uuid4().bytes).digest()))
    yield type("Keys", (), {"old": before, "new": str(new), "use": staticmethod(use)})
    monkeypatch.undo()
    reset()


def test_old_values_stay_readable_and_keys_are_named(master_keys):
    old = version_one("first release", "t:1")
    assert security.decrypt_secret(old, "t:1") == "first release" and not security.wrapped_with_current_key(old)
    value = security.encrypt_secret("now", "t:1")
    assert value[:1] == b"\x02" and security.wrapped_with_current_key(value)
    master_keys.use(master_keys.new, master_keys.old)
    assert security.decrypt_secret(old, "t:1") == "first release" and security.decrypt_secret(value, "t:1") == "now"
    assert not security.wrapped_with_current_key(value)
    master_keys.use(master_keys.new)
    for blob in (old, value):
        with pytest.raises(InvalidTag):
            security.decrypt_secret(blob, "t:1")


async def test_master_key_rotation(app, tenant, master_keys, monkeypatch):
    from app.db import rotate_keys

    lonely = await register_person(app)  # belongs to no organisation
    signed = await make_key(tenant, require_signature=True)
    agent = (await tenant.owner.post("/agents", {"name": "Rotated", "allowed_networks": ["10.1.0.0/16"], "allowed_hosts": ["h.corp"], "require_signature": True}, 201))["data"]
    sso_id = uuid.uuid4()
    async with db_session(org_id=tenant.id) as db:
        await db.execute(text("INSERT INTO sso_connections (id, organization_id, protocol, display_name, email_domain, encrypted_credentials) VALUES (:i, :o, 'oidc', 'x', :d, :e)"), {"i": sso_id, "o": tenant.id, "d": f"{sso_id.hex}.co.in", "e": version_one("client-secret", f"sso_connections:{sso_id}")})  # fmt: skip
        await db.execute(text("UPDATE organizations SET status = 'suspended' WHERE id = :o"), {"o": tenant.id})

    master_keys.use(master_keys.new, master_keys.old)
    before = await rotate_keys.rewrap(False)
    assert not before["valid"] and all(t["old"] >= 1 and not t["moved"] for t in before["tables"].values()), before
    assert (await rotate_keys.rewrap(False))["tables"] == before["tables"]  # checking changes nothing

    # Stop after the first table, as if the process was killed. What is done stays done.
    monkeypatch.setattr(rotate_keys, "BATCH", 2)
    with monkeypatch.context() as m:
        m.setattr(rotate_keys, "STORED", rotate_keys.STORED[:1])
        await rotate_keys.rewrap(True)
    done = await rotate_keys.rewrap(True)
    assert done["valid"] and done["tables"]["users.mfa_secret_encrypted"]["moved"] == 0, done
    assert all(t["moved"] for name, t in done["tables"].items() if not name.startswith("users"))
    after = await rotate_keys.rewrap(False)
    assert after["valid"] and not any(t["old"] for t in after["tables"].values())
    assert signed["signing_secret"] not in json.dumps(done) and agent["signing_secret"] not in json.dumps(done)

    async with db_session(org_id=tenant.id) as db:
        await db.execute(text("UPDATE organizations SET status = 'active' WHERE id = :o"), {"o": tenant.id})
    await deps.invalidate_policy(key_hash=security.sha256_hex(signed["api_key"]))
    master_keys.use(master_keys.new)  # the old key is gone
    c = Person(make_client(app), lonely.email)
    step = (await c.post("/auth/login", {"email": lonely.email, "password": PASSWORD}))["data"]["mfa_challenge_token"]
    await c.post("/auth/mfa/verify", {"mfa_challenge_token": step, "totp_code": pyotp.TOTP(lonely.secret).at(int(time.time()) + 30)})
    body = feed()
    headers = {k.replace("-", "_"): v for k, v in signed_headers(signed["signing_secret"], "POST", EVENTS, body).items()}
    assert await call(app, signed["api_key"], body=body, **headers) == (202, None)
    async with db_session(org_id=tenant.id) as db:
        blob = (await db.execute(text("SELECT encrypted_credentials FROM sso_connections WHERE id = :i"), {"i": sso_id})).scalar()
    assert security.decrypt_secret(blob, f"sso_connections:{sso_id}") == "client-secret"

    # A value whose key is missing is named, and the command does not claim success.
    lost = b"\x02" + b"\0" * 8 + blob[9:]
    async with db_session(org_id=tenant.id) as db:
        await db.execute(text("UPDATE sso_connections SET encrypted_credentials = :b WHERE id = :i"), {"b": lost, "i": sso_id})
    result = await rotate_keys.rewrap(True)
    assert not result["valid"] and result["tables"]["sso_connections.encrypted_credentials"]["unreadable"] == [str(sso_id)]
    async with db_session(org_id=tenant.id) as db:
        await db.execute(text("DELETE FROM sso_connections WHERE id = :i"), {"i": sso_id})


async def test_the_running_app_sees_no_more_rows_than_before(tenant, other):
    """Only the owner login may read across tenants for the rotation."""
    await make_key(tenant)
    async with db_session(org_id=other.id) as db:
        for name in ("integrations", "sso_connections", "scan_agents"):
            count = await db.scalar(text(f"SELECT count(*) FROM {name} WHERE organization_id = :o"), {"o": tenant.id})  # noqa: S608
            assert count == 0
    async with db_session() as db:
        assert await db.scalar(text("SELECT count(*) FROM users")) == 0

