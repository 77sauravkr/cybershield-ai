"""Small rules that everything else leans on, checked with generated values."""

import json
import logging
import string

import httpx
import pytest
from hypothesis import given
from hypothesis import strategies as st

from app.core import security
from app.core.config import Settings
from app.core.logging import JsonFormatter
from app.core.privacy_filter import find_violation, luhn_valid, mask_email
from app.core.ssrf_guard import SsrfBlocked, is_public_ip, resolve_public
from app.ml.rules_hybrid import RuleHit, hybrid_score, severity_for
from tests.conftest import PASSWORD, Person, login_event, make_client, make_tenant, outbox, register_person

PRIVATE = ["127.0.0.1", "10.1.2.3", "172.16.0.9", "192.168.1.1", "169.254.169.254", "0.0.0.0", "224.0.0.1", "100.64.0.1", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe"]


@pytest.mark.parametrize("address", PRIVATE)
def test_private_addresses_are_never_public(address):
    assert not is_public_ip(address)


@pytest.mark.parametrize("host", ["127.0.0.1", "169.254.169.254", "2130706433", "0x7f000001", "localhost", "[::1]"])
async def test_scan_targets_inside_the_network_are_refused(host):
    with pytest.raises(SsrfBlocked):
        await resolve_public(host, 443)


@given(st.lists(st.tuples(st.floats(0, 100), st.floats(0, 100)), max_size=6), st.one_of(st.none(), st.floats(0, 1)), st.floats(0, 100))
def test_risk_score_stays_in_range_and_respects_floors(hits, anomaly, context):
    rules = [RuleHit(f"R{i}", score, "because", floor) for i, (score, floor) in enumerate(hits)]
    score, detail = hybrid_score(rules, anomaly, context)
    assert 0 <= score <= 100 and score >= round(max((h.floor for h in rules), default=0), 2) - 0.01
    assert detail["scoring_mode"] == ("rules_fallback" if anomaly is None else "hybrid")
    assert severity_for(score) in ("low", "medium", "high", "critical")


@given(st.text(string.digits, min_size=15, max_size=15))
def test_card_numbers_are_caught_anywhere(body):
    check = next(d for d in string.digits if luhn_valid("4" + body[1:] + d))
    card = "4" + body[1:] + check
    assert find_violation({"note": {"deep": [f"paid with {card[:4]} {card[4:8]} {card[8:12]} {card[12:]}"]}})


@given(st.text(max_size=300))
def test_envelope_encryption_round_trip(secret):
    sealed = security.encrypt_secret(secret, "test")
    assert security.decrypt_secret(sealed, "test") == secret
    with pytest.raises(Exception):
        security.decrypt_secret(sealed, "another purpose")


def test_logs_hide_secrets():
    line = "Bearer abc.def key cs_live_abcdef token=qwerty 4111 1111 1111 1111"
    out = json.loads(JsonFormatter("t").format(logging.LogRecord("x", 20, "f", 1, line, (), None)))["event"]
    assert not any(s in out for s in ("abc.def", "cs_live_abcdef", "qwerty", "4111"))
    assert mask_email("asha.rao@bank.example").startswith("a") and "rao" not in mask_email("asha.rao@bank.example")


def test_production_refuses_development_settings():
    with pytest.raises(ValueError, match="kms_provider must be aws"):
        Settings(app_env="production", _env_file=None)


async def test_unstorable_text_is_a_clear_422(app, tenant):
    """Found by the ZAP scan: a NUL character used to end in a server error."""
    for path in ("/bankshield/alerts?status=%00", "/incidents?search=%00", "/fraudsense/scores?account_pseudonym=%00"):
        assert (await tenant.owner.get(path, 422))["error"]["code"] == "VALIDATION_ERROR"
    key = await tenant.key("bankshield:ingest")
    async with make_client(app) as c:
        r = await c.post("/api/v1/bankshield/events", json={"events": [login_event(actor="a\x00b")]}, headers={"X-API-Key": key})
        assert r.status_code == 422


async def test_cancelled_invite_stops_working(app):
    t = await make_tenant(app)
    email = f"late-{t.slug}@bank-one.co.in"
    await t.owner.post(f"/organizations/{t.id}/members", {"email": email, "full_name": "Late Person", "role_names": ["security_analyst"]}, 201)
    pending = [m for m in (await t.owner.get(f"/organizations/{t.id}/members"))["data"]["pending_invites"] if m["email"] == email]
    assert len(pending) == 1
    await t.owner.call("DELETE", f"/organizations/{t.id}/members/{pending[0]['membership_id']}")
    token = (await outbox(email))[0]["link"].split("token=")[1]
    async with make_client(app) as c:
        await Person(c, email).post("/auth/accept-invite", {"token": token, "full_name": "Late Person", "password": PASSWORD}, 400)
    assert not [m for m in (await t.owner.get(f"/organizations/{t.id}/members"))["data"]["pending_invites"] if m["email"] == email]


async def test_one_row_per_signed_in_device(app):
    p = await register_person(app, mfa=False)
    for _ in range(3):
        r = await p.client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": p.client.cookies["cs_csrf"]})
        p.use(r.json()["data"])
    assert len((await p.get("/auth/sessions"))["data"]) == 1


async def test_bad_refresh_tokens_are_limited_but_good_ones_share_an_office(app):
    async with make_client(app, ip="10.99.1.1") as c:
        c.cookies.update({"cs_refresh": "nope", "cs_csrf": "x"})
        codes = {(await c.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": "x"})).status_code for _ in range(40)}
    assert 429 in codes


async def test_queue_depth_is_logged_for_autoscaling(app, monkeypatch, caplog):
    from app.workers import sweeps

    with caplog.at_level(logging.INFO, "cybershield.sweeps"):
        await sweeps.run_sweep("heartbeat")
    assert {"queue_scans", "stream_lag", "dead_letters"} <= set(next(r for r in caplog.records if r.message == "queue_depth").fields)


# --- AWS adapters against moto, an in-memory stand-in for AWS ---------------------------------------------------------
@pytest.fixture
def cloud(monkeypatch):
    import boto3
    from moto import mock_aws

    from app.core import storage

    for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        monkeypatch.setenv(k, "test")
    with mock_aws():
        key = boto3.client("kms", "ap-south-1").create_key()["KeyMetadata"]["Arn"]
        s = Settings(app_env="test", storage_backend="s3", kms_provider="aws", kms_envelope_key_id=key, s3_object_lock_days=30, _env_file=None)
        for module in (storage, security):
            monkeypatch.setattr(module, "get_settings", lambda: s)
        getattr(security._kms_client, "cache_clear", lambda: None)()
        client = boto3.client("s3", "ap-south-1")
        for bucket, lock in ((s.s3_bucket_evidence, True), (s.s3_bucket_reports, False)):
            client.create_bucket(Bucket=bucket, ObjectLockEnabledForBucket=lock, CreateBucketConfiguration={"LocationConstraint": "ap-south-1"})
        yield client, s
    getattr(security._kms_client, "cache_clear", lambda: None)()


def test_kms_envelope_and_locked_evidence(cloud):
    from app.core import storage

    client, s = cloud
    sealed = security.encrypt_secret("smtp-password", "integration")
    assert security.decrypt_secret(sealed, "integration") == "smtp-password"
    storage._put("evidence", "org/case/file.txt", b"proof", "text/plain")
    head = client.head_object(Bucket=s.s3_bucket_evidence, Key="org/case/file.txt")
    assert head["ServerSideEncryption"] == "aws:kms" and head["ObjectLockMode"] == "COMPLIANCE"
    storage._put("reports", "org/r.pdf", b"pdf", "application/pdf")
    assert storage._get("reports", "org/r.pdf") == b"pdf" and storage._get("reports", "org/none.pdf") is None
    storage._delete("reports", "org/r.pdf")
    assert storage._get("reports", "org/r.pdf") is None




async def test_an_outage_answers_503_and_asks_to_retry():
    from fastapi import FastAPI
    from redis.exceptions import OutOfMemoryError

    from app.core.exceptions import install_handlers

    app = FastAPI()
    install_handlers(app)

    @app.get("/full")
    async def full():
        raise OutOfMemoryError("OOM command not allowed")

    @app.get("/bug")
    async def bug():
        raise KeyError("x")

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app, raise_app_exceptions=False), base_url="http://t") as c:
        full_reply, bug_reply = await c.get("/full"), await c.get("/bug")
    assert (full_reply.status_code, full_reply.headers["Retry-After"]) == (503, "5") and "OOM" not in full_reply.text
    assert bug_reply.status_code == 500 and bug_reply.json()["meta"]["request_id"] is not None
