import pyotp

from tests.conftest import PASSWORD, make_client, outbox, register_person


async def test_register_login_refresh_reuse(app):
    p = await register_person(app, mfa=False)
    assert (await p.post("/auth/register", {"email": p.email, "full_name": "Test Person", "password": PASSWORD}, 409))["error"]["code"] == "EMAIL_EXISTS"
    assert (await p.post("/auth/register", {"email": "x@bank-one.co.in", "full_name": "Weak Person", "password": "password1234"}, 422))["error"]["code"] == "WEAK_PASSWORD"
    old = dict(p.client.cookies)
    headers = {"X-CSRF-Token": old["cs_csrf"]}
    first = await p.client.post("/api/v1/auth/refresh", headers=headers)
    assert first.status_code == 200
    assert (await p.client.post("/api/v1/auth/refresh")).status_code == 403  # no CSRF header
    # Replaying the used token ends the whole family.
    async with make_client(app) as thief:
        thief.cookies.update(old)
        assert (await thief.post("/api/v1/auth/refresh", headers=headers)).json()["error"]["code"] == "REFRESH_INVALID_OR_REUSED"
    again = await p.client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": p.client.cookies["cs_csrf"]})
    assert again.status_code == 401
    p.client.headers["Authorization"] = f"Bearer {first.json()['data']['access_token']}"
    assert (await p.client.get("/api/v1/auth/me")).status_code == 401


async def test_lockout_and_same_answer(app, anon):
    p = await register_person(app, mfa=False)
    unknown = await anon.post("/api/v1/auth/login", json={"email": "nobody@bank-one.co.in", "password": "x"})
    wrong = [await anon.post("/api/v1/auth/login", json={"email": p.email, "password": "wrong"}) for _ in range(5)]
    assert unknown.status_code == 401 and unknown.json()["error"]["message"] == wrong[0].json()["error"]["message"]
    async with make_client(app) as c:
        assert (await c.post("/api/v1/auth/login", json={"email": p.email, "password": PASSWORD})).status_code == 423


async def test_mfa_and_backup_code(app):
    p = await register_person(app, mfa=False)
    enrolled = (await p.post("/auth/mfa/enroll"))["data"]
    code = pyotp.TOTP(enrolled["secret"]).now()
    await p.post("/auth/mfa/verify", {"totp_code": code})
    async with make_client(app) as c:
        step = (await c.post("/api/v1/auth/login", json={"email": p.email, "password": PASSWORD})).json()["data"]
        assert step["mfa_required"] and "access_token" not in step
        used = await c.post("/api/v1/auth/mfa/verify", json={"mfa_challenge_token": step["mfa_challenge_token"], "totp_code": code})
        assert used.status_code == 400  # one code, one use
        body = {"mfa_challenge_token": step["mfa_challenge_token"], "backup_code": enrolled["backup_codes"][0]}
        assert (await c.post("/api/v1/auth/mfa/verify", json=body)).status_code == 200
        assert (await c.post("/api/v1/auth/mfa/verify", json=body)).status_code == 400


async def test_password_reset_ends_sessions(app, anon):
    p = await register_person(app, mfa=False)
    a = await anon.post("/api/v1/auth/password-reset/request", json={"email": p.email})
    b = await anon.post("/api/v1/auth/password-reset/request", json={"email": "ghost@bank-one.co.in"})
    assert a.status_code == b.status_code == 200 and a.json()["data"] == b.json()["data"]
    token = (await outbox(p.email))[0]["link"].split("token=")[1]
    body = {"token": token, "new_password": "Another-Strong-Phrase-7"}
    assert (await anon.post("/api/v1/auth/password-reset/confirm", json=body)).status_code == 200
    assert (await anon.post("/api/v1/auth/password-reset/confirm", json=body)).status_code == 400
    await p.get("/auth/me", 401)


async def test_headers_health_and_limits(anon):
    r = await anon.get("/api/v1/health")
    assert r.status_code == 200 and r.headers["x-content-type-options"] == "nosniff" and "content-security-policy" in r.headers
    assert (await anon.get("/metrics", headers={"X-Forwarded-For": "1.2.3.4"})).status_code == 404
    assert (await anon.get("/metrics")).status_code == 200
    assert (await anon.post("/api/v1/auth/login", content=b"x" * (3 * 1024 * 1024))).status_code == 413
    codes = [(await anon.post("/api/v1/auth/login", json={"email": "q@bank-one.co.in", "password": "x"})).status_code for _ in range(12)]
    assert codes[-1] == 429
