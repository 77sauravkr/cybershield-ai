"""Create a demo organisation with one person per role, through the public API. Local use only.

Usage (from backend/): uv run python ../scripts/demo_data.py /path/to/demo.json
With Docker Compose (from infra/): docker compose run --rm -T -v ../scripts:/scripts:ro -e DEMO_API=http://api:8000 \\
  -e MAILPIT_URL=http://mailpit:8025 api python /scripts/demo_data.py /dev/stdout > /tmp/demo.json
"""

import asyncio
import json
import os
import re
import sys

import httpx
import pyotp

from app.cli import make_admin
from app.core.redis import get_redis

BASE, PASSWORD = os.environ.get("DEMO_API", "http://localhost:8000") + "/api/v1", "Correct-Horse-Battery-9"


async def link_token(email: str) -> str:
    if inbox := os.environ.get("MAILPIT_URL"):
        async with httpx.AsyncClient(base_url=f"{inbox}/api/v1") as mail:
            for _ in range(40):  # a worker sends the email, so it can take a moment
                found = (await mail.get("/search", params={"query": f"to:{email}"})).json()["messages"]
                if found and (token := re.search(r"token=([\w-]+)", (await mail.get(f"/message/{found[0]['ID']}")).json()["Text"])):
                    return token[1]
                await asyncio.sleep(0.5)
        raise RuntimeError(f"No email arrived for {email}")
    rows = [json.loads(r) for r in await get_redis().lrange("email:outbox", 0, -1)]
    return next(r for r in rows if r["to"] == email)["link"].split("token=")[1]


class Who:
    def __init__(self, email: str) -> None:
        self.email, self.secret = email, ""
        self.http = httpx.AsyncClient(base_url=BASE, timeout=60)

    async def do(self, method: str, path: str, body: object = None) -> dict:
        r = await self.http.request(method, path, json=body)
        assert r.status_code < 300, f"{method} {path}: {r.status_code} {r.text[:500]}"
        data = (r.json() if r.content else {}).get("data") or {}
        if isinstance(data, dict) and data.get("access_token"):
            self.http.headers["Authorization"] = f"Bearer {data['access_token']}"
        return data

    async def sign_in(self) -> None:
        await self.do("POST", "/auth/login", {"email": self.email, "password": PASSWORD})

    async def mfa(self) -> None:
        self.secret = (await self.do("POST", "/auth/mfa/enroll"))["secret"]
        await self.do("POST", "/auth/mfa/verify", {"totp_code": pyotp.TOTP(self.secret).now()})


async def register(email: str, name: str) -> Who:
    who = Who(email)
    await who.do("POST", "/auth/register", {"email": email, "full_name": name, "password": PASSWORD})
    await who.do("POST", "/auth/verify-email", {"token": await link_token(email)})
    await who.sign_in()
    await who.mfa()
    return who


async def main(target: str) -> None:
    owner = await register("owner@demo-bank.example.com", "Asha Owner")
    org = await owner.do("POST", "/organizations", {"name": "Demo Bank", "slug": "demo-bank", "industry_type": "bank", "seed_sandbox": True})
    org_id = org.get("organization_id") or org["id"]
    await owner.do("POST", "/auth/switch-org", {"organization_id": org_id})
    out = {"password": PASSWORD, "organization_id": org_id, "people": {"org_owner": {"email": owner.email, "secret": owner.secret}}}
    for role in ("security_lead", "security_analyst", "fraud_analyst", "auditor_readonly"):
        email = f"{role.replace('_', '-')}@demo-bank.example.com"
        await owner.do("POST", f"/organizations/{org_id}/members", {"email": email, "full_name": role.replace("_", " ").title(), "role_names": [role]})
        who = Who(email)
        await who.do("POST", "/auth/accept-invite", {"token": await link_token(email), "full_name": role.replace("_", " ").title(), "password": PASSWORD})
        await who.sign_in()
        if role == "security_lead":
            await who.mfa()
        out["people"][role] = {"email": email, "secret": who.secret}
    admin = await register("platform-admin@demo-bank.example.com", "Platform Admin")
    await make_admin(admin.email)
    out["people"]["platform_super_admin"] = {"email": admin.email, "secret": admin.secret}
    with open(target, "w") as f:
        json.dump(out, f, indent=1)
    print("Demo ready:", target, file=sys.stderr)


asyncio.run(main(sys.argv[1]))
