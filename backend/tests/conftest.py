import os

WORKER = os.environ.get("PYTEST_XDIST_WORKER", "")  # `-n 4 --dist loadfile`: each worker has its own database and Redis index
SLOT = int(WORKER[2:]) if WORKER else 0
PORT = 18765 + SLOT
BASE = "postgresql+asyncpg://{}:CHANGE_ME_LOCAL@localhost:5432/cybershield_test" + (f"_{WORKER}" if WORKER else "")
os.environ.update(
    APP_ENV="test", LOG_LEVEL="WARNING", TASKS_EAGER="true", COOKIE_SECURE="false", EMAIL_BACKEND="outbox", STORAGE_LOCAL_PATH=f"/tmp/cs-test-storage-{SLOT}",
    DATABASE_URL=os.environ.get("TEST_DATABASE_URL", BASE.format("cybershield_app")),
    DATABASE_MIGRATION_URL=os.environ.get("TEST_DATABASE_MIGRATION_URL", BASE.format("cybershield_migrator")),
    REDIS_URL=os.environ.get("TEST_REDIS_URL", "redis://localhost:6379/") + str(15 - SLOT), SSRF_TEST_ALLOW_HOSTS=f"127.0.0.1:{PORT}",
    KEV_FEED_URL="https://unreachable.invalid/kev.json", OSV_API_URL="https://unreachable.invalid",
)  # fmt: skip

import json
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import httpx
import pyotp
import pytest
from sqlalchemy import text

from app.core.redis import get_redis
from app.db.session import db_session

PASSWORD = "Correct-Horse-Battery-9"


@pytest.fixture(scope="session", autouse=True)
async def database():
    import subprocess
    import sys

    from sqlalchemy.ext.asyncio import create_async_engine

    from app.db.seed_synthetic import seed_indicators
    from app.ml.registry import register_bundled_models

    engine = create_async_engine(os.environ["DATABASE_MIGRATION_URL"])
    assert "test" in engine.url.database
    async with engine.begin() as db:
        await db.execute(text("DROP SCHEMA public CASCADE"))
        await db.execute(text("CREATE SCHEMA public"))
        await db.execute(text("GRANT USAGE ON SCHEMA public TO PUBLIC"))
    await engine.dispose()
    done = subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr[-2000:]
    await get_redis().flushdb()
    await register_bundled_models()
    await seed_indicators()
    yield


@pytest.fixture(scope="session")
async def app(database):
    from app.main import app as application

    return application


def make_client(app, ip: str | None = None) -> httpx.AsyncClient:
    address = ip or f"10.{uuid.uuid4().int % 250}.{uuid.uuid4().int % 250}.{uuid.uuid4().int % 250}"
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=(address, 5000)), base_url="http://test", timeout=60)


@pytest.fixture
async def anon(app):
    async with make_client(app) as c:
        yield c


async def outbox(to: str) -> list[dict]:
    rows = [json.loads(r) for r in await get_redis().lrange("email:outbox", 0, -1)]
    return [r for r in rows if r["to"] == to]


@dataclass
class Person:
    client: httpx.AsyncClient
    email: str
    user_id: str = ""
    secret: str = ""
    data: dict = field(default_factory=dict)

    async def call(self, method: str, path: str, status: int | None = 200, **kwargs):
        reply = await self.client.request(method, f"/api/v1{path}", **kwargs)
        if status is not None:
            assert reply.status_code == status, f"{method} {path}: {reply.status_code} {reply.text[:600]}"
        try:
            return reply.json()
        except ValueError:
            return reply

    async def get(self, path, status=200, **kw):
        return await self.call("GET", path, status, **kw)

    async def post(self, path, body=None, status=200, **kw):
        return await self.call("POST", path, status, json=body if "files" not in kw and "data" not in kw else None, **kw)

    async def patch(self, path, body, status=200):
        return await self.call("PATCH", path, status, json=body)

    def use(self, data: dict) -> None:
        self.data = data
        self.client.headers["Authorization"] = f"Bearer {data['access_token']}"


async def _enable_mfa(person: Person) -> None:
    person.secret = (await person.post("/auth/mfa/enroll"))["data"]["secret"]
    done = await person.post("/auth/mfa/verify", {"totp_code": pyotp.TOTP(person.secret).now()})
    person.use(done["data"])


async def register_person(app, email: str | None = None, mfa: bool = True) -> Person:
    email = email or f"u{uuid.uuid4().hex[:10]}@bank-one.co.in"
    person = Person(make_client(app), email)
    made = await person.post("/auth/register", {"email": email, "full_name": "Test Person", "password": PASSWORD}, 201)
    person.user_id = made["data"]["user_id"]
    token = (await outbox(email))[0]["link"].split("token=")[1]
    await person.post("/auth/verify-email", {"token": token})
    person.use((await person.post("/auth/login", {"email": email, "password": PASSWORD}))["data"])
    if mfa:
        await _enable_mfa(person)
    return person


@dataclass
class Tenant:
    app: object
    id: str
    slug: str
    owner: Person
    people: dict = field(default_factory=dict)

    async def member(self, role: str) -> Person:
        if role not in self.people:
            email = f"{role}-{uuid.uuid4().hex[:6]}@bank-one.co.in"
            await self.owner.post(f"/organizations/{self.id}/members", {"email": email, "full_name": role.title(), "role_names": [role]}, 201)
            token = (await outbox(email))[0]["link"].split("token=")[1]
            person = Person(make_client(self.app), email)
            await person.post("/auth/accept-invite", {"token": token, "full_name": role.title(), "password": PASSWORD})
            person.use((await person.post("/auth/login", {"email": email, "password": PASSWORD}))["data"])
            person.user_id = (await person.get("/auth/me"))["data"]["id"]
            if role in ("org_admin", "security_lead", "org_owner"):
                await _enable_mfa(person)
            self.people[role] = person
        return self.people[role]

    async def key(self, *scopes: str) -> str:
        made = await self.owner.post(f"/organizations/{self.id}/ingestion-keys", {"label": "test key", "scopes": list(scopes)}, 201)
        return made["data"]["api_key"]

    async def asset(self, name: str, kind: str = "application", **extra) -> str:
        made = await self.owner.post("/assets", {"name": name, "asset_type": kind, "criticality": "critical", "exposure": "internet_facing", **extra}, 201)
        return made["data"]["id"]

    async def verified_domain(self, name: str, asset_id: str) -> str:
        """Ownership proof has its own test; here the row is made verified directly."""
        from app.db.models import Domain

        async with db_session(org_id=self.id) as db:
            row = Domain(id=uuid.uuid4(), organization_id=uuid.UUID(self.id), asset_id=uuid.UUID(asset_id), domain_name=name, verification_method="dns_txt", verification_token="t", verification_status="verified")
            db.add(row)
        return str(row.id)


async def make_tenant(app, seed: bool = False) -> Tenant:
    owner = await register_person(app)
    slug = f"t-{uuid.uuid4().hex[:10]}"
    made = await owner.post("/organizations", {"name": f"Bank {slug}", "slug": slug, "industry_type": "bank", "seed_sandbox": False}, 201)
    org_id = made["data"].get("organization_id") or made["data"]["id"]
    owner.use((await owner.post("/auth/switch-org", {"organization_id": org_id}))["data"])
    return Tenant(app, org_id, slug, owner)


@pytest.fixture(scope="module")
async def tenant(app):
    return await make_tenant(app)


@pytest.fixture(scope="module")
async def other(app):
    return await make_tenant(app)


def login_event(kind="login_failed", actor="usr_1", ip="203.0.113.7", at=None, **extra):
    return {"external_event_id": f"e-{uuid.uuid4().hex}", "event_type": kind, "actor_ref": actor, "source_ip": ip, "user_agent": "pytest", "occurred_at": (at or datetime.now(UTC)).isoformat(), **extra}


def ago(**kw):
    return datetime.now(UTC) - timedelta(**kw)
