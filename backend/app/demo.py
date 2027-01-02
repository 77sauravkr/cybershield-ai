"""The public demo: the whole platform in one process, with made-up data and a short list of things a visitor may change.

`python -m app.demo` starts the API, the event consumer and the schedules together, fills one workspace, and lets anyone in
without a password. Never used by the real deployments: staging and production refuse to start it."""

import asyncio
import contextlib
import logging
import os
import random
import re
import signal
import uuid
from datetime import timedelta
from typing import Any

import uvicorn
from fastapi import Depends, Request, Response
from sqlalchemy import select
from starlette.responses import JSONResponse

from app.core.config import get_settings
from app.core.context import envelope, utcnow
from app.core.event_bus import EVENTS, TRANSACTIONS, get_bus
from app.core.exceptions import ApiError, error_body
from app.core.rate_limit import limit_ip
from app.db.models import Organization, Role, User, UserRole
from app.db.session import db_session
from app.main import create_app

log = logging.getLogger("cybershield.demo")
ORG, OWNER = uuid.uuid5(uuid.NAMESPACE_DNS, "org.demo.invalid"), uuid.uuid5(uuid.NAMESPACE_DNS, "owner.demo.invalid")
PEOPLE = {OWNER: ("Asha Owner", "org_owner"), uuid.uuid5(OWNER, "lead"): ("Ravi Lead", "security_lead"), uuid.uuid5(OWNER, "analyst"): ("Meera Analyst", "security_analyst"), uuid.uuid5(OWNER, "fraud"): ("Karan Fraud", "fraud_analyst")}  # fmt: skip
ID = r"[0-9a-f-]{36}"
# Everything that can reach another system, lock others out or store files stays off. New addresses are off until listed here.
ALLOWED = re.compile(
    rf"(?:auth/(?:demo|refresh|logout|ws-ticket|switch-org)|bankshield/alerts/{ID}|leakwatch/exposures/{ID}|api-guardian/vulnerabilities/{ID}|auditor/findings/{ID}"
    rf"|fraudsense/(?:analyze|simulate|cases/{ID}/feedback|decisions/{ID}/resolve)|intelligence/(?:correlate|alerts/{ID}|investigations/{ID}/summary)"
    rf"|incidents(?:/{ID}/(?:assign|status|severity|close))?|remediation-tasks(?:/{ID})?|reports|notifications/(?:{ID}/read|read-all))"
)  # fmt: skip


filled = asyncio.Event()


class VisitorGuard:
    def __init__(self, app: Any):
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "http" and scope["method"] not in ("GET", "HEAD", "OPTIONS") and not ALLOWED.fullmatch(scope["path"].removeprefix("/api/v1/")):  # fmt: skip
            await JSONResponse(error_body("DEMO_ONLY", "This is switched off in the public demo.", []), 403)(scope, receive, send)
            return
        await self.app(scope, receive, send)


def demo_app() -> Any:
    if get_settings().is_prod:
        raise RuntimeError("The demo must not run in staging or production.")
    app = create_app()

    @app.post("/api/v1/auth/demo", dependencies=[Depends(limit_ip("demo_login", 30, 60))])
    async def enter(request: Request, response: Response) -> Any:
        from app.modules.auth.router import set_cookies
        from app.modules.auth.service import start_session

        try:
            await asyncio.wait_for(filled.wait(), 100)  # the first visitor after a quiet spell arrives while the data is still being made
        except TimeoutError as exc:
            raise ApiError(503, "DEMO_STARTING", "The demo is still starting. Try again in a minute.") from exc
        data, refresh = await start_session(OWNER, ORG, request.headers.get("user-agent", "unknown"), mfa=True, mfa_at=utcnow() + timedelta(days=30))  # visitors have no second step to repeat
        set_cookies(response, refresh)
        return envelope(data)

    return VisitorGuard(app)


async def fill_workspace() -> None:
    from app.db.seed_synthetic import seed_sandbox

    async with db_session(org_id=ORG, user_id=OWNER) as db:
        if await db.get(Organization, ORG) is None:
            settings = {"mfa_required_all": False, "session_timeout_minutes": 60, "show_synthetic": True, "escalation": {"p1_minutes": 15, "p2_minutes": 60}}  # fmt: skip
            db.add(Organization(id=ORG, name="Demo Bank", slug="demo-bank", industry_type="bank", default_timezone="Asia/Kolkata", settings_json=settings))  # fmt: skip
            await db.flush()
    for person, (name, role) in PEOPLE.items():
        async with db_session(org_id=ORG, user_id=person, lookup_email=f"{role}@demo-bank.example") as db:
            if await db.get(User, person) is None:  # "!" is no valid password hash, so nobody can sign in with a password
                db.add(User(id=person, email=f"{role}@demo-bank.example", full_name=name, password_hash="!", mfa_enabled=True, status="active", primary_organization_id=ORG))  # fmt: skip  # noqa: S106  # nosec B106
                await db.flush()
                role_id = (await db.execute(select(Role.id).where(Role.name == role, Role.organization_id.is_(None)))).scalar_one()  # fmt: skip
                db.add(UserRole(organization_id=ORG, user_id=person, role_id=role_id, granted_by=OWNER))
    log.warning("demo_workspace_filled", extra={"fields": await seed_sandbox(str(ORG), str(OWNER))})
    filled.set()


def _sign_in(kind: str, actor: str, ip: str, seconds_ago: int = 0) -> dict[str, Any]:
    now = utcnow()
    event = {
        "external_event_id": f"syn_{uuid.uuid4().hex[:20]}", "event_type": kind, "actor_ref": actor, "source_ip": ip, "user_agent": "Mozilla/5.0 Demo", "mfa_used": kind == "login_success",
        "occurred_at": (now - timedelta(seconds=seconds_ago)).isoformat(), "asset_name": "Demo net banking", "attributes": {}, "is_synthetic": True,
    }  # fmt: skip
    return {"org_id": str(ORG), "received_at": now.isoformat(), "correlation_id": "demo", "event": event}


async def keep_it_moving() -> None:
    """A quiet trickle of sign-ins, and an attack now and then, so that the live screens have something to show."""
    rng, turn = random.Random(), 0  # noqa: S311  # nosec B311
    while True:
        await asyncio.sleep(20)
        turn += 1
        events = [_sign_in("login_success", f"acct_demo_live{rng.randrange(40):02d}", f"198.51.100.{rng.randrange(100, 200)}")]
        if turn % 15 == 2:
            actor, ip = f"acct_demo_live{rng.randrange(40, 99)}", f"203.0.113.{rng.randrange(120, 250)}"
            events += [_sign_in("login_failed", actor, ip, 60 - 5 * i) for i in range(12)]
        await get_bus().publish(EVENTS, events, key=str(ORG))


async def schedules() -> None:
    from app.workers.sweeps import run_sweep

    turn = 0
    while True:
        await asyncio.sleep(60)
        turn += 1
        for name, minutes in (("heartbeat", 1), ("escalate", 1), ("correlate", 5), ("posture", 60), ("retention", 720)):
            if turn % minutes == 0:
                with contextlib.suppress(Exception):
                    await run_sweep(name)


def give_up(work: asyncio.Task[None]) -> None:
    """An empty demo is no use to anyone: stop, so that the host starts a fresh one."""
    if not work.cancelled() and work.exception():
        log.error("demo_not_filled", exc_info=work.exception())
        os.kill(os.getpid(), signal.SIGTERM)


async def main() -> None:
    from app.workers.ingest import loop

    server = uvicorn.Server(uvicorn.Config(demo_app(), host="127.0.0.1", port=int(os.environ.get("API_PORT", "8000")), access_log=False, server_header=False))  # fmt: skip
    stop = asyncio.Event()
    serving = asyncio.create_task(server.serve())
    background: list[asyncio.Task[Any]] = []

    async def start_work() -> None:
        await fill_workspace()
        background.extend(asyncio.create_task(work) for work in (loop(EVENTS, stop), loop(TRANSACTIONS, stop), keep_it_moving(), schedules()))  # fmt: skip

    filling = asyncio.create_task(start_work())
    filling.add_done_callback(give_up)
    await serving
    stop.set()
    for task in (filling, *background):
        task.cancel()


if __name__ == "__main__":
    asyncio.run(main())
