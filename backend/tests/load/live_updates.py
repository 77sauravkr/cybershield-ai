"""Live update test: 100 browsers listen while sign-ins arrive. Your own stack only.

  uv run python tests/load/live_updates.py [http://localhost:8000] [/tmp/demo.json] [browsers]

Measures the whole path: event accepted, scored by rules and model, stored, pushed to every browser.
Fails when the slowest 5% take over 5 seconds or any browser misses an event.
"""

import asyncio
import json
import statistics
import sys
import time
import uuid
from datetime import UTC, datetime

import httpx
import pyotp
from httpx_ws import aconnect_ws

EVENTS, GAP = 20, 0.5


async def main(host: str = "http://localhost:8000", demo_file: str = "/tmp/demo.json", browsers: str = "100") -> int:
    with open(demo_file) as f:
        demo = json.load(f)
    owner, count = demo["people"]["org_owner"], int(browsers)
    async with httpx.AsyncClient(base_url=f"{host}/api/v1", timeout=30) as api:
        reply = (await api.post("/auth/login", json={"email": owner["email"], "password": demo["password"]})).json()["data"]
        while not reply.get("access_token"):
            done = await api.post("/auth/mfa/verify", json={"mfa_challenge_token": reply["mfa_challenge_token"], "totp_code": pyotp.TOTP(owner["secret"]).now()})
            if done.is_success:
                reply = done.json()["data"]
            else:
                await asyncio.sleep(30.5 - time.time() % 30)
        api.headers["Authorization"] = f"Bearer {reply['access_token']}"
        made = await api.post(f"/organizations/{demo['organization_id']}/ingestion-keys", json={"label": "Live test", "scopes": ["bankshield:ingest"]})
        key, run = made.json()["data"]["api_key"], uuid.uuid4().hex[:8]
        sent: dict[str, float] = {}
        delays: list[float] = []
        ready, quiet = asyncio.Semaphore(0), asyncio.Event()

        async def browser() -> int:
            ticket, seen = (await api.post("/auth/ws-ticket")).json()["data"]["ticket"], set()
            async with httpx.AsyncClient(timeout=30) as http, aconnect_ws(f"{host}/ws/v1/live-events?ticket={ticket}", http) as socket:
                ready.release()
                while len(seen) < EVENTS and not quiet.is_set():
                    try:
                        message = await socket.receive_json(timeout=1)
                    except TimeoutError:
                        continue
                    who = message["payload"].get("actor_ref") if message["type"] == "security_event" else None
                    if who in sent and who not in seen:
                        seen.add(who)
                        delays.append(time.monotonic() - sent[who])
            return len(seen)

        watchers = [asyncio.create_task(browser()) for _ in range(count)]
        for _ in watchers:
            await ready.acquire()
        await asyncio.sleep(1)
        for n in range(EVENTS):
            who = f"live_{run}_{n}"
            sent[who] = time.monotonic()
            event = {"external_event_id": uuid.uuid4().hex, "event_type": "login_success", "actor_ref": who, "source_ip": "198.51.100.9", "user_agent": who, "mfa_used": True, "occurred_at": datetime.now(UTC).isoformat()}
            (await api.post("/bankshield/events", json={"events": [event]}, headers={"X-API-Key": key})).raise_for_status()
            await asyncio.sleep(GAP)
        await asyncio.sleep(6)
        quiet.set()
        got = await asyncio.gather(*watchers)
    p95 = statistics.quantiles(delays, n=20)[-1] if len(delays) > 1 else 99
    missed = count * EVENTS - sum(got)
    print(f"{count} browsers, {EVENTS} events: median {statistics.median(delays or [99]):.2f} s, p95 {p95:.2f} s, missed {missed}")
    return 1 if p95 > 5 or missed else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main(*sys.argv[1:])))
