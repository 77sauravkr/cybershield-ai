"""Load test: a telemetry burst with 100 people on the dashboards at the same time. Synthetic data, your own stack only.

  DEMO_FILE=/tmp/demo.json uv run locust -f tests/load/locustfile.py --headless -u 105 -r 20 -t 60s --reset-stats --host http://localhost:8000

Needs the demo workspace from scripts/demo_data.py. LOAD_EPS sets events per second (default 500); LOAD_API_KEY reuses an
ingestion key instead of making one. The exit code is 1 when a target is missed:
POST events p95 <= 80 ms, dashboard reads p95 <= 300 ms, failures under 0.1%, and the asked event rate really reached.
"""

import json
import os
import random
import time
import uuid
from datetime import UTC, datetime

import pyotp
import requests
from locust import FastHttpUser, between, constant_throughput, events, task

EPS = int(os.environ.get("LOAD_EPS", "500"))
BATCH, SENDERS = 50, max(1, EPS // 100)  # each sender posts two batches a second
INGEST, LIMITS = "POST /bankshield/events", {"ingest": 80, "read": 300}
session = {"token": "", "key": os.environ.get("LOAD_API_KEY", ""), "started": 0.0}


@events.test_start.add_listener
def sign_in(environment, **_):
    with open(os.environ.get("DEMO_FILE", "/tmp/demo.json")) as f:
        demo = json.load(f)
    owner, api = demo["people"]["org_owner"], f"{environment.host}/api/v1"
    reply = requests.post(f"{api}/auth/login", json={"email": owner["email"], "password": demo["password"]}, timeout=20).json()["data"]
    for _ in range(3):  # a code works once, so a second run within 30 seconds waits for the next one
        if reply.get("access_token"):
            break
        done = requests.post(f"{api}/auth/mfa/verify", json={"mfa_challenge_token": reply["mfa_challenge_token"], "totp_code": pyotp.TOTP(owner["secret"]).now()}, timeout=20)
        if done.ok:
            reply = done.json()["data"]
        else:
            time.sleep(30.5 - time.time() % 30)
    session["token"] = reply["access_token"]
    if not session["key"]:
        made = requests.post(f"{api}/organizations/{demo['organization_id']}/ingestion-keys", headers={"Authorization": f"Bearer {session['token']}"}, json={"label": "Load test", "scopes": ["bankshield:ingest"]}, timeout=20)
        made.raise_for_status()
        session["key"] = made.json()["data"]["api_key"]
    session["started"] = time.time()


@events.spawning_complete.add_listener
def measure_from_here(**_):
    session["started"] = time.time()


class Telemetry(FastHttpUser):
    fixed_count = SENDERS
    wait_time = constant_throughput(2)

    @task
    def send(self):
        now = datetime.now(UTC).isoformat()
        people = [random.randrange(5000) for _ in range(BATCH)]  # each with an address and browser of their own
        batch = [
            {"external_event_id": uuid.uuid4().hex, "event_type": random.choices(["login_success", "login_failed"], [95, 5])[0], "actor_ref": f"load_{n}",
             "source_ip": f"198.51.{n // 250}.{n % 250 + 1}", "user_agent": f"load-test/{n}", "mfa_used": True, "occurred_at": now}
            for n in people
        ]  # fmt: skip
        self.client.post("/api/v1/bankshield/events", json={"events": batch}, headers={"X-API-Key": session["key"]}, name=INGEST)


class Analyst(FastHttpUser):
    """Opens a screen every few seconds, the way people really use a dashboard."""

    wait_time = between(3, 8)
    screens = [
        "/intelligence/alerts?limit=25", "/intelligence/risk-posture", "/intelligence/search?q=load", "/incidents?limit=25", "/bankshield/events?limit=50",
        "/bankshield/risk-scores?limit=25", "/fraudsense/scores?limit=25", "/api-guardian/vulnerabilities?limit=25", "/notifications?limit=20", "/assets?limit=25",
    ]  # fmt: skip

    @task
    def open_screen(self):
        path = random.choice(self.screens)
        self.client.get(f"/api/v1{path}", headers={"Authorization": f"Bearer {session['token']}"}, name=f"GET {path.split('?')[0]}")


@events.quitting.add_listener
def judge(environment, **_):
    """The first seconds, while people arrive and connections open, are left out with --reset-stats."""
    stats, missed = environment.stats, []
    seconds = max(1, time.time() - session["started"])
    for entry in stats.entries.values():
        limit = LIMITS["ingest" if entry.name == INGEST else "read"]
        p95 = entry.get_response_time_percentile(0.95) or 0
        if p95 > limit:
            missed.append(f"{entry.name}: p95 {p95:.0f} ms is over {limit} ms")
    if stats.total.fail_ratio > 0.001:
        missed.append(f"{stats.total.fail_ratio:.2%} of requests failed")
    reached = stats.get(INGEST, "POST").num_requests * BATCH / seconds
    if reached < EPS * 0.9:
        missed.append(f"only {reached:.0f} of {EPS} events per second were sent")
    print(f"\nEvents per second: {reached:.0f}. " + ("Targets missed:\n  " + "\n  ".join(missed) if missed else "All targets met."))
    environment.process_exit_code = 1 if missed else 0
