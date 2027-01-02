"""Scanner agent for private networks: `python -m app.agent` (add `--once` for a single pull).

It opens outbound HTTPS connections only, runs nothing it is sent, and refuses any target outside the ranges that its
own operator allows locally, whatever the server says.
"""

import asyncio
import ipaddress
import logging
import os
import ssl
import sys
from collections.abc import Generator
from types import SimpleNamespace
from typing import Any

import httpcore
import httpx

from app.core.signature import signed_headers
from app.core.ssrf_guard import SsrfBlocked, check_url
from app.modules.api_guardian.checks import Target, run_checks

log = logging.getLogger("cybershield.agent")


def settings() -> dict[str, Any]:
    env = os.environ
    url = env.get("CYBERSHIELD_URL", "").rstrip("/")
    local = [n.strip() for n in env.get("AGENT_ALLOWED_NETWORKS", "").split(",") if n.strip()]
    if not env.get("AGENT_KEY", "").startswith("csa_") or not local:
        raise SystemExit("Set CYBERSHIELD_URL, AGENT_KEY and AGENT_ALLOWED_NETWORKS.")
    if not url.startswith("https://") and env.get("AGENT_ALLOW_HTTP") != "true":
        raise SystemExit("CYBERSHIELD_URL must use https.")
    return {"url": url, "key": env["AGENT_KEY"], "networks": local, "cert": env.get("AGENT_CLIENT_CERT"), "cert_key": env.get("AGENT_CLIENT_KEY"), "ca": env.get("AGENT_CA_FILE"), "signing": env.get("AGENT_SIGNING_SECRET")}  # fmt: skip


class Signed(httpx.Auth):
    """Signs every attempt, when the scanner was registered with signed requests."""

    requires_request_body = True

    def __init__(self, secret: str):
        self.secret = secret

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        request.headers.update(signed_headers(self.secret, request.method, request.url.raw_path.decode("ascii"), request.content))  # fmt: skip
        yield request


def narrow(local: list[str], remote: list[str]) -> list[str]:
    """Only ranges that both sides agreed to."""
    out = []
    for a in map(ipaddress.ip_network, local):
        for b in map(ipaddress.ip_network, remote):
            if a.version == b.version and a.overlaps(b):
                out.append(str(a if a.prefixlen >= b.prefixlen else b))
    return out


async def run_job(job: dict[str, Any], local: list[str]) -> dict[str, Any]:
    networks = narrow(local, job["allowed_networks"])
    if not networks:
        return {"error": "The approved ranges and this agent's own ranges do not overlap."}
    endpoints = [SimpleNamespace(**e) for e in job["endpoints"]]
    target = Target(job["base_url"], endpoints, min(float(job["rate_limit_rps"]), 10), job["profile"], job["tokens"], job["objects"], networks)  # fmt: skip

    async def report(percent: int) -> None:
        log.info("scan %s: %s%%", job["job_id"], percent)

    try:
        await check_url(job["base_url"], networks=networks)
        findings, complete, sent = await run_checks(target, report)
    except SsrfBlocked as exc:
        return {"error": f"SSRF_TARGET_BLOCKED: {exc}"}
    except (OSError, httpcore.NetworkError, httpx.HTTPError) as exc:
        return {"error": f"The target could not be reached ({type(exc).__name__})."}
    keys = ("vuln_type", "title", "severity", "priority", "remediation", "key", "rule", "owasp", "cvss", "evidence")
    return {
        "findings": [{**{k: getattr(f, k) for k in keys}, "endpoint_id": str(f.endpoint_id) if f.endpoint_id else None} for f in findings],
        "complete": complete, "requests_sent": sent,
    }  # fmt: skip


async def step(client: httpx.AsyncClient, local: list[str]) -> bool:
    reply = await client.post("/api/v1/agents/pull")
    reply.raise_for_status()
    job = reply.json()["data"]
    if job is None:
        return False
    log.info("scan %s started", job["job_id"])
    result = await run_job(job, local)
    (await client.post(f"/api/v1/agents/jobs/{job['job_id']}/results", json=result)).raise_for_status()
    log.info("scan %s finished: %s", job["job_id"], result.get("error") or f"{len(result['findings'])} findings")
    return True


async def main(once: bool = False) -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    s = settings()
    context = ssl.create_default_context(cafile=s["ca"])
    if s["cert"]:
        context.load_cert_chain(s["cert"], s["cert_key"])
    wait = 5.0
    async with httpx.AsyncClient(base_url=s["url"], headers={"X-Agent-Key": s["key"]}, auth=Signed(s["signing"]) if s["signing"] else None, verify=context, timeout=30) as client:  # fmt: skip
        while True:
            try:
                busy = await step(client, s["networks"])
                wait = 5.0 if busy else 15.0
            except httpx.HTTPStatusError as exc:
                log.error("the server refused the request: %s", exc.response.text[:300])
                wait = min(wait * 2, 300)
            except (httpx.HTTPError, ssl.SSLError) as exc:  # a refused certificate can surface as a bare SSLError
                log.warning("cannot reach the server: %s", type(exc).__name__)
                wait = min(wait * 2, 300)
            if once:
                return
            await asyncio.sleep(wait)


if __name__ == "__main__":
    asyncio.run(main("--once" in sys.argv))
