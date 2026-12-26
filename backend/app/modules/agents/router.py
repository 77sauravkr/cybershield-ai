"""Private-network scanning. The agent inside the customer's network calls us; we never open a connection to it."""

import hmac
import ipaddress
import secrets
import uuid
from datetime import timedelta
from typing import Annotated, Any
from urllib.parse import unquote

from fastapi import APIRouter, Depends, Request
from pydantic import Field, field_validator
from sqlalchemy import select

from app.core.audit import audit
from app.core.config import get_settings
from app.core.context import envelope, log_org_id, utcnow
from app.core.deps import Allow, TenantDb
from app.core.exceptions import ApiError, forbidden, not_found
from app.core.rate_limit import enforce
from app.core.security import sha256_hex
from app.db.models import ApiEndpoint, Organization, ScanAgent, ScanJob
from app.db.session import db_session
from app.modules.api_guardian.service import save_results, scan_endpoints, take_tokens
from app.modules.auth.schemas import Strict
from app.modules.findings.service import Finding, finish_job, start_job

router = APIRouter(prefix="/api/v1/agents", tags=["scan-agents"])


class AgentIn(Strict):
    name: str = Field(min_length=3, max_length=120)
    allowed_networks: list[str] = Field(min_length=1, max_length=20)
    allowed_hosts: list[str] = Field(min_length=1, max_length=50)
    scope_days: int = Field(default=30, ge=1, le=90)
    cert_fingerprint_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")

    @field_validator("allowed_networks")
    @classmethod
    def networks(cls, value: list[str]) -> list[str]:
        out = []
        for item in value:
            net = ipaddress.ip_network(item, strict=False)
            if not net.is_private or net.is_loopback or net.is_link_local or net.prefixlen < (16 if net.version == 4 else 48):  # fmt: skip
                raise ValueError("Use private ranges of /16 or smaller; loopback and link-local are not allowed")
            out.append(str(net))
        return out

    @field_validator("allowed_hosts")
    @classmethod
    def hosts(cls, value: list[str]) -> list[str]:
        import re

        if any(not re.fullmatch(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?", h.lower()) for h in value):
            raise ValueError("Enter host names or addresses without a scheme or port")
        return [h.lower() for h in value]


class FindingIn(Strict):
    vuln_type: str = Field(pattern=r"^api$")
    title: str = Field(max_length=255)
    severity: str = Field(pattern=r"^(critical|high|medium|low|info)$")
    priority: float = Field(ge=0, le=100)
    remediation: str = Field(max_length=4000)
    key: str = Field(max_length=600)
    rule: str = Field(default="", max_length=64)
    owasp: str | None = Field(default=None, max_length=80)
    cvss: float | None = Field(default=None, ge=0, le=10)
    endpoint_id: uuid.UUID | None = None
    evidence: dict[str, Any] = Field(default_factory=dict, max_length=20)


class ResultIn(Strict):
    findings: list[FindingIn] = Field(default_factory=list, max_length=1000)
    complete: bool = True
    requests_sent: int = Field(default=0, ge=0)
    error: str | None = Field(default=None, max_length=500)


def view(a: ScanAgent) -> dict[str, Any]:
    return {"id": str(a.id), "name": a.name, "key_prefix": a.key_prefix, "mtls_pinned": bool(a.cert_fingerprint_sha256), "allowed_networks": a.allowed_networks, "allowed_hosts": a.allowed_hosts, "scope_expires_at": a.scope_expires_at, "status": a.status, "last_seen_at": a.last_seen_at, "online": bool(a.last_seen_at and (utcnow() - a.last_seen_at).total_seconds() < 120), "created_at": a.created_at}  # fmt: skip


@router.get("")
async def listing(_: Allow("integrations:read"), db: TenantDb):
    rows = (await db.execute(select(ScanAgent).order_by(ScanAgent.created_at))).scalars()
    return envelope([view(a) for a in rows])


@router.post("", status_code=201)
async def register(body: AgentIn, p: Allow("org:update", "api_guardian:scan"), db: TenantDb):
    if "org_owner" not in p.roles:
        raise forbidden("Only the organisation owner can approve scanning inside your network.")
    raw = f"csa_{secrets.token_urlsafe(32)}"
    row = ScanAgent(id=uuid.uuid4(), organization_id=p.org_id, name=body.name, key_prefix=raw[:12], key_hash=sha256_hex(raw), cert_fingerprint_sha256=body.cert_fingerprint_sha256, allowed_networks=body.allowed_networks, allowed_hosts=body.allowed_hosts, approved_by=p.user_id, scope_expires_at=utcnow() + timedelta(days=body.scope_days), status="active")  # fmt: skip
    db.add(row)
    await db.flush()
    await audit(db, "agent.scope.approved", "scan_agent", row.id, **p.actor, details={"networks": body.allowed_networks, "hosts": body.allowed_hosts, "days": body.scope_days})  # fmt: skip
    return envelope({**view(row), "agent_key": raw})


@router.delete("/{agent_id}")
async def revoke(agent_id: uuid.UUID, p: Allow("org:update"), db: TenantDb):
    row = await db.get(ScanAgent, agent_id)
    if row is None:
        raise not_found("Scan agent")
    row.status = "revoked"
    await audit(db, "agent.revoked", "scan_agent", agent_id, **p.actor)
    return envelope({"revoked": True})


def client_fingerprint(request: Request) -> str | None:
    """The load balancer proves the agent holds its private key and passes the certificate on."""
    if not get_settings().trusted_proxy_count:
        return None
    pem = request.headers.get("x-amzn-mtls-clientcert") or request.headers.get("x-amzn-mtls-clientcert-leaf")
    if not pem:
        return None
    from cryptography import x509
    from cryptography.hazmat.primitives.hashes import SHA256

    try:
        return x509.load_pem_x509_certificate(unquote(pem).encode()).fingerprint(SHA256()).hex()
    except ValueError:
        return None


async def current_agent(request: Request) -> ScanAgent:
    raw = request.headers.get("x-agent-key", "")
    if not raw.startswith("csa_"):
        raise ApiError(401, "UNAUTHENTICATED", "Send the agent key.")
    digest = sha256_hex(raw)
    async with db_session(lookup_hash=digest) as db:
        agent = (await db.execute(select(ScanAgent).where(ScanAgent.key_hash == digest))).scalar_one_or_none()
    if agent is None or agent.status != "active":
        raise ApiError(401, "UNAUTHENTICATED", "The agent key is not valid or was revoked.")
    if agent.cert_fingerprint_sha256 and not hmac.compare_digest(agent.cert_fingerprint_sha256, client_fingerprint(request) or ""):  # fmt: skip
        raise ApiError(401, "CLIENT_CERT_REQUIRED", "This agent must connect with its registered certificate.")
    if agent.scope_expires_at <= utcnow():
        raise ApiError(403, "AGENT_SCOPE_EXPIRED", "The approved scope has ended. Ask an owner to renew it.")
    async with db_session(org_id=agent.organization_id) as db:
        organisation = await db.get(Organization, agent.organization_id)
        if organisation.status not in ("active", "sandbox"):
            raise forbidden("This organisation is suspended.", "ORG_SUSPENDED")
        (await db.get(ScanAgent, agent.id)).last_seen_at = utcnow()
    log_org_id.set(str(agent.organization_id))
    await enforce(f"agent:{agent.id}", 120, 60)
    return agent


CurrentAgent = Annotated[ScanAgent, Depends(current_agent)]


@router.post("/pull")
async def pull(agent: CurrentAgent):
    """Hand out the oldest queued job of this agent, or nothing."""
    org = agent.organization_id
    async with db_session(org_id=org) as db:
        job_id = (await db.execute(select(ScanJob.id).where(ScanJob.engine == "api_guardian", ScanJob.status == "queued", ScanJob.config_json["agent_id"].astext == str(agent.id)).order_by(ScanJob.created_at).limit(1))).scalar_one_or_none()  # fmt: skip
    job = await start_job(str(org), str(job_id)) if job_id else None
    if job is None:
        return envelope(None)
    from urllib.parse import urlsplit

    if (urlsplit(job.config_json["base_url"]).hostname or "") not in agent.allowed_hosts:
        await finish_job(str(org), str(job.id), "failed", error="The host is outside the agent's approved scope.")
        return envelope(None)
    async with db_session(org_id=org) as db:
        endpoints = await scan_endpoints(db, job)
        await audit(db, "agent.scan.started", "scan_job", job.id, org_id=org, actor_id=job.authorized_by, actor_type="scan_agent", details={"agent": agent.name, "target": job.target_summary})  # fmt: skip
    return envelope({
        "job_id": str(job.id), "base_url": job.config_json["base_url"], "profile": job.config_json["scan_profile"], "rate_limit_rps": job.config_json["rate_limit_rps"],
        "allowed_networks": agent.allowed_networks, "tokens": await take_tokens(job.id), "objects": job.config_json.get("test_object_ids", {}),
        "endpoints": [{"id": str(e.id), "method": e.method, "path_pattern": e.path_pattern, "auth_scheme": e.auth_scheme} for e in endpoints],
    })  # fmt: skip


@router.post("/jobs/{job_id}/results")
async def results(job_id: uuid.UUID, body: ResultIn, agent: CurrentAgent):
    org = agent.organization_id
    async with db_session(org_id=org) as db:
        job = await db.get(ScanJob, job_id)
        if job is None or job.config_json.get("agent_id") != str(agent.id):
            raise not_found("Scan")
        if job.status != "running":
            raise ApiError(409, "SCAN_NOT_RUNNING", "This scan has already ended.")
        known = set((await db.execute(select(ApiEndpoint.id).where(ApiEndpoint.asset_id == job.asset_id))).scalars())
        await audit(db, "agent.scan.finished", "scan_job", job_id, org_id=org, actor_type="scan_agent", details={"agent": agent.name, "findings": len(body.findings), "error": body.error})  # fmt: skip
    if body.error:
        await finish_job(str(org), str(job_id), "failed", error=body.error)
        return envelope({"stored": 0})
    findings = []
    for f in body.findings:
        data = f.model_dump()
        data["endpoint_id"] = f.endpoint_id if f.endpoint_id in known else None
        data["evidence"] = {str(k)[:60]: str(v)[:300] for k, v in f.evidence.items()}
        findings.append(Finding(**data))
    await save_results(org, job, findings, body.complete, body.requests_sent)
    return envelope({"stored": len(findings)})
