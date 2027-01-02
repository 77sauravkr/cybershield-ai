import json
import re
import secrets
import uuid
from typing import Any, Literal

import httpcore
import httpx
from fastapi import APIRouter, Response
from pydantic import Field
from sqlalchemy import select

from app.core.audit import audit
from app.core.context import current_correlation_id, envelope, utcnow
from app.core.deps import Allow, TenantDb, check_fresh_mfa, invalidate_policy
from app.core.event_bus import PAYMENTS, get_bus
from app.core.exceptions import ApiError, invalid, not_found
from app.core.privacy_filter import find_violation, reject
from app.core.rate_limit import enforce
from app.core.security import KeyUnavailable, decrypt_secret
from app.core.ssrf_guard import SsrfBlocked, check_url
from app.core.tenant_keys import seal
from app.db.models import Integration
from app.modules.auth.schemas import Strict
from app.modules.integrations.external import SOURCES, normalise
from app.modules.notifications.delivery import post_webhook, webhook_body
from app.modules.soar.adapters import ADAPTERS
from app.modules.soar.adapters import check as check_adapter

router = APIRouter(prefix="/api/v1/integrations", tags=["integrations"])

# provider -> (kind, label, secret fields, plain fields, what it is for)
CATALOG: dict[str, tuple[str, str, tuple[str, ...], tuple[str, ...], str]] = {
    "slack": ("chatops", "Slack", ("webhook_url",), (), "Send alerts and P1 cases to a channel."),
    "teams": ("chatops", "Microsoft Teams", ("webhook_url",), (), "Send alerts and P1 cases to a channel."),
    "pagerduty": ("pager", "PagerDuty", ("routing_key",), (), "Page the on-call person for critical cases."),
    "splunk_hec": ("siem", "Splunk HEC", ("hec_token",), ("webhook_url",), "Forward alerts to Splunk."),
    "webhook": ("webhook", "Signed webhook", ("signing_secret",), ("webhook_url",), "Post signed JSON to your own system."),
    "soar_webhook": ("soar", "Containment webhook", ("signing_secret",), ("webhook_url",), "Receive approved containment actions."),
    "hibp": ("threat_feed", "Have I Been Pwned", ("api_key",), (), "Breach metadata for your verified domains. Needs a paid key."),
    "okta": ("soar", "Okta", ("api_token",), ("org_url",), "End sessions, suspend people and reset passwords after two people agree."),
    "entra": ("soar", "Microsoft Entra ID", ("client_secret",), ("tenant_id", "client_id"), "End sessions and disable accounts after two people agree."),
    "cloudflare": ("soar", "Cloudflare", ("api_token",), ("account_id",), "Block an address at the edge after two people agree."),
    "aws_waf": ("soar", "AWS WAF", (), ("role_arn", "region", "ip_set_name", "ip_set_id", "scope"), "Add an address to your WAF block list after two people agree."),
    "taxii": ("threat_feed", "TAXII 2.1 feed", ("username", "password", "api_key"), ("collection_url",), "Indicators from CERT-In, MISP or another TAXII server, for your organisation only."),
    "aws": ("cloud", "AWS Security Hub and GuardDuty", (), ("role_arn", "region", "services"), "Read-only findings through a role in your account."),
}  # fmt: skip
OPTIONAL = {"signing_secret", "username", "password", "api_key:taxii"}
FORMATS = {  # provider settings that end up in an address we call
    ("okta", "org_url"): (r"https://[a-z0-9][a-z0-9-]{0,62}\.(okta|oktapreview|okta-emea)\.com/?", "Enter your Okta address, such as https://yourbank.okta.com."),
    ("entra", "tenant_id"): (r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "Enter the directory (tenant) ID."),
    ("entra", "client_id"): (r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "Enter the application (client) ID."),
    ("cloudflare", "account_id"): (r"[0-9a-f]{32}", "Enter the 32-character account ID."),
    ("aws_waf", "ip_set_name"): (r"[\w-]{1,128}", "Enter the name of the IP set."),
    ("aws_waf", "ip_set_id"): (r"[0-9a-f-]{36}", "Enter the ID of the IP set."),
    ("aws_waf", "scope"): (r"REGIONAL|CLOUDFRONT", "Enter REGIONAL or CLOUDFRONT."),
}  # fmt: skip
ROLE_ARN = re.compile(r"^arn:aws(-[a-z]+)*:iam::\d{12}:role/[\w+=,.@/-]{1,512}$")


class IntegrationIn(Strict):
    provider_name: str = Field(max_length=64)
    display_name: str = Field(min_length=2, max_length=120)
    config: dict[str, Any] = Field(default_factory=dict)
    credentials: dict[str, str] = Field(default_factory=dict)
    sync_interval_minutes: int = Field(default=15, ge=5, le=1440)


class IntegrationPatch(Strict):
    display_name: str | None = Field(default=None, min_length=2, max_length=120)
    config: dict[str, Any] | None = None
    credentials: dict[str, str] | None = None
    sync_interval_minutes: int | None = Field(default=None, ge=5, le=1440)
    status: Literal["active", "disabled"] | None = None


def view(row: Integration) -> dict[str, Any]:
    entry = CATALOG.get(row.provider_name)
    config = {k: v for k, v in row.config_json.items() if k != "masked"}
    return {"id": str(row.id), "provider_name": row.provider_name, "provider_label": entry[1] if entry else row.provider_name, "kind": row.kind, "display_name": row.display_name, "status": row.status, "config": config, "credentials": row.config_json.get("masked", {}), "last_health_check_at": row.last_health_check_at, "last_error": row.last_error, "created_at": row.created_at}  # fmt: skip


async def _check(provider: str, config: dict[str, Any], credentials: dict[str, str]) -> None:
    _, _, secret_fields, plain, _ = CATALOG[provider]
    for key, value in credentials.items():
        if key not in secret_fields or not 8 <= len(value) <= 2048 or any(ord(c) < 32 for c in value):
            raise invalid(f"{key} is not a valid credential for this provider.", field=f"credentials.{key}")
    if extra := set(config) - set(plain):
        raise invalid(f"Unknown setting: {sorted(extra)[0]}.", field="config")
    for (name, key), (pattern, words) in FORMATS.items():
        if name == provider and key in config and not re.fullmatch(pattern, str(config[key])):
            raise invalid(words, field=f"config.{key}")
    url = credentials.get("webhook_url") or config.get("webhook_url") or config.get("collection_url")
    if url is not None:
        try:
            await check_url(str(url))
        except SsrfBlocked as exc:
            raise ApiError(422, "SSRF_TARGET_BLOCKED", "Use an https address on the public internet.", [{"field": "collection_url" if "collection_url" in config else "webhook_url", "issue": str(exc)[:120]}]) from exc  # fmt: skip
    if provider in ("aws", "aws_waf"):
        if not ROLE_ARN.match(str(config.get("role_arn", ""))):
            raise invalid("Enter the full ARN of the read-only role.", field="config.role_arn")
        if not re.fullmatch(r"[a-z]{2}(-[a-z]+)+-\d", str(config.get("region", ""))):
            raise invalid("Enter an AWS region such as ap-south-1.", field="config.region")
        if provider == "aws" and not config.get("services") or provider == "aws" and not set(config["services"]) <= {"securityhub", "guardduty"}:
            raise invalid("Choose Security Hub, GuardDuty or both.", field="config.services")


async def _store(db: Any, row: Integration, credentials: dict[str, str]) -> None:
    if not credentials:
        return
    current = json.loads(decrypt_secret(row.encrypted_credentials, f"integrations:{row.id}")) if row.encrypted_credentials else {}  # fmt: skip
    merged = {**current, **credentials}
    row.encrypted_credentials = await seal(db, row.organization_id, json.dumps(merged), f"integrations:{row.id}")
    row.config_json = {**row.config_json, "masked": {k: f"****{v[-4:]}" for k, v in merged.items()}}


async def load(db: Any, integration_id: uuid.UUID) -> Integration:
    row = await db.get(Integration, integration_id)
    if row is None or row.kind == "ingestion_key" or row.status == "deleted":
        raise not_found("Integration")
    return row


@router.get("/catalog")
async def catalog(_: Allow("integrations:read")):
    return envelope([{"provider_name": k, "kind": v[0], "label": v[1], "credential_fields": v[2], "optional_fields": [f for f in v[2] if f in OPTIONAL or f"{f}:{k}" in OPTIONAL], "config_fields": v[3], "purpose": v[4]} for k, v in CATALOG.items()])  # fmt: skip


@router.get("")
async def listing(_: Allow("integrations:read"), db: TenantDb):
    rows = (await db.execute(select(Integration).where(Integration.kind != "ingestion_key", Integration.status != "deleted").order_by(Integration.created_at))).scalars()  # fmt: skip
    return envelope([view(r) for r in rows])


@router.post("", status_code=201)
async def create(body: IntegrationIn, p: Allow("integrations:write"), db: TenantDb, response: Response):
    await enforce(f"integrations:{p.org_id}", 30, 60, response)
    if body.provider_name not in CATALOG:
        raise invalid("Unknown provider.", field="provider_name")
    kind, _, secret_fields, plain, _ = CATALOG[body.provider_name]
    await _check(body.provider_name, body.config, body.credentials)
    if kind == "soar" and body.provider_name != "soar_webhook":
        check_fresh_mfa(p)  # from now on this system can lock people out
    missing = [f for f in (*secret_fields, *plain) if f not in body.credentials and f not in body.config and f not in OPTIONAL and f"{f}:{body.provider_name}" not in OPTIONAL]  # fmt: skip
    if missing:
        raise invalid(f"{missing[0]} is required.", field=missing[0])
    credentials, shown = dict(body.credentials), {}
    if "signing_secret" in secret_fields and "signing_secret" not in credentials:
        credentials["signing_secret"] = shown["signing_secret"] = "whsec_" + secrets.token_urlsafe(32)
    config = {**body.config, "sync_interval_minutes": body.sync_interval_minutes}
    if body.provider_name in ("aws", "aws_waf"):
        config["external_id"] = f"cs-{uuid.uuid4()}"  # chosen by us, so another tenant cannot reuse this role
    row = Integration(id=uuid.uuid4(), organization_id=p.org_id, kind=kind, provider_name=body.provider_name, display_name=body.display_name, config_json=config, status="active")  # fmt: skip
    await _store(db, row, credentials)
    db.add(row)
    await db.flush()
    await audit(db, "integration.created", "integration", row.id, **p.actor, details={"provider": row.provider_name, "fields": sorted(credentials)})  # fmt: skip
    return envelope({**view(row), "shown_once": shown})


@router.patch("/{integration_id}")
async def patch(integration_id: uuid.UUID, body: IntegrationPatch, p: Allow("integrations:write"), db: TenantDb):
    row = await load(db, integration_id)
    if body.config is not None or body.credentials is not None:
        plain = {k: v for k, v in row.config_json.items() if k in CATALOG[row.provider_name][3]} | (body.config or {})
        await _check(row.provider_name, plain, body.credentials or {})
        row.config_json = {**row.config_json, **(body.config or {})}
        await _store(db, row, body.credentials or {})
    if body.sync_interval_minutes:
        row.config_json = {**row.config_json, "sync_interval_minutes": body.sync_interval_minutes}
    row.display_name = body.display_name or row.display_name
    row.status = body.status or row.status
    await audit(db, "integration.updated", "integration", row.id, **p.actor, details={"fields": sorted(body.model_dump(exclude_unset=True)), "rotated": sorted(body.credentials or {})})  # fmt: skip
    return envelope(view(row))


@router.delete("/{integration_id}")
async def remove(integration_id: uuid.UUID, p: Allow("integrations:write"), db: TenantDb):
    """Credentials are erased at once. The row stays so old actions still show where they went."""
    row = await load(db, integration_id)
    row.encrypted_credentials, row.status = None, "deleted"
    row.config_json = {k: v for k, v in row.config_json.items() if k != "masked"}
    await audit(db, "integration.deleted", "integration", row.id, **p.actor, details={"provider": row.provider_name})
    await invalidate_policy(org_id=p.org_id)
    return envelope({"deleted": True})


@router.post("/{integration_id}/test")
async def test(integration_id: uuid.UUID, p: Allow("integrations:write"), db: TenantDb, response: Response):
    await enforce(f"integration_test:{p.org_id}", 10, 60, response)
    row = await load(db, integration_id)
    error, started = None, utcnow()
    if row.kind == "cloud":
        import asyncio

        from app.modules.integrations.aws import session_for

        try:
            await asyncio.wait_for(asyncio.to_thread(session_for, row.config_json["role_arn"], row.config_json["external_id"], row.config_json["region"]), 10)  # fmt: skip
        except Exception as exc:
            error = f"AWS refused the role: {type(exc).__name__}"
    elif row.provider_name in ADAPTERS:
        error = await check_adapter(row)
    elif row.provider_name == "taxii":
        from app.modules.intelligence_hub.stix import pull

        error = (await pull(p.org_id, row.id))["error"]
        await db.refresh(row)
    elif row.provider_name == "hibp":
        key = json.loads(decrypt_secret(row.encrypted_credentials, f"integrations:{row.id}"))["api_key"]
        try:
            async with httpx.AsyncClient(timeout=5) as client:
                reply = await client.get("https://haveibeenpwned.com/api/v3/subscription/status", headers={"hibp-api-key": key, "user-agent": "cybershield-leakwatch"})  # fmt: skip
            error = None if reply.status_code == 200 else f"The provider answered HTTP {reply.status_code}"
        except httpx.HTTPError as exc:
            error = type(exc).__name__
    else:
        item = {"type": "test", "id": str(uuid.uuid4()), "title": "Test message from CYBERSHIELD AI", "severity": "info", "status": "test", "link": ""}  # fmt: skip
        try:
            status = await post_webhook(row, webhook_body(row.provider_name, item))
            error = f"The address answered HTTP {status}" if status >= 300 else None
        except KeyUnavailable:
            error = "Your encryption key cannot be used right now."
        except SsrfBlocked:
            error = "The address points to a private network and was blocked."
        except (httpx.HTTPError, httpcore.NetworkError, httpcore.TimeoutException, OSError) as exc:
            error = f"No answer within 5 seconds ({type(exc).__name__})"
    row.last_health_check_at, row.last_error, row.status = started, error, "active" if error is None else "degraded"
    await audit(db, "integration.tested", "integration", row.id, **p.actor, details={"ok": error is None})
    return envelope({"ok": error is None, "error": error, "latency_ms": round((utcnow() - started).total_seconds() * 1000), "status": row.status})  # fmt: skip


@router.post("/{integration_id}/sync")
async def sync_now(integration_id: uuid.UUID, p: Allow("integrations:write"), db: TenantDb, response: Response):
    await enforce(f"integration_sync:{p.org_id}", 6, 60, response)
    row = await load(db, integration_id)
    if row.kind != "cloud":
        raise ApiError(400, "NOT_SYNCABLE", "Only cloud connectors can be synced.")
    from app.modules.integrations.aws import sync

    return envelope({"findings": await sync(p.org_id, row.id)})


# --- alerts from other tools ----------------------------------------------------------------------------------------
class ExternalIn(Strict):
    source: str = Field(max_length=32)
    events: list[dict[str, Any]] = Field(min_length=1, max_length=500)


@router.get("/external-sources")
async def external_sources(_: Allow("integrations:read")):
    return envelope([{"source": k, "label": v[0]} for k, v in SOURCES.items()])


@router.post("/waf-edr-cloud/ingest", status_code=202)
async def ingest_external(body: ExternalIn, p: Allow("integrations:ingest"), response: Response):
    """Takes the records as the other tool writes them. Only the few fields in the adapter are read, and nothing else is kept."""
    if body.source not in SOURCES:
        raise invalid(f"Unknown source. Use one of: {', '.join(SOURCES)}.", field="source")
    await enforce(f"external:{p.org_id}", 500, 60, response)
    items = normalise(body.source, body.events)
    if found := find_violation(items):
        raise reject(found[1], found[0], "PII_PCI_DATA_PROHIBITED")
    now, correlation = utcnow().isoformat(), current_correlation_id()
    if items:
        await get_bus().publish(PAYMENTS, [{"org_id": str(p.org_id), "received_at": now, "correlation_id": correlation, "kind": "external", "source": body.source, "event": i} for i in items], str(p.org_id))  # fmt: skip
    return envelope({"accepted_count": len(body.events), "relevant_count": len(items), "status": "queued"})
