"""Domain registration and ownership proof."""

import asyncio
import re
import secrets
import uuid
from typing import Any

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpcore
import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import audit
from app.core.context import utcnow
from app.core.deps import Principal
from app.core.exceptions import ApiError, not_found
from app.core.ssrf_guard import GuardedClient, SsrfBlocked, is_public_ip, read_capped
from app.db.models import Asset, Domain

PUBLIC_EMAIL = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com", "yahoo.in", "yahoo.co.in",
    "ymail.com", "icloud.com", "me.com", "mac.com", "aol.com", "proton.me", "protonmail.com", "zoho.com", "zohomail.in",
    "rediffmail.com", "gmx.com", "gmx.net", "mail.com", "yandex.com", "yandex.ru", "qq.com", "163.com", "tutanota.com", "fastmail.com",
}  # fmt: skip
INTERNAL = ("local", "localhost", "internal", "intranet", "lan", "home", "corp", "private", "test", "example", "invalid", "onion", "arpa")  # fmt: skip
SHARED_SUFFIXES = {
    "com", "in", "co.in", "org.in", "net.in", "bank.in", "co.uk", "com.au", "github.io", "vercel.app", "netlify.app", "herokuapp.com",
    "azurewebsites.net", "cloudfront.net", "amazonaws.com", "web.app", "firebaseapp.com", "pages.dev", "workers.dev", "onrender.com",
}  # fmt: skip
FQDN = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])$")
WELL_KNOWN = "/.well-known/cybershield-verify.txt"


def clean_domain(raw: str) -> str:
    try:
        name = raw.strip().rstrip(".").lower().encode("idna").decode()
    except UnicodeError:
        name = ""
    if not FQDN.fullmatch(name):
        raise ApiError(422, "INVALID_DOMAIN", "Enter a full domain name, such as example-bank.in.", [{"field": "domain_name", "issue": "format"}])  # fmt: skip
    if name in PUBLIC_EMAIL:
        raise ApiError(422, "PUBLIC_EMAIL_DOMAIN_BLOCKED", "Public email domains cannot be monitored. Use your own company domain.")  # fmt: skip
    if name.rsplit(".", 1)[-1] in INTERNAL or name in SHARED_SUFFIXES:
        raise ApiError(422, "INTERNAL_DOMAIN_BLOCKED", "This domain cannot be owned by one organisation.")
    return name


def domain_view(d: Domain, exposures: int = 0) -> dict[str, Any]:
    return {
        "domain_id": str(d.id), "asset_id": str(d.asset_id), "domain_name": d.domain_name, "verification_status": d.verification_status,
        "verification_method": d.verification_method, "txt_record_host": f"_cybershield-verification.{d.domain_name}",
        "txt_record_value": f"cybershield-verify={d.verification_token}", "http_url": f"https://{d.domain_name}{WELL_KNOWN}",
        "verified_at": d.verified_at, "monitoring_enabled": d.monitoring_enabled, "scan_frequency_hours": d.scan_frequency_hours,
        "last_checked_at": d.last_checked_at, "last_check_error": d.last_check_error, "open_exposures": exposures, "is_synthetic": d.is_synthetic,
    }  # fmt: skip


async def register(db: AsyncSession, p: Principal, name: str, method: str, frequency: int) -> Domain:
    name = clean_domain(name)
    if (await db.execute(select(Domain.id).where(Domain.domain_name == name))).first():
        raise ApiError(409, "DOMAIN_ALREADY_REGISTERED", "This domain is already in your list.")
    asset = (await db.execute(select(Asset).where(Asset.name == name, Asset.asset_type == "domain", Asset.archived_at.is_(None)).limit(1))).scalar_one_or_none()  # fmt: skip
    if asset is None:
        asset = Asset(id=uuid.uuid4(), organization_id=p.org_id, name=name, asset_type="domain", criticality="high", exposure="internet_facing")  # fmt: skip
        db.add(asset)
        await db.flush()
    domain = Domain(id=uuid.uuid4(), organization_id=p.org_id, asset_id=asset.id, domain_name=name, verification_method=method, verification_token=secrets.token_hex(20), scan_frequency_hours=frequency)  # fmt: skip
    db.add(domain)
    await db.flush()
    await audit(db, "leakwatch.domain.registered", "domain", domain.id, **p.actor, details={"domain_name": name, "method": method})  # fmt: skip
    return domain


async def txt_values(domain: str) -> set[str]:
    """Ask the zone's own name servers, so a poisoned or stale cache cannot prove ownership."""
    found: set[str] = set()
    default = dns.asyncresolver.Resolver()
    default.lifetime = 5
    servers: list[str] = []
    try:
        zone = await dns.asyncresolver.zone_for_name(domain, resolver=default)
        for ns in list(await default.resolve(zone, "NS"))[:4]:
            servers += [a.address for a in await default.resolve(ns.target, "A") if is_public_ip(a.address)]
    except (dns.exception.DNSException, OSError):
        servers = []
    resolver = default
    if servers:
        resolver = dns.asyncresolver.Resolver(configure=False)
        resolver.nameservers, resolver.lifetime = servers[:4], 5
    for host in (f"_cybershield-verification.{domain}", domain):
        try:
            for answer in await resolver.resolve(host, "TXT"):
                found.add(b"".join(answer.strings).decode(errors="replace").strip())
        except (dns.exception.DNSException, OSError):
            continue
    return found


async def http_token(domain: str) -> str:
    async with GuardedClient(timeout=5) as client, client.stream("GET", f"https://{domain}{WELL_KNOWN}") as reply:
        return (await read_capped(reply, 1024)).decode(errors="replace").strip() if reply.status_code == 200 else ""


async def verify(db: AsyncSession, p: Principal, domain_id: uuid.UUID, method: str | None) -> Domain:
    domain = await db.get(Domain, domain_id)
    if domain is None:
        raise not_found("Domain")
    if domain.verification_status == "verified":
        return domain
    method = method or domain.verification_method
    expected = f"cybershield-verify={domain.verification_token}"
    message = "We could not find the record yet. DNS changes can take a few minutes, so check again in 60 seconds."
    try:
        async with asyncio.timeout(12):
            if method == "dns_txt":
                proven = expected in await txt_values(domain.domain_name)
            else:
                message = f"The file at {WELL_KNOWN} was not found or does not hold the expected text."
                proven = await http_token(domain.domain_name) in (expected, domain.verification_token)
    except (SsrfBlocked, httpx.HTTPError, httpcore.NetworkError, httpcore.TimeoutException, TimeoutError, OSError):
        proven = False
    domain.last_checked_at, domain.verification_method = utcnow(), method
    if not proven:
        domain.last_check_error = message
        await db.commit()
        raise ApiError(400, "DNS_CHALLENGE_MISMATCH" if method == "dns_txt" else "HTTP_CHALLENGE_MISMATCH", message)
    domain.verification_status, domain.verified_at, domain.last_check_error = "verified", utcnow(), None
    await audit(db, "leakwatch.domain.verified", "domain", domain.id, **p.actor, details={"domain_name": domain.domain_name, "method": method})  # fmt: skip
    return domain


async def verified_parent(db: AsyncSession, host: str) -> Domain | None:
    """The verified domain that covers `host` (itself or a parent). Demo domains never authorise real traffic."""
    host = host.rstrip(".").lower()
    labels = host.split(".")
    names = [".".join(labels[i:]) for i in range(len(labels) - 1)] or [host]
    rows = (await db.execute(select(Domain).where(Domain.domain_name.in_(names), Domain.verification_status == "verified", Domain.is_synthetic.is_(False)))).scalars().all()  # fmt: skip
    return max(rows, key=lambda d: len(d.domain_name), default=None)


async def require_verified(db: AsyncSession, host: str) -> Domain:
    if domain := await verified_parent(db, host):
        return domain
    raise ApiError(403, "DOMAIN_NOT_VERIFIED", "Active scanning requires verified domain ownership.", [{"field": "base_url", "issue": f"Host {host} is not verified"}])  # fmt: skip


