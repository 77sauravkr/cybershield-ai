"""Breach metadata providers. Only whitelisted metadata survives this boundary; secrets are dropped, never stored."""

import abc
from dataclasses import dataclass
from datetime import date, timedelta
from typing import Any

import httpx

from app.core.config import get_settings
from app.core.context import utcnow
from app.core.privacy_filter import strip_secrets

ALLOWED = {"identifier", "breach_name", "breach_date", "data_classes"}


class FeedError(Exception):
    def __init__(self, message: str, retry_after: int | None = None):
        super().__init__(message)
        self.retry_after = retry_after


@dataclass(frozen=True)
class SanitizedExposure:
    identifier: str
    breach_name: str
    breach_date: date | None
    data_classes: tuple[str, ...]
    provider: str
    synthetic: bool = False


def sanitize(raw: dict[str, Any], provider: str, synthetic: bool = False) -> SanitizedExposure:
    clean = strip_secrets(raw, ALLOWED)
    given = clean.get("breach_date")
    return SanitizedExposure(
        identifier=str(clean["identifier"]).lower()[:255], breach_name=str(clean["breach_name"])[:160],
        breach_date=date.fromisoformat(given) if given else None,
        data_classes=tuple(sorted({str(c).strip().lower().replace(" ", "_")[:60] for c in clean.get("data_classes", [])})),
        provider=provider, synthetic=synthetic,
    )  # fmt: skip


class BreachFeedAdapter(abc.ABC):
    name = ""

    @abc.abstractmethod
    async def fetch_domain_exposures(self, domain: str, since: date | None = None) -> list[SanitizedExposure]: ...


class HibpAdapter(BreachFeedAdapter):
    """Have I Been Pwned v3 domain search. Needs a paid key, and the domain must be verified with HIBP too."""

    name = "hibp_domain_search"
    base = "https://haveibeenpwned.com/api/v3"

    def __init__(self, api_key: str):
        self.headers = {"hibp-api-key": api_key, "user-agent": "cybershield-leakwatch"}

    async def _get(self, client: httpx.AsyncClient, path: str) -> Any:
        try:
            reply = await client.get(f"{self.base}{path}", headers=self.headers)
        except httpx.HTTPError as exc:
            raise FeedError("The breach feed could not be reached.") from exc
        if reply.status_code == 404:
            return None
        if reply.status_code == 429:
            wait = reply.headers.get("retry-after", "60")
            raise FeedError("The breach feed asked us to slow down.", int(wait) if wait.isdigit() else 60)
        if reply.status_code in (401, 403):
            raise FeedError("The breach feed rejected our key or this domain.")
        if reply.status_code >= 400:
            raise FeedError(f"The breach feed answered with HTTP {reply.status_code}.")
        return reply.json()

    async def fetch_domain_exposures(self, domain: str, since: date | None = None) -> list[SanitizedExposure]:
        async with httpx.AsyncClient(timeout=15) as client:
            found = await self._get(client, f"/breacheddomain/{domain}") or {}
            if not found:
                return []
            catalogue = {b["Name"]: b for b in await self._get(client, "/breaches") or []}
        out = []
        for alias, names in found.items():
            for name in names:
                meta = catalogue.get(name, {})
                item = sanitize({"identifier": f"{alias}@{domain}", "breach_name": name, "breach_date": meta.get("BreachDate"), "data_classes": meta.get("DataClasses", ["email_addresses"])}, self.name)  # fmt: skip
                if since is None or item.breach_date is None or item.breach_date >= since:
                    out.append(item)
        return out


class SandboxAdapter(BreachFeedAdapter):
    """Invented records for demo workspaces. Everything it returns is marked synthetic."""

    name = "synthetic_sandbox_feed"

    async def fetch_domain_exposures(self, domain: str, since: date | None = None) -> list[SanitizedExposure]:
        today = utcnow().date()
        rows = [
            ("devops-lead", "ThirdPartyVendor_2025_Leak", 40, ["email", "job_title"]),
            ("finance.ops", "PayrollPortal_Demo_Leak", 25, ["email", "passwords"]),
            ("it-admin", "ForumDump_Demo", 400, ["email", "username"]),
            ("support", "NewsletterTool_Demo_Leak", 700, ["email", "phone_partial"]),
        ]
        return [
            sanitize({"identifier": f"{who}@{domain}", "breach_name": name, "breach_date": (today - timedelta(days=age)).isoformat(), "data_classes": classes}, self.name, True)
            for who, name, age, classes in rows
        ]  # fmt: skip


def get_adapter(synthetic: bool, tenant_key: str | None = None) -> BreachFeedAdapter | None:
    if synthetic:
        return SandboxAdapter()
    key = tenant_key or get_settings().hibp_api_key
    return HibpAdapter(key) if key else None
