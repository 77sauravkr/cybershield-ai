"""Finds web addresses that imitate a verified domain, and certificates for it from an issuer never seen before.

Sources are passive: the public certificate log (crt.sh) and plain DNS questions. We never open a page of the other site.
The certificate log learns which name was looked up; monitoring can be switched off for each domain."""

import asyncio
import json
import logging
import re
import unicodedata
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

import httpcore
import httpx
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from app.core.context import utcnow
from app.core.redis import get_redis
from app.core.ssrf_guard import GuardedClient, SsrfBlocked, read_capped
from app.db.models import Domain, LookalikeDomain
from app.db.session import db_session
from app.modules.intelligence_hub.alerts import after_alerts, raise_alert

log = logging.getLogger("cybershield.lookalikes")
CT_LOG = "https://crt.sh/"
MAX_BYTES, MAX_NAMES = 8_000_000, 5000
TWO_PART = {"co.in", "net.in", "org.in", "gov.in", "bank.in", "fin.in", "ac.in", "co.uk", "org.uk", "com.au", "com.sg", "com.my", "co.jp", "com.br", "co.za", "com.hk"}  # fmt: skip
BAIT = ("login", "signin", "secure", "verify", "kyc", "netbanking", "support", "update", "reward", "refund", "helpdesk", "customercare", "otp", "unblock", "pay")  # fmt: skip
ENDINGS = ("com", "in", "co.in", "net", "org", "info", "online", "xyz", "app", "site")
# Letters that look alike in most fonts, including a few from other alphabets.
SAME = str.maketrans({"0": "o", "1": "l", "i": "l", "|": "l", "3": "e", "4": "a", "5": "s", "8": "b", "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "l", "ѕ": "s", "ο": "o", "α": "a", "ν": "v"})  # fmt: skip


def split(domain: str) -> tuple[str, str, str]:
    """(everything before, the name itself, the ending): `www.my-bank.co.in` gives `www`, `my-bank`, `co.in`."""
    parts = domain.lower().strip(".").split(".")
    n = 2 if ".".join(parts[-2:]) in TWO_PART and len(parts) > 2 else 1
    return ".".join(parts[: -n - 1]), parts[-n - 1] if len(parts) > n else "", ".".join(parts[-n:])


def readable(domain: str) -> str:
    try:
        return domain.encode("ascii").decode("idna")
    except (UnicodeError, ValueError):
        return domain


def skeleton(name: str) -> str:
    plain = "".join(c for c in unicodedata.normalize("NFKD", readable(name).lower()) if not unicodedata.combining(c))
    return plain.translate(SAME).replace("rn", "m").replace("vv", "w").replace("-", "")


def distance(a: str, b: str) -> int:
    """Edits between two names; swapping two neighbours counts as one."""
    rows = [list(range(len(b) + 1))]
    for i, x in enumerate(a, 1):
        row = [i]
        for j, y in enumerate(b, 1):
            row.append(min(rows[-1][j] + 1, row[-1] + 1, rows[-1][j - 1] + (x != y)))
            if i > 1 and j > 1 and x == b[j - 2] and a[i - 2] == y:
                row[j] = min(row[j], rows[-2][j - 2] + 1)
        rows.append(row)
    return rows[-1][-1]


def judge(ours: str, other: str) -> tuple[int, str] | None:
    _, name, ending = split(ours)
    before, label, other_ending = split(other)
    if not label or (label, other_ending) == (name, ending):
        return None
    if f".{ours}." in f".{other}.":
        return 92, "Starts with your full address and ends somewhere else"
    if label == name:
        return 78, "Your name under another ending"
    shown = readable(label)
    if skeleton(label) == skeleton(name):
        return 90, f"Looks like your name ({shown})"
    bait = next((w for w in BAIT if w in label.replace(name, "")), None) if name in label else None
    if len(name) >= 5 and name in label:
        return (86, f"Your name together with '{bait}'") if bait else (66, "Contains your name")
    if len(name) >= 5 and name in before.split("."):
        return 70, "Uses your name in front of another address"
    d = distance(label, name)
    if d == 1 and len(name) >= 5 or d == 2 and len(name) >= 9:
        return (84, "One letter away from your name") if d == 1 else (64, "Two letters away from your name")
    return None


def variants(domain: str, limit: int = 150) -> list[str]:
    """Names a forger would buy first."""
    _, name, ending = split(domain)
    out: dict[str, None] = {}
    for i in range(len(name)):
        out[name[:i] + name[i + 1 :]] = None
        out[name[:i] + name[i] * 2 + name[i + 1 :]] = None
        if i:
            out[name[: i - 1] + name[i] + name[i - 1] + name[i + 1 :]] = None
    for a, b in (("o", "0"), ("l", "1"), ("i", "1"), ("m", "rn"), ("w", "vv"), ("e", "3"), ("s", "5"), ("a", "4")):
        out[name.replace(a, b)] = None
    names = [n for n in out if n and n != name and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", n)]
    first = [f"{name}.{e}" for e in ENDINGS if e != ending] + [f"{name}-{w}.{ending}" for w in BAIT[:8]]
    return [*first, *(f"{n}.{ending}" for n in names)][:limit]


async def certificates(query: str) -> list[dict[str, Any]]:
    async with GuardedClient(timeout=30) as client, client.stream("GET", f"{CT_LOG}?q={quote(query)}&output=json&exclude=expired") as reply:
        reply.raise_for_status()
        raw = await read_capped(reply, MAX_BYTES)
    if len(raw) >= MAX_BYTES:
        raise ValueError("too many certificates for this name")
    return json.loads(raw) if raw.strip() else []


async def exists(name: str) -> bool:
    try:
        return bool(await asyncio.wait_for(asyncio.get_running_loop().getaddrinfo(name, 443), 3))
    except (OSError, UnicodeError, TimeoutError):
        return False


def issuer(row: dict[str, Any]) -> str:
    found = re.search(r"O=\"?([^,\"]+)", str(row.get("issuer_name", "")))
    return (found[1] if found else str(row.get("issuer_name", "unknown")))[:255]


def _when(row: dict[str, Any]) -> datetime | None:
    try:
        return datetime.fromisoformat(str(row["not_before"])).replace(tzinfo=UTC)
    except (KeyError, ValueError):
        return None


def _names(row: dict[str, Any]) -> set[str]:
    return {n.strip().lower().removeprefix("*.") for n in str(row.get("name_value", "")).split("\n") if "." in n and "@" not in n}


async def check_domain(org: uuid.UUID, domain_id: uuid.UUID) -> dict[str, Any]:
    async with db_session(org_id=org) as db:
        domain = await db.get(Domain, domain_id)
        own = {d for d in (await db.execute(select(Domain.domain_name).where(Domain.verification_status == "verified"))).scalars()}
    ours, started = domain.domain_name, utcnow()
    _, name, _ = split(ours)
    error, seen = None, {}
    issuers: set[str] = set()
    try:
        for row in await certificates(f"%{name}%" if len(name) >= 5 else ours):
            for other in _names(row):
                if other == ours or other.endswith(f".{ours}"):
                    issuers.add(issuer(row))
                elif len(seen) < MAX_NAMES:
                    seen.setdefault(other, (issuer(row), _when(row)))
    except (SsrfBlocked, httpx.HTTPError, httpcore.NetworkError, httpcore.TimeoutException, OSError, ValueError) as exc:
        error = f"The certificate log did not answer ({type(exc).__name__})"
        log.warning("certificate_log_failed", extra={"fields": {"error": type(exc).__name__}})
    gate = asyncio.Semaphore(20)

    async def ask(candidate: str) -> str | None:
        async with gate:
            return candidate if await exists(candidate) else None

    for found in await asyncio.gather(*(ask(v) for v in variants(ours))):
        if found:
            seen.setdefault(found, (None, None))

    raised, new = [], 0
    async with db_session(org_id=org) as db:
        domain = await db.get(Domain, domain_id, with_for_update=True)
        for other, (by, since) in seen.items():
            parts = split(other)
            base = f"{parts[1]}.{parts[2]}"
            if any(base == d or base == ".".join(split(d)[1:]) for d in own) or not (verdict := judge(ours, other)):
                continue
            score, reason = verdict
            row = insert(LookalikeDomain).values(organization_id=org, source_domain_id=domain_id, lookalike_domain=other[:253], reason=reason, score=score, issuer_ca=by, certificate_from=since, detected_at=started)  # fmt: skip
            if (await db.execute(row.on_conflict_do_nothing(constraint="uq_lookalike").returning(LookalikeDomain.id))).first() is None:
                continue
            new += 1
            if score >= 78:
                text = f"{reason}. {'A certificate was issued by ' + by if by else 'The address is in use'}. Check it from a safe machine and ask the registrar to take it down if it copies your site."  # fmt: skip
                raised.append(await raise_alert(db, org, engine="leakwatch", rule="LW_LOOKALIKE_DOMAIN", target=other, title=f"Possible imitation of {ours}: {other}", description=text, score=score - 8, confidence=0.7, explanation={"rule_hits": [{"code": "LW_LOOKALIKE_DOMAIN", "score": score, "reason": reason}], "domain": ours}, at=started, asset_id=domain.asset_id, window=86400))  # fmt: skip
        fresh = issuers - set(domain.known_issuers)
        if domain.known_issuers and fresh:  # the first look only learns who normally issues
            who = ", ".join(sorted(fresh))
            raised.append(await raise_alert(db, org, engine="leakwatch", rule="LW_NEW_CERT_ISSUER", target=ours, title=f"New certificate issuer for {ours}", description=f"{who} issued a certificate for your domain for the first time. If nobody in your team asked for it, somebody else may control part of the domain.", score=68, confidence=0.6, explanation={"rule_hits": [{"code": "LW_NEW_CERT_ISSUER", "score": 68, "reason": f"First certificate from {who}"}], "domain": ours}, at=started, asset_id=domain.asset_id, window=86400))  # fmt: skip
        domain.known_issuers = sorted(set(domain.known_issuers) | issuers)
        if error is None:
            domain.certificates_checked_at = started
    await after_alerts(org, [r for r in raised if r])
    return {"new": new, "looked_at": len(seen), "error": error}


async def run_lookalikes(org_id: str, domain_id: str) -> None:
    await check_domain(uuid.UUID(org_id), uuid.UUID(domain_id))


async def sweep(org: uuid.UUID) -> None:
    """Once a day for each verified and monitored domain."""
    from app.workers.dispatch import enqueue

    async with db_session(org_id=org) as db:
        rows = (await db.execute(select(Domain).where(Domain.verification_status == "verified", Domain.monitoring_enabled, Domain.is_synthetic.is_(False)))).scalars().all()  # fmt: skip
    for d in rows:
        if d.certificates_checked_at and d.certificates_checked_at > utcnow() - timedelta(hours=23):
            continue
        if await get_redis().set(f"lookalike_sweep:{d.id}", "1", nx=True, ex=6 * 3600):  # the log is a free public service: be gentle
            await enqueue("run_lookalikes", org_id=str(org), domain_id=str(d.id))
