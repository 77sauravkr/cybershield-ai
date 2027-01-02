"""Learns from a gateway's own traffic records which APIs really exist, and notices someone walking through other people's ids.

We keep the shape of a path and never the ids in it, the query string or the body."""

import re
import uuid
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.redis import get_redis
from app.core.security import sha256_hex
from app.db.models import ApiEndpoint, Asset, DiscoveredShadowApi, Domain
from app.db.session import db_session
from app.modules.intelligence_hub.alerts import after_alerts, raise_alert

WINDOW = 300
MANY_IDS, REFUSED_IDS, REFUSED_SHARE = 50, 25, 0.3
_ID = re.compile(r"^(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}|[0-9a-fA-F]{16,}|(?=[^/]*\d)[A-Za-z0-9_~.-]{12,}|\{[^}]+\}|:[A-Za-z_]\w*)$")
_VERSION = re.compile(r"^v\d+(\.\d+)?$")
SENSITIVE = re.compile(r"/(admin|internal|debug|actuator|export|backup|swagger|graphql|config|test)(/|$)", re.I)


def shape(path: str) -> tuple[str, list[str]]:
    """`/v1/accounts/88123/cards` becomes `/v1/accounts/{id}/cards`, plus the ids that were taken out."""
    ids, parts = [], []
    for part in path.split("?")[0].split("#")[0].split("/"):
        if part and _ID.match(part) and not _VERSION.match(part):
            ids.append(part)
            part = "{id}"
        parts.append(part)
    return ("/".join(parts) or "/")[:512], ids


def known_shape(base_url: str, pattern: str) -> tuple[str, str]:
    parts = urlsplit(base_url)
    return (parts.hostname or "").lower(), shape(parts.path.rstrip("/") + pattern)[0]


async def _walker(org: uuid.UUID, e: dict[str, Any], where: str) -> tuple[int, int] | None:
    """Counts different ids one caller asked for in five minutes. Only hashes are kept, and only that long."""
    who = e.get("actor_ref") or e.get("source_ip")
    if not who or not e.get("ids"):
        return None
    key = f"ag:walk:{org}:{sha256_hex(f'{who}|{where}')[:32]}"
    async with get_redis().pipeline(transaction=False) as p:
        p.sadd(key, e["ids"])
        p.expire(key, WINDOW, nx=True)
        p.scard(key)
        p.hincrby(f"{key}:c", "refused" if e["status"] in (401, 403, 404) else "ok", 1)
        p.expire(f"{key}:c", WINDOW, nx=True)
        p.hmget(f"{key}:c", "refused", "ok")
        _, _, distinct, _, _, (refused, ok) = await p.execute()
    bad, total = int(refused or 0), int(refused or 0) + int(ok or 0)
    if distinct >= MANY_IDS or distinct >= REFUSED_IDS and bad / total >= REFUSED_SHARE:
        return distinct, bad
    return None


async def _inventory(db: AsyncSession) -> tuple[dict[tuple[str, str], ApiEndpoint], dict[str, uuid.UUID]]:
    known = {}
    for e in (await db.execute(select(ApiEndpoint))).scalars():
        host, path = known_shape(e.base_url, e.path_pattern)
        known[e.method, path] = known[e.method, f"{host}{path}"] = e
    hosts = {d.domain_name: d.asset_id for d in (await db.execute(select(Domain))).scalars()}
    return known, hosts


async def process_runtime(org_id: uuid.UUID, bodies: list[dict[str, Any]]) -> int:
    raised = []
    demo = any(b.get("synthetic") for b in bodies)  # a demo workspace fills itself through the same path
    async with db_session(org_id=org_id) as db:
        known, hosts = await _inventory(db)
        names = {b["event"]["asset_name"] for b in bodies if b["event"].get("asset_name")}
        assets = dict((await db.execute(select(Asset.name, Asset.id).where(Asset.name.in_(names), Asset.archived_at.is_(None)))).tuples().all()) if names else {}  # fmt: skip
        shadows: dict[tuple[str, str, str], dict[str, Any]] = {}
        for body in bodies:
            e = body["event"]
            at, host = min(datetime.fromisoformat(e["occurred_at"]), datetime.fromisoformat(body["received_at"])), (e.get("host") or "").lower()
            path = shape(e["path"])[0]  # already without ids; harmless to repeat
            endpoint = known.get((e["method"], f"{host}{path}")) or (known.get((e["method"], path)) if not host else None)
            asset = assets.get(e.get("asset_name") or "") or (endpoint.asset_id if endpoint else None) or next((a for d, a in hosts.items() if host == d or host.endswith(f".{d}")), None)  # fmt: skip
            walker = await _walker(org_id, e, f"{host}{path}")
            # An answer of 404 or 405 says that nothing is there, so it is no API that somebody forgot to write down.
            if endpoint is None and e["status"] not in (404, 405, 501):
                s = shadows.setdefault((host, e["method"], path), {"first": at, "last": at, "hits": 0, "codes": set(), "bola": 0, "asset": asset})
                s["first"], s["last"], s["hits"] = min(s["first"], at), max(s["last"], at), s["hits"] + 1
                s["codes"].add(e["status"])
                s["bola"] += bool(walker)
            if walker:
                who = e.get("actor_ref") or e.get("source_ip")
                reason = f"{who} asked for {walker[0]} different records in 5 minutes, {walker[1]} of them refused"
                raised.append(await raise_alert(db, org_id, engine="api_guardian", rule="AG_RUNTIME_BOLA", target=f"{who}|{e['method']} {path}", title=f"Somebody is walking through ids on {e['method']} {path}", description=f"{reason}. Check that the API compares the owner of each record with the caller.", score=88 if walker[1] < walker[0] * REFUSED_SHARE else 80, confidence=0.8, explanation={"rule_hits": [{"code": "AG_RUNTIME_BOLA", "score": 85, "reason": reason}], "actor_ref": e.get("actor_ref"), "source_ip": e.get("source_ip")}, at=at, asset_id=asset, occurrences=walker[0], synthetic=demo))  # fmt: skip
        d = DiscoveredShadowApi
        for (host, method, path), s in shadows.items():
            row = insert(d).values(organization_id=org_id, host=host, method=method, normalized_path=path, sample_status_codes=sorted(s["codes"])[:10], hit_count=s["hits"], bola_suspect_count=s["bola"], first_seen_at=s["first"], last_seen_at=s["last"])  # fmt: skip
            stored = (await db.execute(row.on_conflict_do_update(constraint="uq_shadow_api", set_={"hit_count": d.hit_count + row.excluded.hit_count, "bola_suspect_count": d.bola_suspect_count + row.excluded.bola_suspect_count, "last_seen_at": func.greatest(d.last_seen_at, row.excluded.last_seen_at), "sample_status_codes": row.excluded.sample_status_codes}).returning(d.id, d.status, d.hit_count))).one()  # fmt: skip
            works = any(c < 400 for c in s["codes"])
            if stored.status == "retired" and works:
                await db.execute(d.__table__.update().where(d.id == stored.id).values(kind="retired"))
                raised.append(await _shadow_alert(db, org_id, "AG_ZOMBIE_API", 74, f"A retired API still answers: {method} {host}{path}", "It was marked as retired, yet calls to it still succeed. Switch it off at the gateway.", s, f"{method} {host}{path}", demo))  # fmt: skip
            elif stored.status == "new" and stored.hit_count == s["hits"]:  # seen for the first time
                score = 70 if SENSITIVE.search(path) and works else 48
                raised.append(await _shadow_alert(db, org_id, "AG_SHADOW_API", score, f"API that is not in your inventory: {method} {host}{path}", "Traffic reaches an API that nobody has documented. Add it to the inventory so that it gets checked, or switch it off.", s, f"{method} {host}{path}", demo))  # fmt: skip
    await after_alerts(org_id, [r for r in raised if r])
    return len(bodies)


async def _shadow_alert(db: AsyncSession, org: uuid.UUID, rule: str, score: float, title: str, text: str, s: dict[str, Any], target: str, demo: bool) -> Any:
    return await raise_alert(db, org, engine="api_guardian", rule=rule, target=target, title=title, description=text, score=score, confidence=0.75, explanation={"rule_hits": [{"code": rule, "score": score, "reason": title}], "status_codes": sorted(s["codes"])}, at=s["last"], asset_id=s["asset"], window=86400, synthetic=demo)  # fmt: skip
