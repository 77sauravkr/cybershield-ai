"""Optional OpenSearch copy of events. PostgreSQL stays the source of truth; an outage only slows search down."""

import json
import logging
import uuid
from datetime import datetime
from typing import Any

import httpx

from app.core.config import get_settings
from app.core.redis import get_redis

log = logging.getLogger("cybershield.search")
PENDING = "search:pending"
MAPPING = {"properties": {"organization_id": {"type": "keyword"}, "actor_ref": {"type": "keyword", "fields": {"text": {"type": "text"}}}, "source_ip": {"type": "ip"}, "source_engine": {"type": "keyword"}, "event_type": {"type": "keyword"}, "severity": {"type": "keyword"}, "occurred_at": {"type": "date"}, "geo_country": {"type": "keyword"}, "normalized_attributes": {"type": "object", "enabled": False}, "text": {"type": "text"}}}  # fmt: skip


def _client() -> httpx.AsyncClient:
    s = get_settings()
    auth = (s.opensearch_username, s.opensearch_password) if s.opensearch_username else None
    return httpx.AsyncClient(base_url=s.opensearch_url, auth=auth, timeout=5)


def alias(org_id: Any) -> str:
    return f"events-org-{org_id}"


async def ensure_alias(client: httpx.AsyncClient, org_id: Any, index: str) -> None:
    """Every tenant searches through an alias that carries its own filter, as a second wall behind the query filter."""
    key = f"search:alias:{index}:{org_id}"
    if await get_redis().exists(key):
        return
    await client.put(f"/{index}", json={"mappings": MAPPING})  # answers 400 when it already exists
    action = {"add": {"index": index, "alias": alias(org_id), "filter": {"term": {"organization_id": str(org_id)}}}}
    (await client.post("/_aliases", json={"actions": [action]})).raise_for_status()
    await get_redis().set(key, "1", ex=86400)


async def queue_documents(org_id: uuid.UUID, items: list[dict[str, Any]]) -> None:
    if not items:
        return
    rows = [json.dumps({**i, "organization_id": str(org_id), "text": " ".join(str(i.get(k) or "") for k in ("actor_ref", "event_type", "source_ip", "geo_country")) + " " + str(i["normalized_attributes"].get("user_agent") or "")}, default=str) for i in items]  # fmt: skip
    await get_redis().rpush(PENDING, *rows)  # type: ignore[misc]
    await get_redis().ltrim(PENDING, -200_000, -1)  # type: ignore[misc]
    await flush()


async def flush(batch: int = 1000) -> int:
    rows = await get_redis().lpop(PENDING, batch)  # type: ignore[misc]
    if not rows:
        return 0
    try:
        async with _client() as client:
            lines = []
            for raw in rows:
                doc = json.loads(raw)
                index = f"events-{datetime.fromisoformat(str(doc['occurred_at'])):%Y.%m}"
                await ensure_alias(client, doc["organization_id"], index)
                lines += [json.dumps({"index": {"_index": index, "_id": doc["id"]}}), json.dumps(doc)]
            reply = await client.post("/_bulk", content="\n".join(lines) + "\n", headers={"Content-Type": "application/x-ndjson"})  # fmt: skip
            reply.raise_for_status()
        refused = [e for i in reply.json().get("items", []) if (e := i["index"].get("error"))] if reply.json().get("errors") else []
        if refused:  # OpenSearch answers 200 even then. These events are still in PostgreSQL
            log.warning("search_documents_refused", extra={"fields": {"count": len(refused), "reason": refused[0].get("type")}})
        return len(rows)
    except httpx.HTTPError as exc:
        await get_redis().lpush(PENDING, *reversed(rows))  # type: ignore[misc]
        log.warning("search_index_unavailable", extra={"fields": {"error": type(exc).__name__}})
        return 0


async def search_events(org_id: uuid.UUID, query: str, engines: list[str], severity: str | None, limit: int) -> list[dict[str, Any]] | None:  # fmt: skip
    """None means "ask PostgreSQL instead"."""
    must: list[dict[str, Any]] = [{"term": {"organization_id": str(org_id)}}, {"terms": {"source_engine": engines}}]
    if severity:
        order = ["info", "low", "medium", "high", "critical"]
        must.append({"terms": {"severity": order[order.index(severity) :]}})
    body = {"size": limit, "sort": [{"occurred_at": "desc"}], "query": {"bool": {"filter": must, "must": {"simple_query_string": {"query": query, "fields": ["text", "actor_ref.text"], "default_operator": "and"}}}}}  # fmt: skip
    try:
        async with _client() as client:
            reply = await client.post(f"/{alias(org_id)}/_search", json=body)
            reply.raise_for_status()
            return [{k: v for k, v in h["_source"].items() if k not in ("organization_id", "text")} for h in reply.json()["hits"]["hits"]]  # fmt: skip
    except httpx.HTTPError as exc:
        log.warning("search_unavailable", extra={"fields": {"error": type(exc).__name__}})
        return None
