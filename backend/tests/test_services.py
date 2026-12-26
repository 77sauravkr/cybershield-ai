"""The two optional services, for real. Each test runs only when its address is given: CI starts both; on a laptop see docs/testing.md."""

import asyncio
import os
import time
import uuid
from datetime import UTC, datetime

import httpx
import pytest

from app.core.config import get_settings
from app.core.event_bus import KafkaEventBus
from app.core.redis import get_redis

kafka = pytest.mark.skipif(not os.environ.get("KAFKA_BOOTSTRAP_SERVERS"), reason="no Kafka broker")
opensearch = pytest.mark.skipif(not os.environ.get("OPENSEARCH_TEST_URL"), reason="no OpenSearch")


@kafka
async def test_uncommitted_events_come_back_and_order_holds():
    topic, first = f"test:{uuid.uuid4().hex[:8]}", KafkaEventBus()
    await first.publish(topic, [{"n": n} for n in range(50)], key="org-1")

    async def drain(bus, want):
        got = []
        for _ in range(40):
            got += await bus.consume(topic, "workers", "c1", 500, 500)
            if len(got) >= want:
                break
        return got

    seen = await drain(first, 50)
    assert [m.body["n"] for m in seen] == list(range(50))
    assert await first.lag(topic, "workers") == 50
    await first.ack(topic, "workers", seen[:20])
    await first.close()  # the worker dies with 30 events unacknowledged
    second = KafkaEventBus()
    again = await drain(second, 30)
    assert [m.body["n"] for m in again] == list(range(20, 50))
    await second.ack(topic, "workers", again)
    assert await second.lag(topic, "workers") == 0
    await second.close()
    await asyncio.sleep(0)


@kafka
async def test_kafka_carries_more_than_5000_events_a_second():
    """NFR-SCAL: the bus itself, with sign-in sized events from 50 tenants. The detection workers scale out beside it."""
    topic, bus, total = f"test:{uuid.uuid4().hex[:8]}", KafkaEventBus(), 30_000
    bodies = [{"n": n, "actor_ref": f"user-{n % 997}", "source_ip": "203.0.113.9", "user_agent": "Mozilla/5.0 (Windows NT 10.0)", "attributes": {"device": "a" * 64}} for n in range(200)]  # fmt: skip
    started = time.perf_counter()
    await asyncio.gather(*[bus.publish(topic, bodies, key=f"org-{i % 50}") for i in range(total // 200)])
    published = time.perf_counter() - started
    got, started = 0, time.perf_counter()
    while got < total and time.perf_counter() - started < 30:
        batch = await bus.consume(topic, "load", "c1", 2000, 500)
        got += len(batch)
        await bus.ack(topic, "load", batch)
    consumed = time.perf_counter() - started
    await bus.close()
    print(f"published {total / published:.0f}/s, consumed {got / consumed:.0f}/s")
    assert got == total
    assert min(total / published, got / consumed) > 5000


@opensearch
async def test_opensearch_finds_only_the_tenants_own_events(monkeypatch, caplog):
    from app.workers import search_index

    monkeypatch.setattr(get_settings(), "opensearch_url", os.environ["OPENSEARCH_TEST_URL"])
    ours, theirs, tag = uuid.uuid4(), uuid.uuid4(), uuid.uuid4().hex[:10]
    item = lambda **k: {"id": str(uuid.uuid4()), "occurred_at": datetime.now(UTC).isoformat(), "actor_ref": f"asha-{tag}", "source_ip": "203.0.113.9", "source_engine": "bankshield", "event_type": "login_failed", "severity": "low", "geo_country": "IN", "normalized_attributes": {"user_agent": "Firefox"}} | k  # noqa: E731  # fmt: skip
    await get_redis().delete(search_index.PENDING)
    await search_index.queue_documents(ours, [item(), item(severity="critical"), item(source_engine="fraudsense")])
    await search_index.queue_documents(theirs, [item()])
    async with httpx.AsyncClient(base_url=os.environ["OPENSEARCH_TEST_URL"]) as client:
        await client.post("/events-*/_refresh")
        # The alias is a second wall: even a search without any tenant filter sees one tenant only.
        raw = (await client.post(f"/{search_index.alias(ours)}/_search", json={"size": 100})).json()["hits"]["hits"]
    assert {h["_source"]["organization_id"] for h in raw} == {str(ours)} and len(raw) == 3
    assert len(await search_index.search_events(ours, tag, ["bankshield"], None, 10)) == 2
    assert [e["severity"] for e in await search_index.search_events(ours, f"{tag} firefox", ["bankshield"], "high", 10)] == ["critical"]  # fmt: skip
    assert len(await search_index.search_events(theirs, tag, ["bankshield", "fraudsense"], None, 10)) == 1
    assert await get_redis().llen(search_index.PENDING) == 0
    await search_index.queue_documents(ours, [item(source_ip="not-an-address"), item(event_type="fine")])
    assert "search_documents_refused" in caplog.text  # one bad document is reported and does not hold back the rest
    assert await get_redis().llen(search_index.PENDING) == 0
