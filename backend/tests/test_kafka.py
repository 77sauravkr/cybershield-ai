"""Runs only when KAFKA_BOOTSTRAP_SERVERS points at a broker (CI has one; it is optional on a laptop)."""

import asyncio
import os
import uuid

import pytest

from app.core.event_bus import KafkaEventBus

pytestmark = pytest.mark.skipif(not os.environ.get("KAFKA_BOOTSTRAP_SERVERS"), reason="no Kafka broker")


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
