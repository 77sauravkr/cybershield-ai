"""Event bus. Producers and consumers see one interface; Redis Streams is the default and Kafka is a drop-in swap."""

import abc
import json
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from redis.exceptions import ResponseError

from app.core.config import get_settings
from app.core.redis import get_redis

EVENTS, TRANSACTIONS, DLQ = "stream:events:ingest", "stream:tx:ingest", "stream:events:dlq"
PAYMENTS = "stream:payments:ingest"  # payment decisions, corporate approval steps and vendor signals


@dataclass
class Message:
    id: Any
    body: dict[str, Any]
    deliveries: int = 1


class EventBus(abc.ABC):
    @abc.abstractmethod
    async def publish(self, stream: str, bodies: list[dict[str, Any]], key: str) -> None:
        """Durably append messages. `key` (the organisation id) keeps one tenant's events in order on Kafka."""

    @abc.abstractmethod
    async def consume(self, stream: str, group: str, consumer: str, count: int, block_ms: int) -> list[Message]: ...

    @abc.abstractmethod
    async def ack(self, stream: str, group: str, messages: list[Message]) -> None: ...

    @abc.abstractmethod
    async def lag(self, stream: str, group: str) -> int: ...

    async def close(self) -> None:  # noqa: B027 - optional hook
        pass


class RedisStreamsBus(EventBus):
    def __init__(self) -> None:
        self._groups: set[tuple[str, str]] = set()

    async def _ensure(self, stream: str, group: str) -> None:
        if (stream, group) in self._groups:
            return
        try:
            await get_redis().xgroup_create(stream, group, id="0", mkstream=True)
        except ResponseError as exc:
            if "BUSYGROUP" not in str(exc):
                raise
        self._groups.add((stream, group))

    async def publish(self, stream: str, bodies: list[dict[str, Any]], key: str) -> None:
        async with get_redis().pipeline(transaction=False) as pipe:
            for body in bodies:
                pipe.xadd(stream, {"b": json.dumps(body, default=str)}, maxlen=get_settings().ingest_max_stream_len, approximate=True)  # fmt: skip
            await pipe.execute()

    async def consume(self, stream: str, group: str, consumer: str, count: int, block_ms: int) -> list[Message]:
        await self._ensure(stream, group)
        redis = get_redis()
        # First take over work a crashed consumer left behind for more than a minute.
        claimed = await redis.xautoclaim(stream, group, consumer, min_idle_time=60_000, start_id="0-0", count=count)
        rows, deliveries = [(i, f) for i, f in claimed[1] if f], {}
        if rows:
            pending = await redis.xpending_range(stream, group, min=rows[0][0], max=rows[-1][0], count=count, consumername=consumer)  # fmt: skip
            deliveries = {p["message_id"]: p["times_delivered"] for p in pending}
        else:
            reply: Any = await redis.xreadgroup(group, consumer, {stream: ">"}, count=count, block=block_ms or None)
            rows = reply[0][1] if reply else []
        return [Message(i, json.loads(f["b"]), deliveries.get(i, 1)) for i, f in rows]

    async def ack(self, stream: str, group: str, messages: list[Message]) -> None:
        if messages:
            ids = [m.id for m in messages]
            async with get_redis().pipeline(transaction=False) as pipe:
                pipe.xack(stream, group, *ids)
                pipe.xdel(stream, *ids)
                await pipe.execute()

    async def lag(self, stream: str, group: str) -> int:
        return int(await get_redis().xlen(stream))  # acknowledged messages are deleted, so the length is the backlog


class KafkaEventBus(EventBus):
    """Topics are partitioned by organisation id; offsets are committed only after a batch is processed."""

    def __init__(self) -> None:
        self._producer: Any = None
        self._consumers: dict[tuple[str, str], Any] = {}

    @staticmethod
    def _topic(stream: str) -> str:
        return stream.replace(":", ".")

    async def publish(self, stream: str, bodies: list[dict[str, Any]], key: str) -> None:
        import asyncio

        from aiokafka import AIOKafkaProducer

        if self._producer is None:
            self._producer = AIOKafkaProducer(
                bootstrap_servers=get_settings().kafka_bootstrap_servers, acks="all", enable_idempotence=True,
                linger_ms=5, compression_type="gzip",
            )  # fmt: skip
            await self._producer.start()
        futures = [await self._producer.send(self._topic(stream), json.dumps(b, default=str).encode(), key=key.encode()) for b in bodies]  # fmt: skip
        await asyncio.gather(*futures)

    async def consume(self, stream: str, group: str, consumer: str, count: int, block_ms: int) -> list[Message]:
        from aiokafka import AIOKafkaConsumer

        client = self._consumers.get((stream, group))
        if client is None:
            client = AIOKafkaConsumer(
                self._topic(stream), bootstrap_servers=get_settings().kafka_bootstrap_servers, group_id=group,
                client_id=consumer, enable_auto_commit=False, auto_offset_reset="earliest",
            )  # fmt: skip
            await client.start()
            self._consumers[(stream, group)] = client
        batches = await client.getmany(timeout_ms=block_ms, max_records=count)
        return [Message((tp, r.offset), json.loads(r.value)) for tp, records in batches.items() for r in records]

    async def ack(self, stream: str, group: str, messages: list[Message]) -> None:
        offsets: dict[Any, int] = {}
        for message in messages:
            partition, offset = message.id
            offsets[partition] = max(offsets.get(partition, 0), offset + 1)
        if offsets:
            await self._consumers[(stream, group)].commit(offsets)

    async def lag(self, stream: str, group: str) -> int:
        client = self._consumers.get((stream, group))
        if client is None:
            return 0
        parts = list(client.assignment())
        ends = await client.end_offsets(parts)
        return sum([ends[p] - (await client.committed(p) or 0) for p in parts])

    async def close(self) -> None:
        for client in self._consumers.values():
            await client.stop()
        if self._producer:
            await self._producer.stop()


@lru_cache
def get_bus() -> EventBus:
    return KafkaEventBus() if get_settings().event_bus_backend == "kafka" else RedisStreamsBus()
