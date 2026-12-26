import asyncio
from typing import Any
from weakref import WeakKeyDictionary

import redis.asyncio as aioredis
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import OutOfMemoryError
from redis.exceptions import TimeoutError as RedisTimeoutError
from sqlalchemy.exc import DBAPIError, InterfaceError, OperationalError

from app.core.config import get_settings

_clients: "WeakKeyDictionary[asyncio.AbstractEventLoop, Any]" = WeakKeyDictionary()


def get_redis() -> aioredis.Redis:
    """One client per event loop: Celery tasks each run in their own loop."""
    loop = asyncio.get_running_loop()
    client = _clients.get(loop)
    if client is None:
        # At the limit a request waits a moment for a free connection instead of failing.
        pool = aioredis.BlockingConnectionPool.from_url(get_settings().redis_url, decode_responses=True, max_connections=100, timeout=5)
        client = aioredis.Redis.from_pool(pool)
        _clients[loop] = client
    return client


async def close_redis() -> None:
    client = _clients.pop(asyncio.get_running_loop(), None)
    if client is not None:
        await client.aclose()


def is_outage(exc: BaseException) -> bool:
    """True when Redis, PostgreSQL or the network is the problem rather than the data, so the same work should be tried again."""
    if isinstance(exc, (OSError, RedisConnectionError, RedisTimeoutError, OutOfMemoryError, OperationalError, InterfaceError)):
        return True
    return isinstance(exc, DBAPIError) and exc.connection_invalidated
