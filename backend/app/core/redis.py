import asyncio
from typing import Any
from weakref import WeakKeyDictionary

import redis.asyncio as aioredis

from app.core.config import get_settings

_clients: "WeakKeyDictionary[asyncio.AbstractEventLoop, Any]" = WeakKeyDictionary()


def get_redis() -> aioredis.Redis:
    """One client per event loop: Celery tasks each run in their own loop."""
    loop = asyncio.get_running_loop()
    client = _clients.get(loop)
    if client is None:
        client = aioredis.from_url(get_settings().redis_url, decode_responses=True)
        _clients[loop] = client
    return client


async def close_redis() -> None:
    client = _clients.pop(asyncio.get_running_loop(), None)
    if client is not None:
        await client.aclose()
