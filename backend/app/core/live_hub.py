"""Fan-out of live messages inside one API process.

All browsers of this process share one Redis subscription connection. A connection per browser would run the pool dry at
about a hundred open screens and take ordinary requests down with it.
"""

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator
from typing import Any
from weakref import WeakKeyDictionary

from app.core.redis import get_redis

log = logging.getLogger("cybershield.live")
BACKLOG = 500  # messages kept for a browser that reads slowly; older ones are dropped, never other browsers' messages


class LiveHub:
    def __init__(self) -> None:
        self._listeners: dict[str, set[asyncio.Queue[str]]] = {}
        self._pubsub: Any = None
        self._pump: asyncio.Task[None] | None = None
        self._lock = asyncio.Lock()

    @contextlib.asynccontextmanager
    async def listen(self, channel: str) -> AsyncIterator["asyncio.Queue[str]"]:
        queue: asyncio.Queue[str] = asyncio.Queue(BACKLOG)
        async with self._lock:
            if self._pubsub is None:
                self._pubsub = get_redis().pubsub()
            if channel not in self._listeners:
                await self._pubsub.subscribe(channel)
            self._listeners.setdefault(channel, set()).add(queue)
            if self._pump is None or self._pump.done():
                self._pump = asyncio.create_task(self._run())
        try:
            yield queue
        finally:
            async with self._lock:
                self._listeners[channel].discard(queue)
                if not self._listeners[channel]:
                    del self._listeners[channel]
                    if self._listeners:
                        await self._pubsub.unsubscribe(channel)
                    else:  # nobody is watching: give the connection back
                        self._pump.cancel()
                        pubsub, self._pubsub, self._pump = self._pubsub, None, None
                        await pubsub.aclose()

    async def _run(self) -> None:
        pubsub = self._pubsub
        while True:
            try:
                message = await pubsub.get_message(ignore_subscribe_messages=True, timeout=5.0)
            except Exception as exc:  # the client reconnects and subscribes again on the next read
                log.warning("live_stream_reconnecting", extra={"fields": {"error": type(exc).__name__}})
                await asyncio.sleep(1)
                continue
            if not message:
                continue
            for queue in self._listeners.get(message["channel"], ()):
                if queue.full():
                    queue.get_nowait()
                queue.put_nowait(message["data"])


_hubs: "WeakKeyDictionary[asyncio.AbstractEventLoop, LiveHub]" = WeakKeyDictionary()


def live_hub() -> LiveHub:
    return _hubs.setdefault(asyncio.get_running_loop(), LiveHub())
