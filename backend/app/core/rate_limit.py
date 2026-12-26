"""Redis sliding-window limiter. One atomic script, so parallel API replicas share the same count."""

import time
import uuid
from collections.abc import Awaitable, Callable

from fastapi import Request, Response

from app.core.context import client_ip
from app.core.exceptions import ApiError
from app.core.redis import get_redis

_SCRIPT = """
redis.call('ZREMRANGEBYSCORE', KEYS[1], 0, ARGV[1] - ARGV[2])
local used = redis.call('ZCARD', KEYS[1])
if used < tonumber(ARGV[3]) then
  redis.call('ZADD', KEYS[1], ARGV[1], ARGV[4])
  redis.call('PEXPIRE', KEYS[1], ARGV[2])
  return {1, used + 1, 0}
end
local oldest = redis.call('ZRANGE', KEYS[1], 0, 0, 'WITHSCORES')
return {0, used, oldest[2]}
"""


async def hit(key: str, limit: int, window_s: int) -> tuple[bool, int, int]:
    now = int(time.time() * 1000)
    ok, used, oldest = await get_redis().eval(_SCRIPT, 1, f"rl:{key}", now, window_s * 1000, limit, uuid.uuid4().hex)  # type: ignore[misc]
    reset = int((int(float(oldest)) + window_s * 1000) / 1000) if not ok else int(now / 1000) + window_s
    return bool(ok), max(0, limit - int(used)), reset


async def enforce(key: str, limit: int, window_s: int, response: Response | None = None) -> None:
    ok, remaining, reset = await hit(key, limit, window_s)
    headers = {
        "X-RateLimit-Limit": str(limit),
        "X-RateLimit-Remaining": str(remaining),
        "X-RateLimit-Reset": str(reset),
    }
    if response is not None:
        response.headers.update(headers)
    if not ok:
        retry = max(1, reset - int(time.time()))
        raise ApiError(
            429,
            "RATE_LIMITED",
            f"Too many requests. Try again in {retry} seconds.",
            headers={**headers, "Retry-After": str(retry)},
        )


def limit_ip(name: str, limit: int, window_s: int) -> Callable[[Request, Response], Awaitable[None]]:
    async def dependency(request: Request, response: Response) -> None:
        await enforce(f"{name}:ip:{client_ip.get()}", limit, window_s, response)

    return dependency
