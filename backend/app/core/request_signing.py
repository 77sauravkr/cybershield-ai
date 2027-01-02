"""Signed requests from bank systems and scan agents.

The signature covers the method, path, time, a one-time value and the body, so a captured request cannot be changed or sent
again. The signing secret is separate from the API key: of the key we keep only a hash, which cannot check a signature."""

import asyncio
import hmac
import re
import secrets
import time
from functools import lru_cache

from fastapi import Request

from app.core.exceptions import ApiError
from app.core.redis import get_redis
from app.core.security import decrypt_secret, hmac_signature
from app.core.signature import canonical

WINDOW = 300  # seconds a request may be early or late
NONCE_TTL = 2 * WINDOW + 60  # longer than any accepted timestamp can stay valid
NONCE = re.compile(r"[A-Za-z0-9_-]{16,128}")
HEADER = "x-cybershield-signature"
BODY_DIGEST = "cybershield.body_sha256"  # the middleware hashes the body of signed requests as it arrives


def new_signing_secret() -> str:
    return f"css_{secrets.token_urlsafe(32)}"


@lru_cache(maxsize=2048)
def _secret(blob: bytes, context: str) -> str:
    """Kept in this process only, so that a busy feed does not ask KMS for every request."""
    return decrypt_secret(blob, context)


def _refused(code: str, message: str) -> ApiError:
    return ApiError(401, code, message)


async def verify_signature(request: Request, caller: str, blob: bytes, context: str) -> None:
    """Raise unless the request is signed with this caller's secret, recent, and seen for the first time."""
    signature = request.headers.get(HEADER, "")
    stamp, nonce = request.headers.get("x-cybershield-timestamp", ""), request.headers.get("x-cybershield-nonce", "")
    if not (signature and stamp and nonce):
        raise _refused("SIGNATURE_REQUIRED", "This key must sign its requests.")
    if not re.fullmatch(r"\d{1,12}", stamp, re.ASCII) or not NONCE.fullmatch(nonce):
        raise _refused("SIGNATURE_INVALID", "The timestamp or nonce header is not in the right form.")
    if abs(time.time() - int(stamp)) > WINDOW:
        raise _refused("SIGNATURE_EXPIRED", "The request is too old or its clock is wrong. Sign it again with the current time.")
    try:
        await request.body()
    except RuntimeError:
        pass  # an upload form was read already, so its digest is complete
    target = (request.scope.get("raw_path") or request.scope["path"].encode()).decode("latin-1")
    if query := request.scope.get("query_string", b"").decode("latin-1"):
        target += f"?{query}"
    digest = request.scope[BODY_DIGEST].hexdigest()
    expected = hmac_signature(await asyncio.to_thread(_secret, blob, context), canonical(request.method, target, stamp, nonce, digest))  # fmt: skip
    if not hmac.compare_digest(expected.encode(), signature.encode()):
        raise _refused("SIGNATURE_INVALID", "The signature does not match this request.")
    # Last, so that only a genuine request can use a nonce up. If Redis is down this raises, and the request is refused.
    if not await get_redis().set(f"sig_nonce:{caller}:{nonce}", "1", ex=NONCE_TTL, nx=True):
        raise _refused("SIGNATURE_REPLAYED", "This request was already received. Sign every attempt with a new nonce.")
