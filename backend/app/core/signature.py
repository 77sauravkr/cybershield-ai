"""How a request is signed. Standard library only, because the scan agent uses it too."""

import hashlib
import hmac
import secrets
import time


def canonical(method: str, target: str, timestamp: str, nonce: str, body_sha256: str) -> bytes:
    """`target` is the path with its query string, exactly as sent."""
    return "\n".join(("v1", method.upper(), target, timestamp, nonce, body_sha256)).encode()


def signed_headers(secret: str, method: str, target: str, body: bytes) -> dict[str, str]:
    """Headers for one attempt. A retry needs new ones: each nonce works once."""
    stamp, nonce = str(int(time.time())), secrets.token_urlsafe(24)
    message = canonical(method, target, stamp, nonce, hashlib.sha256(body).hexdigest())
    return {"X-CyberShield-Timestamp": stamp, "X-CyberShield-Nonce": nonce, "X-CyberShield-Signature": "sha256=" + hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()}  # fmt: skip
