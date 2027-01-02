"""Passwords, JWTs, TOTP and envelope encryption."""

import base64
import hashlib
import hmac
import math
import os
import re
import secrets
from datetime import timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any

import jwt
import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.config import get_settings
from app.core.context import utcnow

_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)
_code_hasher = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)
DUMMY_HASH = _hasher.hash("timing-equaliser-not-a-real-password")

COMMON_FRAGMENTS = (
    "password", "123456", "qwerty", "welcome", "letmein", "admin123", "iloveyou", "changeme", "abc123", "monkey",
    "dragon", "football", "cybershield", "p@ssw0rd", "passw0rd",
)  # fmt: skip


def sha256_hex(value: str | bytes) -> str:
    return hashlib.sha256(value.encode() if isinstance(value, str) else value).hexdigest()


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def hash_backup_code(code: str) -> str:
    return _code_hasher.hash(code)


def verify_backup_code(code: str, hashed: str) -> bool:
    try:
        return _code_hasher.verify(hashed, code)
    except (VerificationError, InvalidHashError):
        return False


def password_problem(password: str, email: str = "") -> str | None:
    if len(password) < 12:
        return "Use at least 12 characters."
    if len(password) > 256:
        return "Use at most 256 characters."
    lowered = password.lower()
    stripped = lowered
    for fragment in COMMON_FRAGMENTS:
        stripped = stripped.replace(fragment, "")
    if len(stripped) < 6:
        return "This password is too close to a commonly leaked one."
    local = email.split("@")[0].lower()
    if len(local) > 3 and local in lowered:
        return "Do not include your email name in the password."
    pool = sum(
        size
        for pattern, size in ((r"[a-z]", 26), (r"[A-Z]", 26), (r"\d", 10), (r"[^\w]|_", 33))
        if re.search(pattern, password)
    )
    if len(set(password)) * math.log2(max(pool, 2)) < 45:
        return "This password is too easy to guess. Add more varied characters or words."
    return None


# --- keys -----------------------------------------------------------------------------------------------------------
def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


@lru_cache
def _jwt_keys() -> tuple[bytes, bytes, str]:
    settings = get_settings()
    private_path, public_path = Path(settings.jwt_private_key_pem_path), Path(settings.jwt_public_key_pem_path)
    if not private_path.exists():
        if settings.is_prod:
            raise RuntimeError("JWT private key is missing")
        key: Any = (
            ed25519.Ed25519PrivateKey.generate()
            if settings.jwt_algorithm == "EdDSA"
            else rsa.generate_private_key(public_exponent=65537, key_size=3072)
        )
        try:
            _write_private(
                private_path,
                key.private_bytes(
                    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
                ),
            )
            public_path.write_bytes(
                key.public_key().public_bytes(
                    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
                )
            )
        except FileExistsError:  # another process created it first
            pass
    private_pem = private_path.read_bytes()
    loaded = serialization.load_pem_private_key(private_pem, None)
    public_pem = loaded.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return private_pem, public_pem, sha256_hex(public_pem)[:16]


def public_signing_key() -> str:
    return _jwt_keys()[1].decode()


def create_jwt(claims: dict[str, Any], ttl: timedelta, audience: str) -> str:
    private_pem, _, kid = _jwt_keys()
    now = utcnow()
    body = {
        **claims,
        "iss": "cybershield-ai",
        "aud": audience,
        "iat": now,
        "exp": now + ttl,
        "jti": secrets.token_hex(12),
    }
    return jwt.encode(body, private_pem, algorithm=get_settings().jwt_algorithm, headers={"kid": kid})


def decode_jwt(token: str, audience: str) -> dict[str, Any] | None:
    _, public_pem, _ = _jwt_keys()
    try:
        return jwt.decode(
            token, public_pem, algorithms=[get_settings().jwt_algorithm], audience=audience, issuer="cybershield-ai",
            options={"require": ["exp", "iat", "sub"]},
        )  # fmt: skip
    except jwt.PyJWTError:
        return None


# --- TOTP -----------------------------------------------------------------------------------------------------------
def new_totp_secret() -> str:
    return pyotp.random_base32()


def totp_uri(secret: str, email: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(email, issuer_name="CYBERSHIELD AI")


def matching_totp_step(secret: str, code: str) -> int | None:
    """Return the matching 30s time step (current +/- 1) so callers can block reuse of the same code."""
    totp, now = pyotp.TOTP(secret), int(utcnow().timestamp())
    for offset in (0, -1, 1):
        step = now // 30 + offset
        if hmac.compare_digest(totp.at(step * 30), code):
            return step
    return None


def new_backup_codes() -> list[str]:
    alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
    return ["-".join("".join(secrets.choice(alphabet) for _ in range(5)) for _ in range(2)) for _ in range(10)]


# --- envelope encryption: a fresh AES-256-GCM data key per secret, wrapped by the master key ------------------------
# Layout: version, [8 bytes naming the key that wrapped it, from version 2], length of the wrapped data key, wrapped data key,
# nonce, ciphertext. Version 1 is still read.
@lru_cache
def _local_master_key() -> bytes:
    path = Path(get_settings().local_master_key_path)
    if not path.exists():
        try:
            _write_private(path, base64.b64encode(AESGCM.generate_key(256)))
        except FileExistsError:
            pass
    return base64.b64decode(path.read_bytes())


@lru_cache
def _local_keys() -> dict[bytes, bytes]:
    """Every master key this process may read with, by name. Only the current one is ever used to write."""
    others = [p.strip() for p in get_settings().local_master_key_read_paths.split(",") if p.strip()]
    keys = [_local_master_key(), *(base64.b64decode(Path(p).read_bytes()) for p in others)]
    return {hashlib.sha256(b"cybershield-master:" + k).digest()[:8]: k for k in keys}


def wrapping_key_id(own_key: str | None = None) -> bytes:
    """Names the master key that new values are wrapped with. It reveals nothing about the key."""
    settings = get_settings()
    if settings.kms_provider == "aws":
        return hashlib.sha256((own_key or settings.kms_envelope_key_id).encode()).digest()[:8]
    return next(iter(_local_keys()))


def wrapped_with_current_key(blob: bytes, own_key: str | None = None) -> bool:
    return blob[:1] == b"\x02" and blob[1:9] == wrapping_key_id(own_key)


class KeyUnavailable(Exception):
    """AWS refused to use the key: usually because the customer switched their own key off."""


def _kms_client() -> Any:
    import boto3

    return boto3.client("kms", region_name=get_settings().s3_region)


def _kms(call: str, **kwargs: Any) -> Any:
    from botocore.exceptions import ClientError

    try:
        return getattr(_kms_client(), call)(**kwargs)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("AccessDeniedException", "DisabledException", "KMSInvalidStateException", "NotFoundException"):
            raise KeyUnavailable(exc.response["Error"]["Code"]) from exc
        raise


def encrypt_secret(plaintext: str, context: str, own_key: str | None = None) -> bytes:
    """`context` (table:row) is bound as associated data, so a ciphertext cannot be moved to another row."""
    settings, aad = get_settings(), context.encode()
    if settings.kms_provider == "aws":
        result = _kms("generate_data_key", KeyId=own_key or settings.kms_envelope_key_id, KeySpec="AES_256", EncryptionContext={"ctx": context})  # fmt: skip
        data_key, wrapped = result["Plaintext"], result["CiphertextBlob"]
    else:
        data_key, nonce = AESGCM.generate_key(256), os.urandom(12)
        wrapped = nonce + AESGCM(_local_master_key()).encrypt(nonce, data_key, aad)
    nonce = os.urandom(12)
    return (
        b"\x02"
        + wrapping_key_id(own_key)
        + len(wrapped).to_bytes(2, "big")
        + wrapped
        + nonce
        + AESGCM(data_key).encrypt(nonce, plaintext.encode(), aad)
    )


def _open_local(wrapped: bytes, aad: bytes, key_id: bytes | None) -> bytes:
    keys = _local_keys()
    for key in [keys[key_id]] if key_id in keys else list(keys.values()) if key_id is None else []:
        try:
            return AESGCM(key).decrypt(wrapped[:12], wrapped[12:], aad)
        except InvalidTag:
            continue
    raise InvalidTag  # also when the key that wrapped it is not configured here


def decrypt_secret(blob: bytes, context: str) -> str:
    aad = context.encode()
    key_id, body = (blob[1:9], blob[9:]) if blob[:1] == b"\x02" else (None, blob[1:])
    size = int.from_bytes(body[:2], "big")
    wrapped, rest = body[2 : 2 + size], body[2 + size :]
    if get_settings().kms_provider == "aws":
        data_key = _kms("decrypt", CiphertextBlob=wrapped, EncryptionContext={"ctx": context})["Plaintext"]
    else:
        data_key = _open_local(wrapped, aad, key_id)
    return AESGCM(data_key).decrypt(rest[:12], rest[12:], aad).decode()


def hmac_signature(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
