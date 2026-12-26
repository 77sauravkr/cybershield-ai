"""Object storage: S3/MinIO in real deployments, a local folder for tests and single-machine runs."""

import asyncio
from datetime import timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote

from app.core.config import get_settings
from app.core.context import utcnow
from app.core.security import create_jwt, decode_jwt

DOWNLOAD_TTL = 300


def _bucket(kind: str) -> str:
    s = get_settings()
    return {"evidence": s.s3_bucket_evidence, "reports": s.s3_bucket_reports, "models": s.s3_bucket_ml_models}[kind]


def _client(public: bool = False) -> Any:
    import boto3
    from botocore.config import Config

    s = get_settings()
    endpoint = (s.s3_public_endpoint_url or s.s3_endpoint_url) if public else s.s3_endpoint_url
    return boto3.client(
        "s3", region_name=s.s3_region, endpoint_url=endpoint,
        config=Config(signature_version="s3v4", s3={"addressing_style": "path" if endpoint else "auto"}),
    )  # fmt: skip


def create_missing_buckets() -> list[str]:
    s = get_settings()
    if s.is_prod or not s.s3_endpoint_url:
        raise RuntimeError("Only for local S3-compatible storage")
    client, made = _client(), []
    have = {b["Name"] for b in client.list_buckets()["Buckets"]}
    for kind in ("evidence", "reports", "models"):
        if (name := _bucket(kind)) not in have:
            client.create_bucket(Bucket=name, ObjectLockEnabledForBucket=kind == "evidence", CreateBucketConfiguration={"LocationConstraint": s.s3_region})
            made.append(name)
    return made


def _local(kind: str, key: str) -> Path:
    root = (Path(get_settings().storage_local_path) / _bucket(kind)).resolve()
    path = (root / key).resolve()
    if not path.is_relative_to(root):
        raise ValueError("Invalid storage key")
    return path


def _put(kind: str, key: str, data: bytes, content_type: str) -> None:
    s = get_settings()
    if s.storage_backend == "local":
        path = _local(kind, key)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return
    extra: dict[str, Any] = {}
    if s.kms_provider == "aws":
        extra |= {"ServerSideEncryption": "aws:kms", "SSEKMSKeyId": s.kms_envelope_key_id}
    if kind == "evidence" and s.s3_object_lock_days:
        extra |= {
            "ObjectLockMode": "COMPLIANCE",
            "ObjectLockRetainUntilDate": utcnow() + timedelta(days=s.s3_object_lock_days),
            "ChecksumAlgorithm": "SHA256",
        }
    _client().put_object(Bucket=_bucket(kind), Key=key, Body=data, ContentType=content_type, **extra)


def _get(kind: str, key: str) -> bytes | None:
    if get_settings().storage_backend == "local":
        path = _local(kind, key)
        return path.read_bytes() if path.is_file() else None
    from botocore.exceptions import ClientError

    try:
        return _client().get_object(Bucket=_bucket(kind), Key=key)["Body"].read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("NoSuchKey", "404"):
            return None
        raise


def _delete(kind: str, key: str) -> None:
    if get_settings().storage_backend == "local":
        _local(kind, key).unlink(missing_ok=True)
    else:
        _client().delete_object(Bucket=_bucket(kind), Key=key)


async def put(kind: str, key: str, data: bytes, content_type: str = "application/octet-stream") -> None:
    await asyncio.to_thread(_put, kind, key, data, content_type)


async def get(kind: str, key: str) -> bytes | None:
    return await asyncio.to_thread(_get, kind, key)


async def delete(kind: str, key: str) -> None:
    await asyncio.to_thread(_delete, kind, key)


async def exists(kind: str, key: str) -> bool:
    if get_settings().storage_backend == "local":
        return _local(kind, key).is_file()
    return await get(kind, key) is not None


async def signed_url(kind: str, key: str, filename: str) -> str:
    """Five-minute download link, always served as an attachment."""
    s = get_settings()
    if s.storage_backend == "local":
        token = create_jwt({"sub": key, "kind": kind, "name": filename}, timedelta(seconds=DOWNLOAD_TTL), "download")
        return f"{s.api_base_url}/api/v1/files/{token}"
    params = {
        "Bucket": _bucket(kind), "Key": key,
        "ResponseContentDisposition": f"attachment; filename*=UTF-8''{quote(filename)}",
        "ResponseContentType": "application/octet-stream",
    }  # fmt: skip
    return await asyncio.to_thread(
        _client(True).generate_presigned_url, "get_object", Params=params, ExpiresIn=DOWNLOAD_TTL
    )


async def open_local_token(token: str) -> tuple[bytes, str] | None:
    claims = decode_jwt(token, "download")
    if not claims:
        return None
    data = await get(claims["kind"], claims["sub"])
    return (data, claims["name"]) if data is not None else None
