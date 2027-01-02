"""Which model version serves traffic. The database decides; the files are verified against the registered digest."""

import asyncio
import hashlib
import json
import logging
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sqlalchemy import select, text

from app.core.context import utcnow
from app.db.models import ModelVersion
from app.db.session import db_session
from app.ml.inference import Model, artifact_folder, load_model

log = logging.getLogger("cybershield.ml")
_cache: dict[str, tuple[float, "Serving"]] = {}


@dataclass
class Serving:
    champion: Model | None
    champion_id: uuid.UUID | None
    shadows: list[tuple[uuid.UUID, Model]]


def manifest_digest(folder: Path) -> str:
    return hashlib.sha256((folder / "manifest.json").read_bytes()).hexdigest()


async def register_bundled_models() -> int:
    """Add artifacts shipped in the image to the registry; the first version of each engine goes live."""
    root, added = artifact_folder("x", "y").parents[1], 0
    async with db_session() as db:
        await db.execute(text("SELECT pg_advisory_xact_lock(727001)"))
        for path in sorted(root.glob("*/*/manifest.json")):
            manifest = json.loads(path.read_text())
            name, version = manifest["model_name"], manifest["version"]
            existing = (await db.execute(select(ModelVersion).where(ModelVersion.model_name == name, ModelVersion.version == version))).scalar_one_or_none()  # fmt: skip
            digest = manifest_digest(path.parent)
            if existing:
                if existing.artifact_sha256 != digest:
                    log.error("model_digest_mismatch", extra={"fields": {"model": name, "version": version}})
                continue
            live = (await db.execute(select(ModelVersion.id).where(ModelVersion.engine == manifest["engine"], ModelVersion.deployment_stage == "production"))).first()  # fmt: skip
            db.add(
                ModelVersion(
                    model_name=name, engine=manifest["engine"], version=version, algorithm=manifest["algorithm"],
                    artifact_s3_key=f"{name}/{version}/", artifact_sha256=digest, feature_schema_json={"features": manifest["features"]},
                    metrics_json=manifest["metrics"], training_data_note=manifest["training_data_note"],
                    deployment_stage="staged" if live else "production", promoted_at=None if live else utcnow(),
                )
            )  # fmt: skip
            await db.flush()
            added += 1
    _cache.clear()
    return added


def _load(row: Any) -> Model | None:
    try:
        folder = artifact_folder(row.model_name, row.version)
        if manifest_digest(folder) != row.artifact_sha256:
            raise ValueError("manifest digest differs from the registry")
        return load_model(row.model_name, row.version)
    except (OSError, ValueError, KeyError) as exc:
        log.error("model_load_failed", extra={"fields": {"model": row.model_name, "version": row.version, "error": str(exc)[:200]}})  # fmt: skip
        return None


async def serving(engine: str) -> Serving:
    """Champion plus shadow models. A model that cannot load leaves champion=None, which means rules-only scoring."""
    cached = _cache.get(engine)
    if cached and time.monotonic() - cached[0] < 30:
        return cached[1]
    async with db_session() as db:
        rows = (await db.execute(select(ModelVersion).where(ModelVersion.engine == engine, ModelVersion.deployment_stage.in_(["production", "shadow", "canary"])))).scalars().all()  # fmt: skip
    champion = next((r for r in rows if r.deployment_stage == "production"), None)
    model = await asyncio.to_thread(_load, champion) if champion else None
    shadows = [(r.id, m) for r in rows if r.deployment_stage != "production" and (m := await asyncio.to_thread(_load, r))]
    result = Serving(model, champion.id if champion and model else None, shadows)
    _cache[engine] = (time.monotonic(), result)
    return result


_refreshing: dict[str, "asyncio.Task[Serving]"] = {}


def ready(engine: str) -> Serving | None:
    """For callers that cannot wait: whatever is loaded now, even if a little old. A refresh runs in the background.

    The first load reads files and takes about a second, so until it is done the answer is None and rules decide alone."""
    cached = _cache.get(engine)
    if cached is None or time.monotonic() - cached[0] >= 30:
        task = _refreshing.get(engine)
        if task is None or task.done():
            _refreshing[engine] = asyncio.get_running_loop().create_task(serving(engine))
    return cached[1] if cached else None


async def warm_up(engine: str) -> None:
    """At start, so that the first payment check finds the model in memory."""
    models = await serving(engine)
    if models.champion:
        await asyncio.to_thread(models.champion.predict, dict.fromkeys(models.champion.features, 0.0))


def reset_cache() -> None:
    _cache.clear()
