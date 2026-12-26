"""Daily drift check: recent live features and scores against the training baseline."""

import uuid
from collections import defaultdict
from datetime import timedelta
from typing import Any

import numpy as np
from sqlalchemy import func, select

from app.core.context import utcnow
from app.db.models import ModelPrediction, ModelVersion
from app.db.session import db_session
from app.ml.drift import histogram, ks_from_histograms, psi, verdict
from app.ml.inference import artifact_folder

MIN_SAMPLES = 200


async def run_drift() -> dict[str, Any]:
    """Tenants are read one at a time under their own context; only histograms leave the loop."""
    import json

    from app.workers.sweeps import org_ids

    async with db_session() as db:
        models = (await db.execute(select(ModelVersion).where(ModelVersion.deployment_stage.in_(["production", "shadow", "canary"])))).scalars().all()  # fmt: skip
    since, out = utcnow() - timedelta(days=7), {}
    samples: dict[uuid.UUID, dict[str, list[float]]] = defaultdict(lambda: defaultdict(list))
    labels: dict[uuid.UUID, list[int]] = defaultdict(lambda: [0, 0])
    for org in await org_ids():
        async with db_session(org_id=org) as db:
            rows = await db.execute(select(ModelPrediction.model_version_id, ModelPrediction.explanation_json).where(ModelPrediction.created_at >= since, ModelPrediction.subject_id.is_not(None)).order_by(func.random()).limit(5000))  # fmt: skip
            for model_id, detail in rows:
                for name, value in (detail.get("features") or {}).items():
                    if value is not None:
                        samples[model_id][name].append(float(value))
            for model_id, label, n in (await db.execute(select(ModelPrediction.model_version_id, ModelPrediction.analyst_feedback, func.count()).where(ModelPrediction.feedback_at >= since).group_by(ModelPrediction.model_version_id, ModelPrediction.analyst_feedback))).all():  # fmt: skip
                labels[model_id][0] += n
                labels[model_id][1] += n if label in ("false_positive", "legitimate_exception") else 0
    for model in models:
        try:
            baseline = json.loads((artifact_folder(model.model_name, model.version) / "manifest.json").read_text())["drift_baseline"]  # fmt: skip
        except (OSError, KeyError, ValueError):  # one broken model must not stop the check of the others
            out[f"{model.model_name}:{model.version}"] = "artifact_unavailable"
            continue
        features = []
        for name, base in baseline.items():
            values = samples[model.id].get(name, [])
            if len(values) < MIN_SAMPLES:
                continue
            actual = histogram(np.asarray(values), base["edges"])
            value = psi(base["expected"], actual)
            features.append({"feature": name, "psi": round(value, 4), "ks": round(ks_from_histograms(base["expected"], actual), 4), "verdict": verdict(value)})  # fmt: skip
        reviewed, wrong = labels[model.id]
        fpr = wrong / reviewed if reviewed >= 20 else None
        worst = max((f["psi"] for f in features), default=None)
        state = "not_enough_data" if worst is None else verdict(worst)
        if fpr is not None and fpr > 0.15:
            state = "retraining_recommended"
        report = {"checked_at": utcnow().isoformat(), "verdict": state, "max_psi": worst, "samples": max((len(v) for v in samples[model.id].values()), default=0), "reviewed_7d": reviewed, "false_positive_share_7d": round(fpr, 3) if fpr is not None else None, "features": sorted(features, key=lambda f: -f["psi"])}  # fmt: skip
        async with db_session() as db:
            row = await db.get(ModelVersion, model.id)
            row.metrics_json = {**row.metrics_json, "drift": report}
        out[f"{model.model_name}:{model.version}"] = state
    return out
