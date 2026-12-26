"""Model loading, scoring and explanations.

Artifacts are plain arrays (.npz) and XGBoost JSON, checked against a SHA-256 digest before loading. Nothing is
unpickled, so a tampered artifact cannot run code.
"""

import hashlib
import json
import math
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

from app.core.config import get_settings
from app.ml.feature_extractor import LABELS


@dataclass
class Prediction:
    anomaly: float  # calibrated 0..1
    raw: float
    contributions: dict[str, float]  # share of the anomaly score, signed, in feature units of evidence
    inference_ms: float
    model_name: str
    version: str


def _average_path(n: float) -> float:
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * (math.log(n - 1) + 0.5772156649) - 2.0 * (n - 1) / n


class IsolationForestScorer:
    """Pure-Python traversal of an exported forest. Gives exact per-split credit for how fast a point is isolated."""

    def __init__(self, data: Any):
        self.features: list[str] = [str(f) for f in data["features"]]
        self.trees = []
        offsets = data["offsets"]
        for i in range(len(offsets) - 1):
            a, b = int(offsets[i]), int(offsets[i + 1])
            sizes = data["samples"][a:b]
            cost = [_average_path(float(n)) for n in sizes]
            self.trees.append((data["left"][a:b].tolist(), data["right"][a:b].tolist(), data["feature"][a:b].tolist(), data["threshold"][a:b].tolist(), cost))  # fmt: skip
        self.c = _average_path(float(data["max_samples"]))
        self.quantiles: list[float] = data["score_quantiles"].tolist()

    def raw_score(self, row: list[float]) -> tuple[float, list[float]]:
        credit = [0.0] * len(self.features)
        total = 0.0
        for left, right, feature, threshold, cost in self.trees:
            node, depth = 0, 0
            while left[node] != -1:
                f = feature[node]
                child = left[node] if row[f] <= threshold[node] else right[node]
                credit[f] += cost[node] - (1 + cost[child])  # expected depth saved by this split
                node, depth = child, depth + 1
            total += depth + cost[node]
        n = len(self.trees)
        return 2 ** (-(total / n) / self.c), [c / n for c in credit]

    def calibrate(self, raw: float) -> float:
        """Percentile against training scores, stretched so that only the tail of normal behaviour goes above 0.5."""
        q = self.quantiles
        if raw >= q[-1]:
            return min(1.0, 0.95 + (raw - q[-1]) * 0.5)
        percentile = float(np.interp(raw, q, np.linspace(0, 1, len(q))))
        return 0.95 * percentile**12


class XgbScorer:
    def __init__(self, path: Path, features: list[str]):
        import xgboost as xgb

        self.xgb, self.features = xgb, features
        self.booster = xgb.Booster()
        self.booster.load_model(path)
        self.booster.set_param({"nthread": 1})

    def score(self, row: list[float]) -> tuple[float, list[float]]:
        matrix = self.xgb.DMatrix(np.array([row], dtype=np.float32), feature_names=self.features)
        shap = self.booster.predict(matrix, pred_contribs=True)[0]  # exact TreeSHAP, last value is the bias
        return 1 / (1 + math.exp(-float(shap.sum()))), [float(v) for v in shap[:-1]]


class Model:
    def __init__(self, folder: Path):
        manifest = json.loads((folder / "manifest.json").read_text())
        for name, digest in manifest["files"].items():
            if hashlib.sha256((folder / name).read_bytes()).hexdigest() != digest:
                raise ValueError(f"Artifact {name} does not match its digest")
        self.manifest = manifest
        self.name, self.version, self.features = manifest["model_name"], manifest["version"], manifest["features"]
        with np.load(folder / "iforest.npz", allow_pickle=False) as data:
            self.forest = IsolationForestScorer({k: data[k] for k in data.files})
        self.booster = XgbScorer(folder / "gbdt.json", self.features) if "gbdt.json" in manifest["files"] else None
        self.blend = manifest.get("gbdt_weight", 0.0)

    def predict(self, features: dict[str, float]) -> Prediction:
        started = time.perf_counter()
        row = [features[name] for name in self.features]
        raw, credit = self.forest.raw_score(row)
        anomaly = self.forest.calibrate(raw)
        scale = sum(abs(c) for c in credit) or 1.0
        shares = [c / scale for c in credit]
        if self.booster:
            probability, shap = self.booster.score(row)
            anomaly = self.blend * probability + (1 - self.blend) * anomaly
            scale = sum(abs(v) for v in shap) or 1.0
            shares = [v / scale for v in shap]
        return Prediction(
            anomaly=round(anomaly, 5), raw=round(raw, 5), contributions=dict(zip(self.features, shares, strict=True)),
            inference_ms=(time.perf_counter() - started) * 1000, model_name=self.name, version=self.version,
        )  # fmt: skip


_cache: dict[str, Model] = {}
_lock = threading.Lock()


def artifact_folder(model_name: str, version: str) -> Path:
    base = Path(get_settings().ml_model_dir)
    if not base.is_absolute():
        base = Path(__file__).resolve().parents[2] / base
    return base / model_name / version


def load_model(model_name: str, version: str) -> Model:
    key = f"{model_name}:{version}"
    with _lock:
        if key not in _cache:
            _cache[key] = Model(artifact_folder(model_name, version))
        return _cache[key]


def explain(prediction: Prediction | None, features: dict[str, float], points: float, top: int = 5) -> list[dict[str, Any]]:  # fmt: skip
    """Top drivers, with contributions expressed as points of the final risk score."""
    if prediction is None:
        return []
    ranked = sorted(prediction.contributions.items(), key=lambda kv: kv[1], reverse=True)
    positive = [(k, v) for k, v in ranked if v > 0][:top]
    total = sum(v for _, v in positive) or 1.0
    return [
        {"feature": k, "label": LABELS.get(k, k), "value": round(features[k], 3), "contribution": round(points * v / total, 1)}
        for k, v in positive
    ]  # fmt: skip
