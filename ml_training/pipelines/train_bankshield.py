"""Train the BankShield Isolation Forest. Run from backend/: uv run python ../ml_training/pipelines/train_bankshield.py"""

import json
import time

import numpy as np
from common import ROOT, drift_baseline, export_forest, gate, metrics, split, write_manifest
from sklearn.ensemble import IsolationForest

from app.ml.feature_extractor import AUTH_FEATURES, auth_features
from app.ml.inference import Model
from synthetic_generator.generators import auth_vectors

NAME, VERSION = "bankshield-iforest", "v1.0.0"

if __name__ == "__main__":
    rows = auth_vectors()
    X = np.array([[auth_features(raw, at)[f] for f in AUTH_FEATURES] for raw, at, _, _ in rows])
    y = np.array([label for _, _, label, _ in rows])
    train, _, test = split(len(rows))
    forest = IsolationForest(n_estimators=100, max_samples=256, random_state=42).fit(X[train])
    folder = ROOT / "backend/app/ml/artifacts" / NAME / VERSION
    folder.mkdir(parents=True, exist_ok=True)
    export_forest(forest, AUTH_FEATURES, X[train], folder / "iforest.npz")
    raw_scores = -forest.score_samples(X[test])
    results = metrics(y[test], raw_scores)
    write_manifest(folder, NAME, VERSION, "bankshield", "isolation_forest", AUTH_FEATURES, results, "Synthetic sign-in telemetry only (seed 11). Time-ordered 70/15/15 split.", drift_baseline(X[train], AUTH_FEATURES, -forest.score_samples(X[train])))  # fmt: skip
    model = Model(folder)
    times, calibrated = [], []
    for row, expected in zip(X[test][:2000], raw_scores, strict=False):
        p = model.predict(dict(zip(AUTH_FEATURES, row.tolist(), strict=True)))
        assert abs(p.raw - expected) < 1e-3, (p.raw, expected)
        times.append(p.inference_ms)
        calibrated.append(p.anomaly)
    results |= {"inference_p95_ms": round(float(np.percentile(times, 95)), 2), "calibrated_mean_normal": round(float(np.mean(np.array(calibrated)[y[test][:2000] == 0])), 3), "calibrated_mean_anomaly": round(float(np.mean(np.array(calibrated)[y[test][:2000] == 1])), 3)}  # fmt: skip
    write_manifest(folder, NAME, VERSION, "bankshield", "isolation_forest", AUTH_FEATURES, results, model.manifest["training_data_note"], model.manifest["drift_baseline"])  # fmt: skip
    print(json.dumps(results), time.strftime("%X"))
    gate(results)
