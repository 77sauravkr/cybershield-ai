"""Scores the shipped models on data made with seeds that training never used. Nothing is trained here."""

import statistics
import sys
import time
from pathlib import Path

import numpy as np
import pytest

from app.ml.inference import explain, load_model

LAB = Path(__file__).parents[2] / "ml_training"
sys.path[:0] = [str(LAB), str(LAB / "pipelines")]
pytest.importorskip("sklearn")


@pytest.fixture(scope="session", autouse=True)
def database():
    """These tests need no database."""


def judge(name, rows, labels):
    from common import metrics

    model = load_model(name, "v1.0.0")
    found = [model.predict(r) for r in rows]
    result = metrics(np.array(labels), np.array([p.anomaly for p in found]))
    assert result["pr_auc"] >= 0.72 and result["recall_at_fpr_2pct"] >= 0.78, result
    assert statistics.quantiles([p.inference_ms for p in found], n=20)[-1] <= 25
    return model, found


def test_sign_in_model_on_unseen_data():
    from synthetic_generator.generators import auth_vectors

    from app.ml.feature_extractor import auth_features

    rows = auth_vectors(seed=991, count=4000)
    judge("bankshield-iforest", [auth_features(raw, at) for raw, at, _, _ in rows], [r[2] for r in rows])


def test_payment_model_on_unseen_data():
    from synthetic_generator.generators import transactions
    from train_fraudsense import build

    rows = transactions(seed=992, accounts=120, days=90)
    features = build(rows)
    model, found = judge("fraudsense-iforest-gbdt", features, [r.label for r in rows])
    # The explanation names the features that moved the score, strongest first.
    worst = max(range(len(found)), key=lambda i: found[i].anomaly)
    reasons = explain(found[worst], features[worst], 40)
    assert reasons and all(r["feature"] in model.manifest["features"] for r in reasons)


def test_missing_values_still_score():
    from datetime import UTC, datetime

    from app.ml.feature_extractor import auth_features, fraud_features

    started = time.perf_counter()
    a = load_model("bankshield-iforest", "v1.0.0").predict(auth_features({}, datetime.now(UTC)))
    b = load_model("fraudsense-iforest-gbdt", "v1.0.0").predict(fraud_features(10.0, "upi", None, datetime.now(UTC), [], 0, 0.0))
    assert 0 <= a.anomaly <= 1 and 0 <= b.anomaly <= 1 and time.perf_counter() - started < 10
