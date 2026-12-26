"""Train FraudSense (Isolation Forest + XGBoost) and compare it with the blueprint's other candidates."""

import json
from bisect import bisect_left
from collections import defaultdict
from datetime import timedelta

import numpy as np
import xgboost as xgb
from common import ROOT, drift_baseline, export_forest, gate, metrics, operating_point, split, write_manifest
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import RobustScaler

from app.ml.feature_extractor import FRAUD_FEATURES, fraud_features
from app.ml.inference import Model
from app.modules.fraudsense.rules import evaluate_rules
from app.ml.rules_hybrid import context_score, hybrid_score
from synthetic_generator.generators import transactions

NAME, VERSION = "fraudsense-iforest-gbdt", "v1.0.0"


def build(rows):
    history, incoming = defaultdict(list), defaultdict(list)
    matrix = []
    for tx in rows:
        past = history[tx.account]
        start = bisect_left(past, (tx.at - timedelta(days=90),))
        senders = {a for t, a in incoming[tx.beneficiary] if t >= tx.at - timedelta(hours=24)} | {tx.account}
        matrix.append(fraud_features(tx.amount, tx.channel, tx.beneficiary_age_hours, tx.at, past[start:], len(senders), tx.auth_risk))
        past.append((tx.at, tx.amount, tx.channel))
        incoming[tx.beneficiary].append((tx.at, tx.account))
    return matrix


if __name__ == "__main__":
    rows = transactions()
    dicts = build(rows)
    X = np.array([[d[f] for f in FRAUD_FEATURES] for d in dicts])
    y = np.array([r.label for r in rows])
    train, valid, test = split(len(rows))
    print("rows", len(rows), "anomaly share", y.mean().round(4), "test share", y[test].mean().round(4))
    forest = IsolationForest(n_estimators=100, max_samples=256, random_state=42, n_jobs=4).fit(X[train])
    booster = xgb.XGBClassifier(n_estimators=400, max_depth=4, learning_rate=0.06, subsample=0.8, colsample_bytree=0.8, min_child_weight=5, reg_lambda=3, eval_metric="aucpr", early_stopping_rounds=40, random_state=42, n_jobs=4)
    booster.fit(X[train], y[train], eval_set=[(X[valid], y[valid])], verbose=False)
    folder = ROOT / "backend/app/ml/artifacts" / NAME / VERSION
    folder.mkdir(parents=True, exist_ok=True)
    export_forest(forest, FRAUD_FEATURES, X[train], folder / "iforest.npz")
    booster.get_booster().feature_names = FRAUD_FEATURES
    booster.get_booster()[: booster.best_iteration + 1].save_model(folder / "gbdt.json")

    scaler = RobustScaler().fit(X[train])
    lof = LocalOutlierFactor(n_neighbors=30, novelty=True, n_jobs=4).fit(scaler.transform(X[train][::4]))
    trees = RandomForestClassifier(n_estimators=200, min_samples_leaf=3, class_weight="balanced_subsample", random_state=42, n_jobs=4).fit(X[train], y[train])
    comparison = {
        "isolation_forest": metrics(y[test], -forest.score_samples(X[test])),
        "local_outlier_factor": metrics(y[test], -lof.score_samples(scaler.transform(X[test]))),
        "random_forest": metrics(y[test], trees.predict_proba(X[test])[:, 1]),
        "xgboost": metrics(y[test], booster.predict_proba(X[test])[:, 1]),
    }
    note = "Synthetic transactions only (seed 7, about 2% injected anomalies). Time-ordered 70/15/15 split. Real tenants need shadow-mode calibration before alerting."
    baseline = drift_baseline(X[train], FRAUD_FEATURES, booster.predict_proba(X[train])[:, 1])
    extra = {"gbdt_weight": 0.8, "candidate_comparison": comparison}
    write_manifest(folder, NAME, VERSION, "fraudsense", "isolation_forest+xgboost", FRAUD_FEATURES, {}, note, baseline, **extra)
    model = Model(folder)
    blended, final, times = [], [], []
    for d in dicts[test]:
        p = model.predict(d)
        blended.append(p.anomaly)
        times.append(p.inference_ms)
        final.append(hybrid_score(evaluate_rules(d), p.anomaly, context_score("medium"))[0])
    results = metrics(y[test], np.array(blended))
    results |= {"operating_point": operating_point(y[test], np.array(final), 70), "inference_p95_ms": round(float(np.percentile(times, 95)), 2)}
    by_kind = defaultdict(list)
    for r, f in zip(rows[test], final, strict=True):
        by_kind[r.scenario].append(f >= 70)
    results["flag_rate_by_scenario"] = {k: round(float(np.mean(v)), 3) for k, v in by_kind.items()}
    results["candidate_comparison"] = comparison
    write_manifest(folder, NAME, VERSION, "fraudsense", "isolation_forest+xgboost", FRAUD_FEATURES, results, note, baseline, **extra)
    print(json.dumps(results, indent=1))
    gate(results)
