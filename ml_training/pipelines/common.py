import hashlib
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "backend"), str(ROOT / "ml_training")]

GATES = {"pr_auc": 0.72, "recall_at_fpr_2pct": 0.78, "roc_auc": 0.90}


def split(n: int) -> tuple[slice, slice, slice]:
    """Time-ordered 70/15/15. Rows must already be sorted by time."""
    a, b = int(n * 0.7), int(n * 0.85)
    return slice(0, a), slice(a, b), slice(b, n)


def metrics(y: np.ndarray, scores: np.ndarray) -> dict[str, float]:
    from sklearn.metrics import average_precision_score, roc_auc_score, roc_curve

    fpr, tpr, _ = roc_curve(y, scores)
    at = lambda limit: float(tpr[fpr <= limit].max())  # noqa: E731
    return {
        "pr_auc": round(float(average_precision_score(y, scores)), 4), "roc_auc": round(float(roc_auc_score(y, scores)), 4),
        "recall_at_fpr_1pct": round(at(0.01), 4), "recall_at_fpr_2pct": round(at(0.02), 4),
    }


def operating_point(y: np.ndarray, final: np.ndarray, threshold: float) -> dict[str, float]:
    flagged = final >= threshold
    tp = int((flagged & (y == 1)).sum())
    precision, recall = tp / max(int(flagged.sum()), 1), tp / max(int(y.sum()), 1)
    return {"threshold": threshold, "precision": round(precision, 4), "recall": round(recall, 4), "f1": round(2 * precision * recall / max(precision + recall, 1e-9), 4), "flagged": int(flagged.sum())}


def export_forest(forest, features: list[str], train: np.ndarray, path: Path) -> None:
    parts = {k: [] for k in ("left", "right", "feature", "threshold", "samples")}
    offsets = [0]
    for tree in forest.estimators_:
        t = tree.tree_
        parts["left"].append(t.children_left)
        parts["right"].append(t.children_right)
        parts["feature"].append(t.feature)
        parts["threshold"].append(t.threshold)
        parts["samples"].append(t.n_node_samples)
        offsets.append(offsets[-1] + t.node_count)
    np.savez_compressed(
        path, offsets=np.array(offsets), features=np.array(features), max_samples=np.array(forest.max_samples_),
        score_quantiles=np.quantile(-forest.score_samples(train), np.linspace(0, 1, 501)),
        **{k: np.concatenate(v) for k, v in parts.items()},
    )


def write_manifest(folder: Path, name: str, version: str, engine: str, algorithm: str, features: list[str], results: dict, note: str, baseline: dict, **extra) -> None:
    files = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(folder.iterdir()) if p.name != "manifest.json"}
    manifest = {
        "model_name": name, "version": version, "engine": engine, "algorithm": algorithm, "features": features,
        "files": files, "metrics": results, "training_data_note": note, "drift_baseline": baseline, **extra,
    }
    (folder / "manifest.json").write_text(json.dumps(manifest, indent=1))
    (ROOT / "ml_training" / "evaluations" / f"{name}-{version}.json").write_text(json.dumps({k: manifest[k] for k in ("model_name", "version", "algorithm", "features", "metrics", "training_data_note")}, indent=2))


def drift_baseline(matrix: np.ndarray, features: list[str], scores: np.ndarray) -> dict:
    from app.ml.drift import bin_edges, histogram

    out = {}
    for name, column in [*zip(features, matrix.T, strict=True), ("__score__", scores)]:
        edges = bin_edges(column)
        out[name] = {"edges": edges, "expected": histogram(column, edges)}
    return out


def gate(results: dict) -> None:
    failed = {k: (results[k], v) for k, v in GATES.items() if results[k] < v}
    if failed:
        raise SystemExit(f"Promotion gate failed: {failed}")
