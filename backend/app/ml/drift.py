"""Population Stability Index and the Kolmogorov-Smirnov statistic against the training baseline."""

import numpy as np


def bin_edges(values: np.ndarray, bins: int = 10) -> list[float]:
    return np.unique(np.quantile(values, np.linspace(0, 1, bins + 1)[1:-1])).tolist()


def histogram(values: np.ndarray, edges: list[float]) -> list[float]:
    counts = np.bincount(np.searchsorted(edges, values, side="right"), minlength=len(edges) + 1)
    return (counts / max(int(counts.sum()), 1)).tolist()


def psi(expected: list[float], actual: list[float]) -> float:
    e, a = np.clip(expected, 1e-4, None), np.clip(actual, 1e-4, None)
    return float(np.sum((a - e) * np.log(a / e)))


def ks_from_histograms(expected: list[float], actual: list[float]) -> float:
    return float(np.max(np.abs(np.cumsum(expected) - np.cumsum(actual))))


def verdict(value: float) -> str:
    return "stable" if value < 0.10 else "moderate_shift" if value < 0.25 else "retraining_recommended"
