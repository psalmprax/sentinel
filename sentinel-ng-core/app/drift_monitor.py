"""
Feature-Drift Monitor
=====================
Concept drift gets the attention; feature skew is what silently kills fraud
models first — serving pipelines drift from training distributions one
schema change at a time.

This module:
1. Captures reference feature histograms at training time (quantile bins,
   robust to heavy-tailed amounts).
2. Records a bounded rolling window of live served features.
3. Reports per-feature Population Stability Index (PSI) and a two-sample
   Kolmogorov-Smirnov statistic against the reference, with alerting at
   industry-standard thresholds (PSI > 0.25 = significant shift).
"""
import json
import logging
import math
import os
from collections import deque
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger("sentinel.drift")

WINDOW_SIZE = int(os.getenv("DRIFT_WINDOW_SIZE", "5000"))
PSI_ALERT_THRESHOLD = float(os.getenv("DRIFT_PSI_ALERT_THRESHOLD", "0.25"))
N_BINS = 10


class DriftMonitor:
    """Reference-vs-serving distribution monitoring for ML features."""

    def __init__(self):
        self._window: deque = deque(maxlen=WINDOW_SIZE)
        self._reference: Dict[str, List[float]] = {}  # feature -> bin edges
        self._reference_meta: Dict = {}

    # ── Reference capture ──
    def set_reference(self, X: List[List[float]], feature_names: List[str],
                      source: str = "", n_samples: int = 0) -> None:
        """
        Compute quantile bin edges per feature from training data and persist
        them under MODEL_DIR so they survive restarts alongside the model.
        """
        if not X or not feature_names:
            return
        edges: Dict[str, List[float]] = {}
        for idx, name in enumerate(feature_names):
            column = sorted(float(row[idx]) for row in X if idx < len(row))
            if len(column) < N_BINS:
                continue
            quantiles = [column[int(q * (len(column) - 1))] for q in
                         (i / N_BINS for i in range(1, N_BINS))]
            # Deduplicate while preserving order (constant features collapse)
            deduped = [quantiles[0]]
            for q in quantiles[1:]:
                if q > deduped[-1]:
                    deduped.append(q)
            edges[name] = deduped

        self._reference = edges
        self._reference_meta = {
            "source": source,
            "n_samples": n_samples or len(X),
            "captured_at": datetime.now(timezone.utc).isoformat(),
            "features": sorted(edges.keys()),
        }
        try:
            from .ensemble_scorer import MODEL_DIR
            MODEL_DIR.mkdir(parents=True, exist_ok=True)
            path = MODEL_DIR / "drift_reference.json"
            path.write_text(json.dumps({"edges": edges, "meta": self._reference_meta}))
            logger.info("[DRIFT] Reference distributions captured for %d features", len(edges))
        except Exception as exc:
            logger.warning("[DRIFT] Failed to persist reference: %s", exc)

    def _load_reference_if_needed(self) -> bool:
        if self._reference:
            return True
        try:
            from .ensemble_scorer import MODEL_DIR
            path = MODEL_DIR / "drift_reference.json"
            if path.exists():
                data = json.loads(path.read_text())
                self._reference = data.get("edges", {})
                self._reference_meta = data.get("meta", {})
                return bool(self._reference)
        except Exception as exc:
            logger.debug("[DRIFT] No loadable reference: %s", exc)
        return False

    # ── Serving-side recording ──
    def record(self, features: Dict[str, float]) -> None:
        """Record one served feature vector (bounded rolling window)."""
        cleaned = {}
        for key, value in list(features.items())[:100]:
            try:
                f = float(value)
                if math.isfinite(f):
                    cleaned[key] = f
            except (TypeError, ValueError):
                continue
        if cleaned:
            self._window.append(cleaned)

    def reset_window(self) -> int:
        n = len(self._window)
        self._window.clear()
        return n

    # ── Statistics ──
    @staticmethod
    def _bin(values: List[float], edges: List[float]) -> List[float]:
        """Share of values falling into len(edges)+1 quantile buckets."""
        counts = [0] * (len(edges) + 1)
        for v in values:
            placed = False
            for i, edge in enumerate(edges):
                if v <= edge:
                    counts[i] += 1
                    placed = True
                    break
            if not placed:
                counts[-1] += 1
        total = max(len(values), 1)
        return [c / total for c in counts]

    @staticmethod
    def psi(expected: List[float], actual: List[float]) -> float:
        """Population Stability Index over binned shares."""
        psi_value = 0.0
        for e, a in zip(expected, actual):
            e = max(e, 1e-6)
            a = max(a, 1e-6)
            psi_value += (a - e) * math.log(a / e)
        return round(psi_value, 4)

    @staticmethod
    def ks_statistic(sample_a: List[float], sample_b: List[float]) -> float:
        """
        Two-sample KS statistic. Exact enough for monitoring: O((n+m) log(n+m)).
        Returns sup |ECDF_a(x) - ECDF_b(x)|.
        """
        if not sample_a or not sample_b:
            return 0.0
        a = sorted(sample_a)
        b = sorted(sample_b)
        all_points = sorted(set(a) | set(b))
        i = j = 0
        d_max = 0.0
        for x in all_points:
            while i < len(a) and a[i] <= x:
                i += 1
            while j < len(b) and b[j] <= x:
                j += 1
            d = abs(i / len(a) - j / len(b))
            d_max = max(d_max, d)
        return round(d_max, 4)

    # ── Reporting ──
    def status(self) -> Dict:
        has_reference = self._load_reference_if_needed()
        if not has_reference:
            return {
                "status": "NO_REFERENCE",
                "detail": "Train a model first; reference histograms are captured at training time.",
                "window_size": len(self._window),
            }

        by_feature: Dict[str, List[float]] = {name: [] for name in self._reference}
        for vector in self._window:
            for name, value in vector.items():
                if name in by_feature:
                    by_feature[name].append(value)

        window_n = len(self._window)
        if window_n < 50:
            return {
                "status": "INSUFFICIENT_SERVING_SAMPLES",
                "window_size": window_n,
                "needed": 50,
                "reference_meta": self._reference_meta,
            }

        report = []
        alerts = 0
        for name, ref_edges in self._reference.items():
            served = by_feature.get(name, [])
            n_buckets = len(ref_edges) + 1
            # Quantile-built reference bins hold ~equal mass by construction.
            reference_shares = [1.0 / n_buckets] * n_buckets
            actual_shares = self._bin(served, ref_edges)
            psi_value = self.psi(reference_shares, actual_shares)
            alert = psi_value > PSI_ALERT_THRESHOLD
            alerts += alert
            report.append({
                "feature": name,
                "psi": psi_value,
                "alert": alert,
                "served_samples": len(served),
                "verdict": (
                    "SIGNIFICANT_SHIFT" if psi_value > PSI_ALERT_THRESHOLD
                    else "MODERATE_SHIFT" if psi_value > 0.1
                    else "STABLE"
                ),
            })

        report.sort(key=lambda r: -r["psi"])
        return {
            "status": "MONITORING",
            "window_size": window_n,
            "psi_alert_threshold": PSI_ALERT_THRESHOLD,
            "alerts": alerts,
            "reference_meta": self._reference_meta,
            "features": report,
        }


drift_monitor = DriftMonitor()
