"""
Behavioral Biometrics
=====================
Continuous authentication from how a user interacts — keystroke dwell and
flight times, pointer/touch cadence, swipe velocity. Unlike voice/face
biometrics, the raw input here is event *timing data* computed on-device
from user interaction events; the server derives statistics itself rather
than trusting client-asserted verdicts.

Baselines are built incrementally per account (Welford online variance).
Analysis before a baseline exists returns an explicit
BEHAVIOR_BASELINE_NOT_ESTABLISHED result — never a fabricated verdict.
"""
import logging
import math
import os
from datetime import datetime, timezone
from typing import Dict, List, Optional

from sqlmodel import Field, SQLModel

logger = logging.getLogger("sentinel.behavioral")

# A baseline needs this many separate sessions (one long session is one person on one day).
MIN_SAMPLES_FOR_BASELINE = int(os.getenv("BEHAVIOR_MIN_SESSIONS", os.getenv("BEHAVIOR_MIN_SAMPLES", "5")))
ANOMALY_Z_THRESHOLD = float(os.getenv("BEHAVIOR_ANOMALY_Z", "3.0"))

# metric key -> (telemetry field with raw samples)
METRIC_FIELDS = {
    "keystroke_dwell_ms": "keystroke_dwell_ms",
    "keystroke_flight_ms": "keystroke_flight_ms",
    "pointer_speed_px_s": "pointer_speed_px_s",
    "swipe_velocity_px_s": "swipe_velocity_px_s",
}


from .tenancy import by_account, account_key_index

class BehaviorProfile(SQLModel, table=True):
    """Incremental per-account behavioral baseline (Welford statistics)."""
    __tablename__ = "behavior_profile"
    __table_args__ = (account_key_index("behavior_profile"),)

    id: Optional[int] = Field(default=None, primary_key=True)
    account_id: str = Field(index=True)
    sample_count: int = 0
    # JSON-encoded {metric: [mean, M2]} Welford accumulators
    stats_json: str = "{}"
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)

def _robust_stats(samples: List[float]) -> Optional[Dict[str, float]]:
    """Median/MAD-based center and spread — robust to single-session outliers."""
    if not samples:
        return None
    ordered = sorted(s for s in samples if s is not None and math.isfinite(s))
    n = len(ordered)
    if n < 3:
        return None

    def median(values: List[float]) -> float:
        mid = len(values) // 2
        return values[mid] if len(values) % 2 else (values[mid - 1] + values[mid]) / 2

    med = median(ordered)
    # Deviations of a sorted list are V-shaped, not sorted: re-sort before
    # taking their median or MAD collapses to ~0 for any spread-out data.
    mad = median(sorted(abs(v - med) for v in ordered))
    # MAD-to-sigma consistency scaling for normal-ish distributions
    sigma = max(mad * 1.4826, 1e-9)
    return {"median": med, "sigma": sigma, "n": n}


class BehavioralBiometricsService:
    """Builds baselines from raw interaction telemetry; scores deviations."""

    @staticmethod
    def _extract_metrics(telemetry: Dict) -> Dict[str, List[float]]:
        metrics = {}
        for key in METRIC_FIELDS:
            raw = telemetry.get(key)
            if isinstance(raw, list):
                cleaned = []
                for v in raw[:500]:
                    try:
                        f = float(v)
                        if math.isfinite(f) and f >= 0:
                            cleaned.append(f)
                    except (TypeError, ValueError):
                        continue
                if cleaned:
                    metrics[key] = cleaned
        return metrics

    def ingest_session(self, session_id: str, account_id: str, telemetry: Dict) -> Dict:
        """
        Fold one session's raw timing samples into the account baseline.

        Baseline storage uses median/MAD per metric (robust statistics),
        recomputed over a bounded recent-sample buffer kept alongside.
        """
        metrics = self._extract_metrics(telemetry)
        if not metrics or not account_id:
            return {
                "status": "INSUFFICIENT_TELEMETRY",
                "accepted_metrics": sorted(metrics.keys()),
                "sample_count": 0,
            }

        from sqlmodel import Session, select
        from .database import engine
        import json

        with Session(engine) as db:
            profile = by_account(db, BehaviorProfile, account_id)
            buffer: Dict[str, List[float]] = {}
            sessions = 0
            if profile is not None:
                try:
                    stored = json.loads(profile.stats_json)
                    buffer = stored.get("recent", {})
                    sessions = int(stored.get("sessions", 0))
                    if not isinstance(buffer, dict):
                        buffer = {}
                except (ValueError, TypeError):
                    buffer = {}
            sessions += 1

            for key, samples in metrics.items():
                recent = list(buffer.get(key, []))[-200:]  # bounded recency window
                recent.extend(samples)
                buffer[key] = recent[-500:]

            stats = {}
            total_samples = 0
            for key, recent in buffer.items():
                s = _robust_stats(recent)
                if s:
                    stats[key] = {"median": round(s["median"], 4), "sigma": round(s["sigma"], 4), "n": s["n"]}
                    total_samples += s["n"]

            if profile is None:
                profile = BehaviorProfile(account_id=account_id)
            profile.stats_json = json.dumps({"stats": stats, "recent": buffer, "sessions": sessions})
            profile.sample_count = sum(len(v) for v in buffer.values())
            profile.updated_at = datetime.now(timezone.utc).isoformat()
            db.add(profile)
            db.commit()
            total_samples = profile.sample_count

        return {
            "status": "BASELINE_UPDATED",
            "session_id": session_id,
            "account_id": account_id,
            "metrics_seen": sorted(metrics.keys()),
            "baseline_active": self._baseline_active(stats, sessions),
            "sessions_observed": sessions,
            "total_samples": total_samples,
        }

    @staticmethod
    def _baseline_active(stats: Dict, sessions: int) -> bool:
        """Enough separate sessions, each metric with enough samples. Counting keystrokes instead
        of sessions would let one session of a few keystrokes become the baseline."""
        if not stats:
            return False
        return sessions >= MIN_SAMPLES_FOR_BASELINE and min(s["n"] for s in stats.values()) >= MIN_SAMPLES_FOR_BASELINE

    def analyze(self, account_id: str, telemetry: Dict) -> Dict:
        """
        Compare live session telemetry against the account baseline using
        robust z-scores (|x - median| / MAD-sigma). Returns an explicit
        unavailable result when no usable baseline exists.
        """
        metrics = self._extract_metrics(telemetry)

        from sqlmodel import Session
        from .database import engine
        import json

        stats: Dict = {}
        sessions = 0
        with Session(engine) as db:
            profile = by_account(db, BehaviorProfile, account_id)
            if profile is not None:
                try:
                    stored = json.loads(profile.stats_json)
                    stats = stored.get("stats", {})
                    sessions = int(stored.get("sessions", 0))
                except (ValueError, TypeError):
                    stats = {}

        if not self._baseline_active(stats, sessions):
            return {
                "account_id": account_id,
                "available": False,
                "status": "BEHAVIOR_BASELINE_NOT_ESTABLISHED",
                "risk_score": 0.0,
                "flags": [],
                "recommendation": "CONTINUE_WITH_OTHER_SIGNALS",
                "samples_needed": MIN_SAMPLES_FOR_BASELINE,
            }

        deviations = []
        flags = []
        contributions = {}
        for key, samples in metrics.items():
            base = stats.get(key)
            if not base or base.get("sigma") in (None, 0):
                continue
            session_median = sorted(samples)[len(samples) // 2]
            z = abs(session_median - base["median"]) / base["sigma"]
            contributions[key] = round(z, 2)
            if z >= ANOMALY_Z_THRESHOLD:
                deviations.append((key, z))
                flags.append(f"BEHAVIORAL_DEVIATION_{key.upper()}")

        max_z = max(contributions.values()) if contributions else 0.0
        risk_score = min(100.0, (max_z / ANOMALY_Z_THRESHOLD) * 60.0 + (len(deviations) * 15))

        return {
            "account_id": account_id,
            "available": True,
            "status": "ANALYZED",
            "risk_score": round(risk_score, 1),
            "flags": flags,
            "deviation_z_scores": dict(sorted(contributions.items(), key=lambda kv: -kv[1])),
            "anomalous_metrics": [k for k, _ in deviations],
            "baseline_metrics": sorted(stats.keys()),
            "recommendation": (
                "STEP_UP_AUTHENTICATION" if risk_score > 70
                else "FLAG_FOR_REVIEW" if risk_score > 40
                else "ALLOW"
            ),
        }


behavioral_biometrics = BehavioralBiometricsService()
