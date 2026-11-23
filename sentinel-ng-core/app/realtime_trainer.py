"""
Real-time model retraining with an honest champion-challenger.

Labels arrive from analyst resolutions, dispute outcomes and other feedback (POST /v1/admin/ml/feedback).
They join a bounded, time-ordered history. A retrain:

1. Splits the history in time order: the newest 20% is the holdout, the rest trains.
2. Trains *new* challenger models in memory (single classifier and ensemble). The serving models are never
   touched during training, and nothing is written to the governed model files.
3. Scores the serving champions and the challengers on the same holdout.
4. Promotes only a challenger that beats its champion by MIN_IMPROVEMENT_THRESHOLD in F1:
   - outside production, the challenger is swapped in and saved;
   - in production, the challenger is written to a candidate file and registered with model governance
     as a draft. A person approves and deploys it, as model-risk policy requires. Nothing auto-promotes.
"""
import logging
import os
import pickle
import threading
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from .ml_pipeline import FEATURE_NAMES, MODEL_DIR

logger = logging.getLogger("sentinel.ml.retrain")


def _production() -> bool:
    return os.getenv("ENV", "development").lower() == "production"


def _f1(model, X: List[List[float]], y: List[int]) -> Optional[float]:
    """F1 at 0.5 on the holdout; None when the model can't score (e.g. no champion yet)."""
    try:
        predictions = [1 if model.predict_proba(x) > 0.5 else 0 for x in X]
    except Exception:  # noqa: BLE001 - an unscorable champion simply has no baseline
        return None
    tp = sum(1 for p, a in zip(predictions, y) if p == 1 and a == 1)
    fp = sum(1 for p, a in zip(predictions, y) if p == 1 and a == 0)
    fn = sum(1 for p, a in zip(predictions, y) if p == 0 and a == 1)
    precision, recall = tp / max(tp + fp, 1), tp / max(tp + fn, 1)
    return round(2 * precision * recall / max(precision + recall, 1e-9), 4)


class RealtimeTrainer:
    RETRAIN_INTERVAL_HOURS = 24
    MIN_IMPROVEMENT_THRESHOLD = 0.005
    MIN_SAMPLES = 100
    HOLDOUT_FRACTION = 0.2

    def __init__(self):
        from .ensemble_scorer import ensemble_scorer
        from .ml_pipeline import fraud_trainer

        self.trainer = fraud_trainer          # serving champions
        self.ensemble = ensemble_scorer
        self.batch_size = self._int_env("REALTIME_RETRAIN_BATCH_SIZE", 5000)
        self.history: deque = deque(maxlen=self._int_env("REALTIME_HISTORY_MAX", 100_000))
        self.new_since_retrain = 0
        self.last_retrain_time: Optional[datetime] = None
        self.current_model_metrics: dict = {}
        self.last_result: dict = {}
        self.retrain_count = 0
        self._lock = threading.Lock()          # guards history and counters
        self._retrain_lock = threading.Lock()  # one retrain at a time

    @staticmethod
    def _int_env(name: str, default: int) -> int:
        try:
            return max(int(os.getenv(name, str(default))), 1)
        except ValueError:
            return default

    # Kept for callers that read the buffer: the samples not yet used by a retrain.
    @property
    def training_buffer(self) -> List[List[float]]:
        with self._lock:
            return [x for x, _ in list(self.history)[-self.new_since_retrain:]] if self.new_since_retrain else []

    @property
    def is_retraining(self) -> bool:
        return self._retrain_lock.locked()

    def add_labeled_sample(self, features: Dict[str, float], is_fraud: bool):
        """Add one labelled observation; schedules a background retrain when enough new labels arrived."""
        vector = [float(features.get(f, 0.0) or 0.0) for f in FEATURE_NAMES]
        with self._lock:
            self.history.append((vector, 1 if is_fraud else 0))
            self.new_since_retrain += 1
            due = self.new_since_retrain >= self.batch_size
        if not due:
            return None
        if self.is_retraining:
            return {"status": "skipped_retrain_in_progress", "buffer_size": self.new_since_retrain}
        threading.Thread(target=self.retrain, daemon=True).start()
        return {"status": "scheduled", "buffer_size": self.new_since_retrain}

    def should_retrain(self) -> bool:
        if self.new_since_retrain >= self.batch_size:
            return True
        return bool(self.last_retrain_time and datetime.now(timezone.utc) - self.last_retrain_time
                    > timedelta(hours=self.RETRAIN_INTERVAL_HOURS))

    def retrain(self, force: bool = False) -> dict:
        if not self._retrain_lock.acquire(blocking=False):
            return {"status": "skipped", "reason": "Retrain already in progress"}
        try:
            result = self._retrain(force)
        except Exception as exc:  # noqa: BLE001 - a failed retrain leaves the champions serving
            logger.error("[RETRAIN] Training failed: %s", exc)
            result = {"status": "failed", "error": str(exc)}
        finally:
            self._retrain_lock.release()
        self.last_result = result
        return result

    def _retrain(self, force: bool) -> dict:
        from .ensemble_scorer import EnsembleScorer
        from .ml_pipeline import FraudModelTrainer

        with self._lock:
            samples = list(self.history)
            used = self.new_since_retrain
        if len(samples) < self.MIN_SAMPLES and not force:
            return {"status": "skipped", "reason": "Insufficient data", "buffer_size": len(samples)}
        cut = int(len(samples) * (1 - self.HOLDOUT_FRACTION))
        X_train, y_train = [x for x, _ in samples[:cut]], [y for _, y in samples[:cut]]
        X_test, y_test = [x for x, _ in samples[cut:]], [y for _, y in samples[cut:]]
        if len(set(y_train)) < 2 or 1 not in y_test:
            return {"status": "skipped", "reason": "Need both classes in training and fraud in the holdout",
                    "buffer_size": len(samples)}

        started = time.time()
        single = FraudModelTrainer()
        single.train(X_train, y_train, test_size=0.0, data_source="realtime_feedback", persist=False)
        ensemble = EnsembleScorer()
        ensemble.train(X_train, y_train, persist=False)

        scores = {
            "single": (_f1(self.trainer, X_test, y_test), _f1(single, X_test, y_test)),
            "ensemble": (_f1(self.ensemble, X_test, y_test), _f1(ensemble, X_test, y_test)),
        }
        gains = {kind: (challenger or 0.0) - (champion or 0.0) for kind, (champion, challenger) in scores.items()}
        best = max(gains, key=gains.get)
        promote = gains[best] > self.MIN_IMPROVEMENT_THRESHOLD
        challenger = single if best == "single" else ensemble
        outcome = "not_promoted"
        candidate = None
        if promote and _production():
            candidate = self._register_candidate(best, challenger, scores[best][1], len(X_train))
            outcome = "pending_approval"
        elif promote:
            self._swap_in(best, challenger)
            outcome = "promoted"
        if promote:
            self.current_model_metrics = {"model": best, "f1_score": scores[best][1], "holdout": len(y_test)}

        with self._lock:
            self.new_since_retrain = max(self.new_since_retrain - used, 0)
        self.last_retrain_time = datetime.now(timezone.utc)
        self.retrain_count += 1
        logger.info("[RETRAIN] %s: best=%s gain=%.4f", outcome, best, gains[best])
        return {
            "status": "success", "outcome": outcome, "promoted": outcome == "promoted",
            "best_model": best, "candidate_artifact": candidate,
            "champion_f1": scores[best][0], "challenger_f1": scores[best][1],
            "single": {"champion_f1": scores["single"][0], "challenger_f1": scores["single"][1]},
            "ensemble": {"champion_f1": scores["ensemble"][0], "challenger_f1": scores["ensemble"][1]},
            "training_samples": len(X_train), "holdout_samples": len(X_test),
            "training_duration_s": round(time.time() - started, 2), "retrain_count": self.retrain_count,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    def _swap_in(self, kind: str, challenger) -> None:
        """Development: the challenger becomes the serving model, then is saved as usual."""
        if kind == "single":
            for attr in ("model", "model_type", "metrics", "data_source", "trained_at"):
                setattr(self.trainer, attr, getattr(challenger, attr))
            self.trainer._save_model()
        else:
            self.ensemble.__dict__.update(challenger.__dict__)
            self.ensemble._save()

    @staticmethod
    def _register_candidate(kind: str, challenger, f1: Optional[float], samples: int) -> str:
        """Production: write the challenger beside the live model and register it as a draft."""
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
        path = MODEL_DIR / f"candidate_{kind}_{stamp}.pkl"
        # The same shapes the serving loaders read (FraudModelTrainer._load_model, EnsembleScorer._load)
        payload = ({"model": challenger.model, "type": challenger.model_type, "data_source": "realtime_feedback"}
                   if kind == "single" else
                   {"forest": challenger.forest, "neural": challenger.neural, "logistic": challenger.logistic,
                    "primary": challenger.primary_model, "metrics": challenger.metrics})
        with open(path, "wb") as handle:
            pickle.dump(payload, handle)
        os.chmod(path, 0o600)
        from .model_governance import model_governance

        model_governance.register(name="ml_classifier" if kind == "single" else "ensemble", artifact_path=path,
                                  algorithm=kind, dataset_source="realtime_feedback", dataset_samples=samples,
                                  metrics={"holdout_f1": f1}, notes="real-time challenger: approve, then deploy",
                                  created_by="realtime_trainer")
        return str(path)

    def detect_concept_drift(self, recent_predictions: List[float], recent_labels: List[int]) -> dict:
        if len(recent_predictions) < 50:
            return {"drift_detected": False, "reason": "Insufficient samples"}
        predictions = [1 if p > 0.5 else 0 for p in recent_predictions]
        tp = sum(1 for p, a in zip(predictions, recent_labels) if p == 1 and a == 1)
        fp = sum(1 for p, a in zip(predictions, recent_labels) if p == 1 and a == 0)
        fn = sum(1 for p, a in zip(predictions, recent_labels) if p == 0 and a == 1)
        precision, recall = tp / max(tp + fp, 1), tp / max(tp + fn, 1)
        recent_f1 = 2 * precision * recall / max(precision + recall, 0.001)
        baseline = self.current_model_metrics.get("f1_score")
        if baseline is None:
            return {"drift_detected": False, "reason": "No measured baseline yet", "recent_f1": round(recent_f1, 4)}
        magnitude = baseline - recent_f1
        result = {"drift_detected": magnitude > 0.10, "recent_f1": round(recent_f1, 4),
                  "baseline_f1": round(baseline, 4), "drift_magnitude": round(magnitude, 4)}
        if result["drift_detected"]:
            logger.warning("[RETRAIN] Concept drift: F1 dropped %.2f", magnitude)
            result["action"] = "EMERGENCY_RETRAIN_RECOMMENDED"
        return result

    def get_status(self) -> dict:
        return {
            "buffer_size": self.new_since_retrain, "history_size": len(self.history),
            "batch_threshold": self.batch_size, "retrain_count": self.retrain_count,
            "retraining": self.is_retraining,
            "last_retrain": self.last_retrain_time.isoformat() if self.last_retrain_time else None,
            "current_metrics": self.current_model_metrics, "last_result": self.last_result,
            "next_retrain_due": self.should_retrain(),
            "promotion": "governance approval (production)" if _production() else "automatic (development)",
        }


realtime_trainer = RealtimeTrainer()
