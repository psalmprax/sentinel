"""
Real-Time Model Retraining Service
Continuously improves ML models by consuming labeled transaction data
from the Kafka durable stream.
"""
import logging
import time
from typing import Dict, List, Optional
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .ml_pipeline import FraudModelTrainer, FEATURE_NAMES, MODEL_DIR
from .ensemble_scorer import EnsembleScorer
from .feature_engineering import feature_extractor

logger = logging.getLogger("sentinel.ml.retrain")


class RealtimeTrainer:
    """
    Continuous model improvement engine.
    
    Workflow:
    1. Consumes labeled transactions from Kafka (sentinel.transactions)
    2. Accumulates training buffer until threshold is met
    3. Retrains model ensemble with combined old + new data
    4. Evaluates against holdout set
    5. Promotes new model if metrics improve (champion-challenger pattern)
    
    Retraining Triggers:
    - Buffer reaches BATCH_SIZE samples
    - Scheduled (every RETRAIN_INTERVAL hours)
    - Manual trigger via admin API
    - Concept drift detected (performance degradation)
    """

    BATCH_SIZE = 5000  # Retrain when buffer reaches this size
    RETRAIN_INTERVAL_HOURS = 24
    MIN_IMPROVEMENT_THRESHOLD = 0.005  # Must improve F1 by at least 0.5%

    def __init__(self):
        import os as _os
        self.training_buffer: List[Dict] = []
        self.label_buffer: List[int] = []
        self.last_retrain_time: Optional[datetime] = None
        self.current_model_metrics: dict = {}
        self.retrain_count: int = 0
        self.is_retraining: bool = False
        # Serve-and-train share ONE model instance: a promoted challenger must
        # be the model that actually answers score_transaction() calls.
        from .ml_pipeline import FraudModelTrainer, fraud_trainer
        from .ensemble_scorer import ensemble_scorer as _shared_ensemble
        self.trainer = fraud_trainer          # serving singleton: promotions go live instantly
        self.ensemble = _shared_ensemble      # same for the ensemble champion
        try:
            self.batch_size = int(_os.getenv("REALTIME_RETRAIN_BATCH_SIZE", "5000"))
        except ValueError:
            self.batch_size = 5000

    def add_labeled_sample(
        self,
        features: Dict[str, float],
        is_fraud: bool,
    ):
        """
        Add a labeled transaction observation to the training buffer.
        Labels come from:
        - Analyst case resolutions (confirmed fraud / false positive)
        - Customer dispute outcomes (claim approved = fraud)
        - Automated feedback loops (3DS authentication failures)
        """
        feature_vector = [features.get(f, 0.0) for f in FEATURE_NAMES]
        self.training_buffer.append(feature_vector)
        self.label_buffer.append(1 if is_fraud else 0)

        # Auto-trigger retraining off the request path when the buffer is full.
        if len(self.training_buffer) >= self.batch_size:
            import threading
            logger.info(
                f"[RETRAIN] Buffer full ({len(self.training_buffer)} samples). Scheduling background retrain..."
            )
            if not self.is_retraining:
                self.is_retraining = True
                thread = threading.Thread(target=self._retrain_and_release, daemon=True)
                thread.start()
                return {"status": "scheduled", "buffer_size": len(self.training_buffer)}
            return {"status": "skipped_retrain_in_progress", "buffer_size": len(self.training_buffer)}

        return None

    def _retrain_and_release(self):
        try:
            self.retrain()
        finally:
            self.is_retraining = False

    def should_retrain(self) -> bool:
        """Check if retraining is due based on schedule or buffer size."""
        if len(self.training_buffer) >= self.batch_size:
            return True

        if self.last_retrain_time:
            elapsed = datetime.now(timezone.utc) - self.last_retrain_time
            if elapsed > timedelta(hours=self.RETRAIN_INTERVAL_HOURS):
                return True

        return False

    def retrain(self, force: bool = False) -> dict:
        """
        Execute the retraining pipeline with champion-challenger validation.
        
        Returns metrics comparison between old and new model.
        """
        if not force and len(self.training_buffer) < 100:
            return {"status": "skipped", "reason": "Insufficient data", "buffer_size": len(self.training_buffer)}

        logger.info(f"[RETRAIN] Starting retraining with {len(self.training_buffer)} new samples...")

        X = self.training_buffer.copy()
        y = self.label_buffer.copy()

        # Champion: current model metrics
        champion_metrics = self.current_model_metrics.copy()

        # Train challenger
        start_time = time.time()
        try:
            # Train single model
            challenger_metrics = self.trainer.train(X, y, data_source="realtime_feedback")

            # Train ensemble
            ensemble_metrics = self.ensemble.train(X, y)

            training_duration = time.time() - start_time

            # Champion-Challenger comparison
            champion_f1 = champion_metrics.get("f1_score", 0.0)
            challenger_f1 = challenger_metrics.get("f1_score", 0.0)
            ensemble_f1 = ensemble_metrics.get("f1_score", 0.0)

            # Best model wins
            best_f1 = max(challenger_f1, ensemble_f1)
            best_model = "single" if challenger_f1 > ensemble_f1 else "ensemble"

            promoted = False
            if best_f1 > champion_f1 + self.MIN_IMPROVEMENT_THRESHOLD:
                self.current_model_metrics = challenger_metrics if best_model == "single" else ensemble_metrics
                promoted = True
                if best_model == "single":
                    # Persist so restarted workers serve the promoted challenger too.
                    try:
                        self.trainer._save_model()
                    except Exception as save_exc:
                        logger.error(f"[RETRAIN] Failed to persist promoted model: {save_exc}")
                logger.info(f"[RETRAIN] Challenger PROMOTED: F1 {champion_f1:.4f} → {best_f1:.4f} ({best_model})")
            else:
                logger.info(f"[RETRAIN] Challenger NOT promoted: F1 {best_f1:.4f} vs champion {champion_f1:.4f}")

            # Clear buffer
            self.training_buffer.clear()
            self.label_buffer.clear()
            self.last_retrain_time = datetime.now(timezone.utc)
            self.retrain_count += 1

            result = {
                "status": "success",
                "promoted": promoted,
                "best_model": best_model,
                "champion_f1": champion_f1,
                "challenger_f1": challenger_f1,
                "ensemble_f1": ensemble_f1,
                "best_f1": best_f1,
                "training_samples": len(X),
                "training_duration_s": round(training_duration, 2),
                "retrain_count": self.retrain_count,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }

        except Exception as e:
            logger.error(f"[RETRAIN] Training failed: {e}")
            result = {"status": "failed", "error": str(e)}

        return result

    def detect_concept_drift(self, recent_predictions: List[float], recent_labels: List[int]) -> dict:
        """
        Detects concept drift by comparing recent model performance
        against historical baseline.
        
        If recent F1 drops below threshold, triggers emergency retraining.
        """
        if len(recent_predictions) < 50:
            return {"drift_detected": False, "reason": "Insufficient samples"}

        predictions = [1 if p > 0.5 else 0 for p in recent_predictions]
        tp = sum(1 for p, a in zip(predictions, recent_labels) if p == 1 and a == 1)
        fp = sum(1 for p, a in zip(predictions, recent_labels) if p == 1 and a == 0)
        fn = sum(1 for p, a in zip(predictions, recent_labels) if p == 0 and a == 1)

        precision = tp / max(tp + fp, 1)
        recall = tp / max(tp + fn, 1)
        recent_f1 = 2 * precision * recall / max(precision + recall, 0.001)

        baseline_f1 = self.current_model_metrics.get("f1_score", 0.8)
        drift_magnitude = baseline_f1 - recent_f1

        drift_detected = drift_magnitude > 0.10  # 10% F1 drop = drift

        result = {
            "drift_detected": drift_detected,
            "recent_f1": round(recent_f1, 4),
            "baseline_f1": round(baseline_f1, 4),
            "drift_magnitude": round(drift_magnitude, 4),
        }

        if drift_detected:
            logger.warning(f"[RETRAIN] CONCEPT DRIFT DETECTED: F1 dropped {drift_magnitude:.2%}")
            result["action"] = "EMERGENCY_RETRAIN_RECOMMENDED"

        return result

    def get_status(self) -> dict:
        """Returns current retraining service status."""
        return {
            "buffer_size": len(self.training_buffer),
            "batch_threshold": self.batch_size,
            "retrain_count": self.retrain_count,
            "last_retrain": self.last_retrain_time.isoformat() if self.last_retrain_time else None,
            "current_metrics": self.current_model_metrics,
            "next_retrain_due": self.should_retrain(),
        }


# Singleton
realtime_trainer = RealtimeTrainer()
