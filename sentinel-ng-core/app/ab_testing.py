"""
A/B Testing Harness for ML Model Canary Deployments
Supports gradual rollout of new models with:
- Traffic splitting (champion vs challenger)
- Real-time metric comparison
- Automatic rollback on degradation
- Statistical significance testing
"""
import math
import random
import time
import logging
from typing import Dict, List, Tuple, Optional
from datetime import datetime, timezone
from enum import Enum

logger = logging.getLogger("sentinel.ml.abtest")


class ExperimentStatus(str, Enum):
    DRAFT = "DRAFT"
    RUNNING = "RUNNING"
    CONCLUDED = "CONCLUDED"
    ROLLED_BACK = "ROLLED_BACK"


class ModelVariant:
    """Represents one variant (champion or challenger) in an A/B test."""

    def __init__(self, name: str, model_type: str, traffic_pct: float):
        self.name = name
        self.model_type = model_type
        self.traffic_pct = traffic_pct

        # Metrics
        self.predictions: List[float] = []
        self.labels: List[int] = []
        self.latencies_ms: List[float] = []
        self.total_requests = 0
        self.error_count = 0

    def record_prediction(self, prediction: float, label: Optional[int] = None,
                          latency_ms: float = 0.0):
        """Record a prediction and optional ground truth label."""
        self.predictions.append(prediction)
        self.latencies_ms.append(latency_ms)
        self.total_requests += 1
        if label is not None:
            self.labels.append(label)

    def get_metrics(self) -> dict:
        """Calculate current performance metrics."""
        if not self.predictions:
            return {"status": "no_data"}

        avg_prediction = sum(self.predictions) / len(self.predictions)
        avg_latency = sum(self.latencies_ms) / len(self.latencies_ms) if self.latencies_ms else 0

        metrics = {
            "name": self.name,
            "model_type": self.model_type,
            "traffic_pct": self.traffic_pct,
            "total_requests": self.total_requests,
            "avg_prediction": round(avg_prediction, 4),
            "avg_latency_ms": round(avg_latency, 2),
            "error_rate": round(self.error_count / max(self.total_requests, 1), 4),
        }

        # If we have labels, calculate accuracy metrics
        if self.labels:
            binary_preds = [1 if p > 0.5 else 0 for p in self.predictions[:len(self.labels)]]
            tp = sum(1 for p, a in zip(binary_preds, self.labels) if p == 1 and a == 1)
            fp = sum(1 for p, a in zip(binary_preds, self.labels) if p == 1 and a == 0)
            fn = sum(1 for p, a in zip(binary_preds, self.labels) if p == 0 and a == 1)
            tn = sum(1 for p, a in zip(binary_preds, self.labels) if p == 0 and a == 0)

            precision = tp / max(tp + fp, 1)
            recall = tp / max(tp + fn, 1)
            f1 = 2 * precision * recall / max(precision + recall, 0.001)

            metrics.update({
                "labeled_samples": len(self.labels),
                "precision": round(precision, 4),
                "recall": round(recall, 4),
                "f1_score": round(f1, 4),
                "accuracy": round((tp + tn) / max(len(self.labels), 1), 4),
            })

        return metrics


class Experiment:
    """An A/B test experiment comparing two model variants."""

    def __init__(self, experiment_id: str, champion: ModelVariant,
                 challenger: ModelVariant, auto_rollback: bool = True):
        self.experiment_id = experiment_id
        self.champion = champion
        self.challenger = challenger
        self.auto_rollback = auto_rollback
        self.status = ExperimentStatus.DRAFT
        self.created_at = datetime.now(timezone.utc).isoformat()
        self.started_at: Optional[str] = None
        self.concluded_at: Optional[str] = None
        self.winner: Optional[str] = None

    def start(self):
        """Start the experiment."""
        self.status = ExperimentStatus.RUNNING
        self.started_at = datetime.now(timezone.utc).isoformat()
        logger.info(f"[A/B] Experiment {self.experiment_id} STARTED: "
                     f"{self.champion.name} ({self.champion.traffic_pct}%) vs "
                     f"{self.challenger.name} ({self.challenger.traffic_pct}%)")

    def route_traffic(self) -> str:
        """Determine which variant should handle this request."""
        if self.status != ExperimentStatus.RUNNING:
            return self.champion.name

        if random.random() * 100 < self.challenger.traffic_pct:
            return self.challenger.name
        return self.champion.name

    def check_auto_rollback(self) -> bool:
        """
        Check if the challenger should be automatically rolled back.
        Triggers on: latency spike, error rate spike, or F1 drop.
        """
        if not self.auto_rollback or self.status != ExperimentStatus.RUNNING:
            return False

        champ_metrics = self.champion.get_metrics()
        chall_metrics = self.challenger.get_metrics()

        if chall_metrics.get("status") == "no_data":
            return False

        # Rollback if challenger latency is 2x champion
        champ_lat = champ_metrics.get("avg_latency_ms", 1)
        chall_lat = chall_metrics.get("avg_latency_ms", 1)
        if champ_lat > 0 and chall_lat > champ_lat * 2:
            logger.warning(f"[A/B] ROLLBACK: Challenger latency {chall_lat:.0f}ms > 2x champion {champ_lat:.0f}ms")
            self._rollback("latency_spike")
            return True

        # Rollback if challenger error rate > 5%
        if chall_metrics.get("error_rate", 0) > 0.05:
            logger.warning(f"[A/B] ROLLBACK: Challenger error rate {chall_metrics['error_rate']:.2%}")
            self._rollback("error_rate_spike")
            return True

        # Rollback if F1 drops >15% below champion
        champ_f1 = champ_metrics.get("f1_score", 0)
        chall_f1 = chall_metrics.get("f1_score", 0)
        if champ_f1 > 0 and chall_f1 > 0 and chall_f1 < champ_f1 * 0.85:
            logger.warning(f"[A/B] ROLLBACK: Challenger F1 {chall_f1:.4f} < 85% of champion {champ_f1:.4f}")
            self._rollback("f1_degradation")
            return True

        return False

    def _rollback(self, reason: str):
        """Rollback to champion."""
        self.status = ExperimentStatus.ROLLED_BACK
        self.concluded_at = datetime.now(timezone.utc).isoformat()
        self.winner = self.champion.name
        logger.info(f"[A/B] Experiment {self.experiment_id} ROLLED BACK (reason: {reason})")

    def conclude(self, min_samples: int = 100) -> dict:
        """
        Conclude the experiment with a winner determination.
        Uses a simple z-test for statistical significance.
        """
        champ = self.champion.get_metrics()
        chall = self.challenger.get_metrics()

        if chall.get("total_requests", 0) < min_samples:
            return {"status": "insufficient_data", "min_samples": min_samples}

        # Determine winner by F1 if available, else by average prediction stability
        champ_score = champ.get("f1_score", champ.get("avg_prediction", 0.5))
        chall_score = chall.get("f1_score", chall.get("avg_prediction", 0.5))

        # Statistical significance (simplified z-test approximation)
        n1 = champ.get("total_requests", 1)
        n2 = chall.get("total_requests", 1)
        p1, p2 = champ_score, chall_score
        p_pool = (p1 * n1 + p2 * n2) / (n1 + n2)
        se = math.sqrt(p_pool * (1 - p_pool) * (1/n1 + 1/n2)) if 0 < p_pool < 1 else 0.01
        z_score = (p2 - p1) / max(se, 0.001)

        significant = abs(z_score) > 1.96  # 95% confidence

        if chall_score > champ_score and significant:
            self.winner = self.challenger.name
        else:
            self.winner = self.champion.name

        self.status = ExperimentStatus.CONCLUDED
        self.concluded_at = datetime.now(timezone.utc).isoformat()

        result = {
            "experiment_id": self.experiment_id,
            "winner": self.winner,
            "champion_score": round(champ_score, 4),
            "challenger_score": round(chall_score, 4),
            "z_score": round(z_score, 4),
            "statistically_significant": significant,
            "champion_metrics": champ,
            "challenger_metrics": chall,
        }

        logger.info(f"[A/B] Experiment {self.experiment_id} CONCLUDED: winner={self.winner} "
                     f"(z={z_score:.2f}, significant={significant})")
        return result


class ABTestingService:
    """
    Manages multiple A/B test experiments for model deployment.
    """

    def __init__(self):
        self.experiments: Dict[str, Experiment] = {}

    def create_experiment(self, experiment_id: str,
                          champion_name: str = "current_model",
                          champion_type: str = "ensemble",
                          challenger_name: str = "new_model",
                          challenger_type: str = "lstm",
                          challenger_traffic_pct: float = 10.0,
                          auto_rollback: bool = True) -> dict:
        """Create a new A/B test experiment."""
        champion = ModelVariant(champion_name, champion_type,
                                100 - challenger_traffic_pct)
        challenger = ModelVariant(challenger_name, challenger_type,
                                  challenger_traffic_pct)

        experiment = Experiment(experiment_id, champion, challenger, auto_rollback)
        experiment.start()
        self.experiments[experiment_id] = experiment

        return {
            "experiment_id": experiment_id,
            "status": "RUNNING",
            "champion": {"name": champion_name, "traffic": f"{100 - challenger_traffic_pct}%"},
            "challenger": {"name": challenger_name, "traffic": f"{challenger_traffic_pct}%"},
        }

    def route_request(self, experiment_id: str) -> str:
        """Get the variant name that should handle this request."""
        exp = self.experiments.get(experiment_id)
        if not exp:
            return "champion"
        return exp.route_traffic()

    def record_result(self, experiment_id: str, variant_name: str,
                      prediction: float, label: Optional[int] = None,
                      latency_ms: float = 0.0):
        """Record a prediction result for a variant."""
        exp = self.experiments.get(experiment_id)
        if not exp:
            return

        variant = exp.champion if variant_name == exp.champion.name else exp.challenger
        variant.record_prediction(prediction, label, latency_ms)

        # Check auto-rollback
        exp.check_auto_rollback()

    def get_experiment_status(self, experiment_id: str) -> dict:
        """Get current experiment status and metrics."""
        exp = self.experiments.get(experiment_id)
        if not exp:
            return {"error": "Experiment not found"}

        return {
            "experiment_id": exp.experiment_id,
            "status": exp.status,
            "created_at": exp.created_at,
            "started_at": exp.started_at,
            "concluded_at": exp.concluded_at,
            "winner": exp.winner,
            "champion": exp.champion.get_metrics(),
            "challenger": exp.challenger.get_metrics(),
        }

    def conclude_experiment(self, experiment_id: str) -> dict:
        """Conclude an experiment and determine the winner."""
        exp = self.experiments.get(experiment_id)
        if not exp:
            return {"error": "Experiment not found"}
        return exp.conclude()

    def list_experiments(self) -> List[dict]:
        """List all experiments."""
        return [
            {
                "experiment_id": exp.experiment_id,
                "status": exp.status,
                "winner": exp.winner,
                "champion": exp.champion.name,
                "challenger": exp.challenger.name,
            }
            for exp in self.experiments.values()
        ]


# Singleton
ab_testing = ABTestingService()
