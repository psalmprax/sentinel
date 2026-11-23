"""
ML Training Pipeline for SentinelNG Fraud Detection
Trains an XGBoost gradient-boosted classifier on transaction data.
Supports synthetic data generation for bootstrapping.
"""
import os
import time
import json
import math
import random
import logging
import pickle
from typing import Dict, List, Tuple, Optional
from datetime import datetime, timedelta, timezone
from pathlib import Path

logger = logging.getLogger("sentinel.ml.pipeline")

# Model storage path
MODEL_DIR = Path(os.getenv("MODEL_DIR", "/tmp/sentinel_models"))  # nosec B108 - development default; production config refuses /tmp (app/config.py)
MODEL_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
MODEL_PATH = MODEL_DIR / "fraud_classifier_v1.pkl"
METADATA_PATH = MODEL_DIR / "model_metadata.json"

# Feature names (must match feature_engineering.py output)
FEATURE_NAMES = [
    "amount", "amount_log", "amount_normalized", "is_round_amount",
    "is_small_test", "is_large", "channel_code", "is_card_not_present",
    "currency_risk", "hour_of_day", "hour_sin", "hour_cos", "day_of_week",
    "is_weekend", "is_night", "is_business_hours", "is_month_end",
    "is_month_start", "withdrawal_deposit_ratio", "projected_ratio_after_txn",
    "is_ratio_spike", "amount_deviation_from_avg", "account_status_risk",
    "is_dormant_account", "is_high_velocity", "has_location", "has_ip",
    "ip_changed", "is_cross_border", "distance_from_home_km",
    "regional_risk_score", "has_imei", "has_device_fp", "imei_changed",
    "device_changed", "both_device_and_ip_changed", "is_self_transfer",
    "is_new_recipient", "has_terminal", "is_blacklisted_terminal",
]


class SyntheticDataGenerator:
    """
    Generates realistic synthetic training data for bootstrapping the model
    when real transaction data is insufficient.
    
    Fraud prevalence is set to ~3% which mirrors real banking fraud rates.
    """

    def __init__(self, n_samples: int = 50000, fraud_ratio: float = 0.03):
        self.n_samples = n_samples
        self.fraud_ratio = fraud_ratio
        self.n_fraud = int(n_samples * fraud_ratio)
        self.n_legit = n_samples - self.n_fraud

    def _generate_legit_sample(self) -> Tuple[Dict[str, float], int]:
        """Generate a feature vector for a legitimate transaction."""
        hour = random.choice([9, 10, 11, 12, 13, 14, 15, 16, 17])
        amount = random.lognormvariate(8, 1.5)  # Most txns between 1k-50k NGN
        amount = min(amount, 2_000_000)

        features = {
            "amount": amount,
            "amount_log": math.log1p(amount),
            "amount_normalized": min(amount / 1_000_000, 1.0),
            "is_round_amount": 1.0 if amount % 1000 < 10 else 0.0,
            "is_small_test": 0.0,
            "is_large": 1.0 if amount > 500_000 else 0.0,
            "channel_code": float(random.choice([0, 1, 2, 5])),
            "is_card_not_present": float(random.random() < 0.4),
            "currency_risk": 0.0,  # NGN
            "hour_of_day": float(hour),
            "hour_sin": math.sin(2 * math.pi * hour / 24),
            "hour_cos": math.cos(2 * math.pi * hour / 24),
            "day_of_week": float(random.randint(0, 4)),  # Weekdays
            "is_weekend": 0.0,
            "is_night": 0.0,
            "is_business_hours": 1.0,
            "is_month_end": float(random.random() < 0.2),
            "is_month_start": float(random.random() < 0.2),
            "withdrawal_deposit_ratio": random.uniform(0.3, 1.2),
            "projected_ratio_after_txn": random.uniform(0.3, 1.5),
            "is_ratio_spike": 0.0,
            "amount_deviation_from_avg": random.uniform(0, 1.5),
            "account_status_risk": 0.0,
            "is_dormant_account": 0.0,
            "is_high_velocity": float(random.random() < 0.1),
            "has_location": 1.0,
            "has_ip": 1.0,
            "ip_changed": float(random.random() < 0.1),
            "is_cross_border": 0.0,
            "distance_from_home_km": random.uniform(0, 0.05),
            "regional_risk_score": random.uniform(0.1, 0.3),
            "has_imei": float(random.random() < 0.7),
            "has_device_fp": float(random.random() < 0.8),
            "imei_changed": 0.0,
            "device_changed": float(random.random() < 0.05),
            "both_device_and_ip_changed": 0.0,
            "is_self_transfer": float(random.random() < 0.05),
            "is_new_recipient": float(random.random() < 0.15),
            "has_terminal": float(random.random() < 0.3),
            "is_blacklisted_terminal": 0.0,
        }
        return features, 0  # Label: legitimate

    def _generate_fraud_sample(self) -> Tuple[Dict[str, float], int]:
        """Generate a feature vector for a fraudulent transaction."""
        # Fraud patterns: night hours, high amounts, device changes, new recipients
        fraud_type = random.choice([
            "account_takeover", "card_fraud", "mule_transfer",
            "insider", "social_engineering", "sim_swap"
        ])

        hour = random.choice([1, 2, 3, 4, 5, 23, 0])
        amount = random.lognormvariate(10, 2)  # Higher amounts
        amount = min(amount, 10_000_000)

        features = {
            "amount": amount,
            "amount_log": math.log1p(amount),
            "amount_normalized": min(amount / 1_000_000, 1.0),
            "is_round_amount": float(random.random() < 0.4),
            "is_small_test": 1.0 if fraud_type == "card_fraud" and random.random() < 0.3 else 0.0,
            "is_large": 1.0 if amount > 500_000 else 0.0,
            "channel_code": float(random.choice([0, 1, 3])),  # Web, Mobile, ATM
            "is_card_not_present": float(random.random() < 0.6),
            "currency_risk": random.choice([0.0, 0.3, 0.7]),
            "hour_of_day": float(hour),
            "hour_sin": math.sin(2 * math.pi * hour / 24),
            "hour_cos": math.cos(2 * math.pi * hour / 24),
            "day_of_week": float(random.randint(0, 6)),
            "is_weekend": float(random.random() < 0.4),
            "is_night": 1.0,
            "is_business_hours": 0.0,
            "is_month_end": float(random.random() < 0.3),
            "is_month_start": float(random.random() < 0.1),
            "withdrawal_deposit_ratio": random.uniform(1.5, 4.0),
            "projected_ratio_after_txn": random.uniform(2.0, 5.0),
            "is_ratio_spike": float(random.random() < 0.6),
            "amount_deviation_from_avg": random.uniform(3.0, 10.0),
            "account_status_risk": random.choice([0.0, 0.7]) if fraud_type == "insider" else 0.0,
            "is_dormant_account": float(random.random() < 0.3),
            "is_high_velocity": float(random.random() < 0.4),
            "has_location": float(random.random() < 0.5),
            "has_ip": 1.0,
            "ip_changed": float(random.random() < 0.7),
            "is_cross_border": float(random.random() < 0.3),
            "distance_from_home_km": random.uniform(0.2, 1.0),
            "regional_risk_score": random.uniform(0.4, 0.8),
            "has_imei": float(random.random() < 0.4),
            "has_device_fp": float(random.random() < 0.5),
            "imei_changed": float(random.random() < 0.6) if fraud_type == "sim_swap" else float(random.random() < 0.3),
            "device_changed": float(random.random() < 0.5),
            "both_device_and_ip_changed": float(random.random() < 0.4),
            "is_self_transfer": float(random.random() < 0.02),
            "is_new_recipient": float(random.random() < 0.7),
            "has_terminal": float(random.random() < 0.2),
            "is_blacklisted_terminal": float(random.random() < 0.15),
        }
        return features, 1  # Label: fraud

    def generate_dataset(self) -> Tuple[List[List[float]], List[int]]:
        """Generate the full training dataset."""
        X, y = [], []

        for _ in range(self.n_legit):
            features, label = self._generate_legit_sample()
            X.append([features[f] for f in FEATURE_NAMES])
            y.append(label)

        for _ in range(self.n_fraud):
            features, label = self._generate_fraud_sample()
            X.append([features[f] for f in FEATURE_NAMES])
            y.append(label)

        # Shuffle
        combined = list(zip(X, y))
        random.shuffle(combined)
        X, y = zip(*combined)

        return list(X), list(y)


class FraudModelTrainer:
    """
    Trains and evaluates an XGBoost fraud detection classifier.
    Falls back to scikit-learn GradientBoosting if XGBoost is unavailable.
    """

    def __init__(self):
        self.model = None
        self.model_type = None
        self.metrics = {}
        # Provenance: which kind of data the model was trained on.
        # "synthetic" models must be disclosed wherever their scores are used.
        self.data_source: str | None = None
        self.trained_at: str | None = None

    def train(self, X: List[List[float]], y: List[int], test_size: float = 0.2,
              data_source: str = "unspecified", persist: bool = True) -> dict:
        """
        Train the fraud classifier.
        Tries XGBoost first, falls back to sklearn GradientBoosting.

        data_source labels the training corpus ("synthetic", "paysim",
        "realtime_feedback", ...) and is persisted with the model so every
        consumer can disclose what the scores are actually based on.
        """
        # Split data
        split_idx = int(len(X) * (1 - test_size))
        X_train, X_test = X[:split_idx], X[split_idx:]
        y_train, y_test = y[:split_idx], y[split_idx:]

        try:
            import xgboost as xgb
            logger.info("[ML] Training with XGBoost...")
            self.model = xgb.XGBClassifier(
                n_estimators=200,
                max_depth=6,
                learning_rate=0.1,
                scale_pos_weight=len([l for l in y_train if l == 0]) / max(len([l for l in y_train if l == 1]), 1),
                eval_metric="logloss",
                use_label_encoder=False,
                random_state=42
            )
            self.model.fit(X_train, y_train)
            self.model_type = "xgboost"
        except ImportError:
            logger.info("[ML] XGBoost not available, falling back to sklearn GradientBoosting...")
            try:
                from sklearn.ensemble import GradientBoostingClassifier
                self.model = GradientBoostingClassifier(
                    n_estimators=200,
                    max_depth=6,
                    learning_rate=0.1,
                    random_state=42
                )
                self.model.fit(X_train, y_train)
                self.model_type = "sklearn_gbc"
            except ImportError:
                logger.warning("[ML] Neither XGBoost nor sklearn available. Using statistical fallback.")
                self.model_type = "statistical_fallback"
                self._train_statistical_fallback(X_train, y_train)

        # Evaluate
        self.metrics = self._evaluate(X_test, y_test)
        self.data_source = data_source
        self.trained_at = datetime.now(timezone.utc).isoformat()
        if data_source == "synthetic":
            logger.warning("[ML] Model trained on SYNTHETIC data; scores must be disclosed as such")
        logger.info(f"[ML] Model trained: {self.model_type} | source={data_source} | Metrics: {self.metrics}")

        # Save model (a challenger trained with persist=False stays in memory until it is promoted)
        if persist:
            self._save_model()

        return self.metrics

    def _train_statistical_fallback(self, X: List[List[float]], y: List[int]):
        """Simple logistic-like statistical model when ML libraries aren't available."""
        # Calculate feature means for fraud vs legit
        fraud_means = [0.0] * len(FEATURE_NAMES)
        legit_means = [0.0] * len(FEATURE_NAMES)
        fraud_count = sum(y)
        legit_count = len(y) - fraud_count

        for features, label in zip(X, y):
            if label == 1:
                for i, v in enumerate(features):
                    fraud_means[i] += v / max(fraud_count, 1)
            else:
                for i, v in enumerate(features):
                    legit_means[i] += v / max(legit_count, 1)

        # Store the difference as "weights"
        self.model = {
            "fraud_means": fraud_means,
            "legit_means": legit_means,
            "weights": [
                (fm - lm) / max(abs(fm) + abs(lm), 0.001)
                for fm, lm in zip(fraud_means, legit_means)
            ]
        }

    def _reload_if_deployed(self) -> None:
        """A deployment replaces the serving file; every worker picks it up within MODEL_RELOAD_SECONDS."""
        now = time.monotonic()
        if now - getattr(self, "_checked_at", 0.0) < float(os.getenv("MODEL_RELOAD_SECONDS", "30")):
            return
        self._checked_at = now
        try:
            stamp = MODEL_PATH.stat().st_mtime_ns
        except OSError:
            return
        if stamp != getattr(self, "_loaded_stamp", None):
            self._loaded_stamp = stamp
            if getattr(self, "_loaded_once", False):
                logger.info("[ML] Serving model file changed; reloading")
                self.model = None
            self._loaded_once = True

    def predict_proba(self, features: List[float]) -> float:
        """Returns fraud probability for a single feature vector."""
        self._reload_if_deployed()
        if self.model is None:
            self._load_model()

        if self.model is None:
            return 0.5  # No model available

        if self.model_type == "statistical_fallback":
            # Dot product with weights + sigmoid
            score = sum(f * w for f, w in zip(features, self.model["weights"]))
            probability = 1.0 / (1.0 + math.exp(-score))
            return probability
        else:
            proba = self.model.predict_proba([features])[0]
            return float(proba[1])  # Probability of class 1 (fraud)

    def _evaluate(self, X_test: List[List[float]], y_test: List[int]) -> dict:
        """Calculate model performance metrics."""
        if not X_test:
            return {"model_type": self.model_type, "test_samples": 0, "note": "no holdout in this training call"}
        if self.model_type == "statistical_fallback":
            predictions = [1 if self.predict_proba(x) > 0.5 else 0 for x in X_test]
        else:
            predictions = self.model.predict(X_test).tolist()

        tp = sum(1 for p, a in zip(predictions, y_test) if p == 1 and a == 1)
        fp = sum(1 for p, a in zip(predictions, y_test) if p == 1 and a == 0)
        fn = sum(1 for p, a in zip(predictions, y_test) if p == 0 and a == 1)
        tn = sum(1 for p, a in zip(predictions, y_test) if p == 0 and a == 0)

        precision = tp / max(tp + fp, 1)
        recall = tp / max(tp + fn, 1)
        f1 = 2 * precision * recall / max(precision + recall, 0.001)
        accuracy = (tp + tn) / max(len(y_test), 1)

        return {
            "accuracy": round(accuracy, 4),
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1, 4),
            "true_positives": tp,
            "false_positives": fp,
            "false_negatives": fn,
            "true_negatives": tn,
            "model_type": self.model_type,
            "test_samples": len(y_test),
        }

    def _save_model(self):
        """Persist model to disk."""
        try:
            with open(MODEL_PATH, "wb") as f:
                pickle.dump({
                    "model": self.model,
                    "type": self.model_type,
                    "data_source": self.data_source,
                }, f)

            with open(METADATA_PATH, "w") as f:
                json.dump({
                    "model_type": self.model_type,
                    "metrics": self.metrics,
                    "feature_names": FEATURE_NAMES,
                    "trained_at": self.trained_at or datetime.now(timezone.utc).isoformat(),
                    "data_source": self.data_source or "unknown",
                    "version": "1.0.0"
                }, f, indent=2)

            logger.info(f"[ML] Model saved to {MODEL_PATH}")
        except Exception as e:
            logger.error(f"[ML] Failed to save model: {e}")

    def _load_model(self):
        """Load model from disk."""
        try:
            if MODEL_PATH.exists():
                from .model_governance import load_verified_artifact
                data = load_verified_artifact(MODEL_PATH, "ml_classifier")
                self.model = data["model"]
                self.model_type = data["type"]
                self.data_source = data.get("data_source", "unknown")
                # Older pickles without provenance: fall back to metadata file.
                if self.data_source in (None, "unknown") and METADATA_PATH.exists():
                    try:
                        with open(METADATA_PATH) as f:
                            self.data_source = json.load(f).get("data_source", "unknown")
                    except Exception:
                        pass
                if self.data_source == "synthetic":
                    logger.warning("[ML] Loaded model trained on SYNTHETIC data")
                logger.info(f"[ML] Model loaded from {MODEL_PATH} (source={self.data_source})")
        except Exception as e:
            logger.error(f"[ML] Failed to load model: {e}")


def train_initial_model(n_samples: int = 50000) -> dict:
    """
    Convenience function to train the initial model with synthetic data.
    Call this to bootstrap the system before real data is available.
    """
    logger.info(f"[ML] Generating {n_samples} synthetic samples for training...")
    generator = SyntheticDataGenerator(n_samples=n_samples)
    X, y = generator.generate_dataset()

    trainer = FraudModelTrainer()
    metrics = trainer.train(X, y, data_source="synthetic")

    logger.info(f"[ML] Initial SYNTHETIC-data model trained: {metrics}")
    return metrics


# Singleton trainer (loaded from disk if available)
fraud_trainer = FraudModelTrainer()
