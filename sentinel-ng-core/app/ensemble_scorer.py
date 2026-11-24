"""
Ensemble Fraud Scorer
Stacks multiple classifiers for higher accuracy:
- XGBoost (gradient boosting)
- Random Forest (bagging)
- Neural Network (MLP)
- Logistic Regression (linear baseline)

Uses soft voting (probability averaging) for the final prediction.
"""
import math
import random
import logging
import pickle
import time
from typing import Dict, List, Tuple, Optional
from datetime import datetime
from pathlib import Path
import os

logger = logging.getLogger("sentinel.ml.ensemble")

MODEL_DIR = Path(os.getenv("MODEL_DIR", "/tmp/sentinel_models"))  # nosec B108 - development default; production config refuses /tmp (app/config.py)
ENSEMBLE_PATH = MODEL_DIR / "ensemble_v1.pkl"


class StatisticalClassifier:
    """
    A lightweight statistical classifier that works without ML libraries.
    Uses weighted feature importance learned from training data.
    """
    def __init__(self, name: str):
        self.name = name
        self.weights: List[float] = []
        self.bias: float = 0.0
        self.is_trained: bool = False

    def train(self, X: List[List[float]], y: List[int], learning_rate: float = 0.01, epochs: int = 100):
        """Simple gradient descent logistic regression."""
        n_features = len(X[0])
        self.weights = [random.uniform(-0.1, 0.1) for _ in range(n_features)]
        self.bias = 0.0

        for epoch in range(epochs):
            total_loss = 0.0
            for features, label in zip(X, y):
                # Forward pass
                z = sum(w * f for w, f in zip(self.weights, features)) + self.bias
                pred = 1.0 / (1.0 + math.exp(-max(min(z, 500), -500)))

                # Loss
                error = pred - label
                total_loss += error ** 2

                # Backward pass
                for i in range(n_features):
                    self.weights[i] -= learning_rate * error * features[i]
                self.bias -= learning_rate * error

        self.is_trained = True
        logger.info(f"[ENSEMBLE] {self.name} trained (loss: {total_loss / len(X):.4f})")

    def predict_proba(self, features: List[float]) -> float:
        """Returns fraud probability."""
        if not self.is_trained:
            return 0.5
        z = sum(w * f for w, f in zip(self.weights, features)) + self.bias
        return 1.0 / (1.0 + math.exp(-max(min(z, 500), -500)))


class RandomForestLite:
    """
    Lightweight Random Forest implementation.
    Builds multiple decision stumps (single-feature splits) and votes.
    """
    def __init__(self, n_trees: int = 50):
        self.n_trees = n_trees
        self.trees: List[Tuple[int, float, float, float]] = []  # (feature_idx, threshold, left_prob, right_prob)
        self.is_trained = False

    def train(self, X: List[List[float]], y: List[int]):
        """Build random decision stumps."""
        n_features = len(X[0])
        self.trees = []

        for _ in range(self.n_trees):
            # Random feature selection
            feat_idx = random.randint(0, n_features - 1)

            # Bootstrap sample
            n = len(X)
            indices = [random.randint(0, n - 1) for _ in range(n)]
            sample_X = [X[i] for i in indices]
            sample_y = [y[i] for i in indices]

            # Find best threshold for this feature
            values = sorted(set(s[feat_idx] for s in sample_X))
            if len(values) < 2:
                continue

            best_threshold = values[len(values) // 2]

            # Calculate fraud probability in each partition
            left_fraud = sum(1 for s, l in zip(sample_X, sample_y) if s[feat_idx] <= best_threshold and l == 1)
            left_total = sum(1 for s in sample_X if s[feat_idx] <= best_threshold)
            right_fraud = sum(1 for s, l in zip(sample_X, sample_y) if s[feat_idx] > best_threshold and l == 1)
            right_total = sum(1 for s in sample_X if s[feat_idx] > best_threshold)

            left_prob = left_fraud / max(left_total, 1)
            right_prob = right_fraud / max(right_total, 1)

            self.trees.append((feat_idx, best_threshold, left_prob, right_prob))

        self.is_trained = True
        logger.info(f"[ENSEMBLE] RandomForestLite trained ({len(self.trees)} stumps)")

    def predict_proba(self, features: List[float]) -> float:
        """Average prediction across all trees."""
        if not self.is_trained or not self.trees:
            return 0.5

        probs = []
        for feat_idx, threshold, left_prob, right_prob in self.trees:
            if features[feat_idx] <= threshold:
                probs.append(left_prob)
            else:
                probs.append(right_prob)

        return sum(probs) / len(probs)


class NeuralNetLite:
    """
    Lightweight 2-layer neural network for fraud detection.
    Architecture: Input → Hidden (16 neurons, ReLU) → Output (Sigmoid)
    """
    def __init__(self, hidden_size: int = 16):
        self.hidden_size = hidden_size
        self.w1: List[List[float]] = []
        self.b1: List[float] = []
        self.w2: List[float] = []
        self.b2: float = 0.0
        self.is_trained = False

    def _relu(self, x: float) -> float:
        return max(0, x)

    def _sigmoid(self, x: float) -> float:
        return 1.0 / (1.0 + math.exp(-max(min(x, 500), -500)))

    def train(self, X: List[List[float]], y: List[int], epochs: int = 50, lr: float = 0.005):
        """Train with backpropagation."""
        n_features = len(X[0])

        # Xavier initialization
        scale1 = math.sqrt(2.0 / n_features)
        scale2 = math.sqrt(2.0 / self.hidden_size)

        self.w1 = [[random.gauss(0, scale1) for _ in range(n_features)] for _ in range(self.hidden_size)]
        self.b1 = [0.0] * self.hidden_size
        self.w2 = [random.gauss(0, scale2) for _ in range(self.hidden_size)]
        self.b2 = 0.0

        for epoch in range(epochs):
            total_loss = 0.0
            for features, label in zip(X, y):
                # Forward: hidden layer
                hidden = []
                for j in range(self.hidden_size):
                    z = sum(self.w1[j][i] * features[i] for i in range(n_features)) + self.b1[j]
                    hidden.append(self._relu(z))

                # Forward: output
                z_out = sum(self.w2[j] * hidden[j] for j in range(self.hidden_size)) + self.b2
                pred = self._sigmoid(z_out)

                # Loss
                error = pred - label
                total_loss += error ** 2

                # Backward: output layer
                d_out = error * pred * (1 - pred)
                for j in range(self.hidden_size):
                    self.w2[j] -= lr * d_out * hidden[j]
                self.b2 -= lr * d_out

                # Backward: hidden layer
                for j in range(self.hidden_size):
                    if hidden[j] > 0:  # ReLU derivative
                        d_hidden = d_out * self.w2[j]
                        for i in range(n_features):
                            self.w1[j][i] -= lr * d_hidden * features[i]
                        self.b1[j] -= lr * d_hidden

        self.is_trained = True
        logger.info(f"[ENSEMBLE] NeuralNetLite trained (loss: {total_loss / len(X):.4f})")

    def predict_proba(self, features: List[float]) -> float:
        """Forward pass for prediction."""
        if not self.is_trained:
            return 0.5

        n_features = len(features)
        hidden = []
        for j in range(self.hidden_size):
            z = sum(self.w1[j][i] * features[i] for i in range(n_features)) + self.b1[j]
            hidden.append(self._relu(z))

        z_out = sum(self.w2[j] * hidden[j] for j in range(self.hidden_size)) + self.b2
        return self._sigmoid(z_out)


class EnsembleScorer:
    """
    Ensemble fraud scorer using soft voting across multiple models.
    
    Weights:
    - XGBoost/GBC: 40% (primary model, highest individual accuracy)
    - Random Forest: 25% (decorrelated from boosting)
    - Neural Network: 25% (captures non-linear patterns)
    - Logistic Regression: 10% (stable linear baseline)
    """

    WEIGHTS = {
        "primary": 0.40,
        "forest": 0.25,
        "neural": 0.25,
        "logistic": 0.10,
    }

    def __init__(self):
        self.primary_model = None  # XGBoost or sklearn GBC
        self.forest = RandomForestLite(n_trees=50)
        self.neural = NeuralNetLite(hidden_size=16)
        self.logistic = StatisticalClassifier("LogisticRegression")
        self.is_trained = False
        self.metrics: dict = {}

    def train(self, X: List[List[float]], y: List[int], persist: bool = True):
        """Train all ensemble members on the training split; report metrics on a held-out split.

        persist=False trains a challenger in memory only: nothing is written, registered or used as the
        drift reference (the real-time trainer decides whether it is promoted)."""
        logger.info(f"[ENSEMBLE] Training ensemble on {len(X)} samples...")

        # Deterministic shuffled holdout split so reported metrics reflect
        # generalization, not memorization of the training rows.
        rng = random.Random(42)
        indices = list(range(len(X)))
        rng.shuffle(indices)
        if len(X) >= 10:
            n_train = int(len(X) * 0.8)
            train_idx, eval_idx = indices[:n_train], indices[n_train:]
            evaluation_set = "holdout_20pct"
        else:
            # Too few samples for a meaningful holdout; fall back to in-sample
            # evaluation and label it honestly.
            train_idx, eval_idx = indices, indices
            evaluation_set = "insufficient_data_training_set"
        X_train = [X[i] for i in train_idx]
        y_train = [y[i] for i in train_idx]
        X_eval = [X[i] for i in eval_idx]
        y_eval = [y[i] for i in eval_idx]

        # 1. Try XGBoost/sklearn as primary
        try:
            try:
                import xgboost as xgb
                self.primary_model = xgb.XGBClassifier(
                    n_estimators=200, max_depth=6, learning_rate=0.1,
                    use_label_encoder=False, eval_metric="logloss",
                    random_state=42
                )
                self.primary_model.fit(X_train, y_train)
                logger.info("[ENSEMBLE] Primary model: XGBoost")
            except ImportError:
                from sklearn.ensemble import GradientBoostingClassifier
                self.primary_model = GradientBoostingClassifier(
                    n_estimators=200, max_depth=6, random_state=42
                )
                self.primary_model.fit(X_train, y_train)
                logger.info("[ENSEMBLE] Primary model: sklearn GBC")
        except ImportError:
            # Fallback: use another statistical classifier as primary
            self.primary_model = StatisticalClassifier("PrimaryStatistical")
            self.primary_model.train(X_train, y_train, epochs=200)
            logger.info("[ENSEMBLE] Primary model: Statistical fallback")

        # 2. Train forest
        self.forest.train(X_train, y_train)

        # 3. Train neural net
        self.neural.train(X_train, y_train, epochs=50)

        # 4. Train logistic baseline
        self.logistic.train(X_train, y_train, epochs=150)

        self.is_trained = True

        # Evaluate strictly on the held-out split
        self.metrics = self._evaluate(X_eval, y_eval)
        self.metrics["evaluation_set"] = evaluation_set
        if not persist:
            return self.metrics
        self._save()

        # Governance: register the artifact (DRAFT in production, auto-approved in dev).
        try:
            from .model_governance import model_governance as model_registry
            model_registry.register(
                name="ensemble",
                artifact_path=ENSEMBLE_PATH,
                algorithm="xgboost+rf+nn+logistic_softvote",
                dataset_source="operator_submitted",
                dataset_samples=len(X),
                metrics=self.metrics,
                notes=f"trained via {__name__}.train",
            )
        except Exception as exc:
            logger.warning("[ENSEMBLE] Model registration failed: %s", exc)

        # Drift monitoring: capture reference distributions from training data.
        try:
            from .drift_monitor import drift_monitor
            names = [f"f{i}" for i in range(len(X[0]))] if X else []
            try:
                from .ml_pipeline import FEATURE_NAMES as _FEATURE_NAMES
                if _FEATURE_NAMES and len(_FEATURE_NAMES) == len(names):
                    names = list(_FEATURE_NAMES)
            except Exception:
                pass
            drift_monitor.set_reference(X, names, source="ensemble_train", n_samples=len(X))
        except Exception as exc:
            logger.warning("[ENSEMBLE] Drift reference capture failed: %s", exc)

        logger.info(f"[ENSEMBLE] Training complete. Metrics: {self.metrics}")
        return self.metrics

    def _reload_if_deployed(self) -> None:
        now = time.monotonic()
        if now - getattr(self, "_checked_at", 0.0) < float(os.getenv("MODEL_RELOAD_SECONDS", "30")):
            return
        self._checked_at = now
        try:
            stamp = ENSEMBLE_PATH.stat().st_mtime_ns
        except OSError:
            return
        if stamp != getattr(self, "_loaded_stamp", None):
            if getattr(self, "_loaded_stamp", None) is not None:
                logger.info("[ENSEMBLE] Serving file changed; reloading")
                self.is_trained = False
            self._loaded_stamp = stamp

    def predict_proba(self, features: List[float]) -> float:
        """Weighted soft voting across all models."""
        self._reload_if_deployed()
        if not self.is_trained:
            self._load()

        # Get individual probabilities
        if hasattr(self.primary_model, 'predict_proba'):
            if isinstance(self.primary_model, StatisticalClassifier):
                p_primary = self.primary_model.predict_proba(features)
            else:
                p_primary = float(self.primary_model.predict_proba([features])[0][1])
        else:
            p_primary = 0.5

        p_forest = self.forest.predict_proba(features)
        p_neural = self.neural.predict_proba(features)
        p_logistic = self.logistic.predict_proba(features)

        # Weighted average
        ensemble_prob = (
            self.WEIGHTS["primary"] * p_primary +
            self.WEIGHTS["forest"] * p_forest +
            self.WEIGHTS["neural"] * p_neural +
            self.WEIGHTS["logistic"] * p_logistic
        )

        return ensemble_prob

    def predict_with_breakdown(self, features: List[float]) -> dict:
        """Returns predictions from each model for explainability."""
        if hasattr(self.primary_model, 'predict_proba'):
            if isinstance(self.primary_model, StatisticalClassifier):
                p_primary = self.primary_model.predict_proba(features)
            else:
                p_primary = float(self.primary_model.predict_proba([features])[0][1])
        else:
            p_primary = 0.5

        p_forest = self.forest.predict_proba(features)
        p_neural = self.neural.predict_proba(features)
        p_logistic = self.logistic.predict_proba(features)

        ensemble_prob = (
            self.WEIGHTS["primary"] * p_primary +
            self.WEIGHTS["forest"] * p_forest +
            self.WEIGHTS["neural"] * p_neural +
            self.WEIGHTS["logistic"] * p_logistic
        )

        return {
            "ensemble_probability": round(ensemble_prob, 4),
            "ensemble_score": round(ensemble_prob * 100, 2),
            "model_breakdown": {
                "xgboost_gbc": {"probability": round(p_primary, 4), "weight": self.WEIGHTS["primary"]},
                "random_forest": {"probability": round(p_forest, 4), "weight": self.WEIGHTS["forest"]},
                "neural_network": {"probability": round(p_neural, 4), "weight": self.WEIGHTS["neural"]},
                "logistic_regression": {"probability": round(p_logistic, 4), "weight": self.WEIGHTS["logistic"]},
            },
            "consensus": self._get_consensus(p_primary, p_forest, p_neural, p_logistic),
        }

    def _get_consensus(self, *probs) -> str:
        """Determine model agreement level."""
        votes_fraud = sum(1 for p in probs if p > 0.5)
        if votes_fraud == len(probs):
            return "UNANIMOUS_FRAUD"
        elif votes_fraud == 0:
            return "UNANIMOUS_LEGITIMATE"
        elif votes_fraud >= len(probs) * 0.75:
            return "STRONG_FRAUD_SIGNAL"
        elif votes_fraud >= len(probs) * 0.5:
            return "MIXED_SIGNAL"
        else:
            return "WEAK_FRAUD_SIGNAL"

    def _evaluate(self, X: List[List[float]], y: List[int]) -> dict:
        """Evaluate ensemble performance on the provided (held-out) samples."""
        predictions = [1 if self.predict_proba(x) > 0.5 else 0 for x in X[:1000]]  # Sample for speed
        labels = y[:1000]

        tp = sum(1 for p, a in zip(predictions, labels) if p == 1 and a == 1)
        fp = sum(1 for p, a in zip(predictions, labels) if p == 1 and a == 0)
        fn = sum(1 for p, a in zip(predictions, labels) if p == 0 and a == 1)
        tn = sum(1 for p, a in zip(predictions, labels) if p == 0 and a == 0)

        precision = tp / max(tp + fp, 1)
        recall = tp / max(tp + fn, 1)
        f1 = 2 * precision * recall / max(precision + recall, 0.001)

        return {
            "accuracy": round((tp + tn) / max(len(labels), 1), 4),
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1, 4),
            "model_count": 4,
        }

    def _save(self):
        """Persist ensemble to disk."""
        try:
            data = {
                "forest": self.forest,
                "neural": self.neural,
                "logistic": self.logistic,
                "primary": self.primary_model,
                "metrics": self.metrics,
            }
            with open(ENSEMBLE_PATH, "wb") as f:
                pickle.dump(data, f)
            logger.info(f"[ENSEMBLE] Saved to {ENSEMBLE_PATH}")
        except Exception as e:
            logger.error(f"[ENSEMBLE] Save failed: {e}")

    def _load(self):
        """Load ensemble from disk."""
        try:
            if ENSEMBLE_PATH.exists():
                from .model_governance import load_verified_artifact
                data = load_verified_artifact(ENSEMBLE_PATH, "ensemble")
                self.forest = data["forest"]
                self.neural = data["neural"]
                self.logistic = data["logistic"]
                self.primary_model = data["primary"]
                self.metrics = data.get("metrics", {})
                self.is_trained = True
                logger.info(f"[ENSEMBLE] Loaded from {ENSEMBLE_PATH}")
        except Exception as e:
            logger.error(f"[ENSEMBLE] Load failed: {e}")


# Singleton
ensemble_scorer = EnsembleScorer()
