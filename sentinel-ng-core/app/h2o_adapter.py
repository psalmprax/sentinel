"""
H2O AutoML Integration Adapter
Integrates H2O.ai's automated machine learning for automatic model selection
and hyperparameter tuning. H2O AutoML trains and ranks multiple models
(GBM, XGBoost, DRF, GLM, Deep Learning, Stacked Ensembles).

H2O provides:
- Automatic feature preprocessing
- Cross-validation
- Model leaderboard ranking
- Stacked ensemble generation
- Model explainability (SHAP values)

Installation: pip install h2o
"""
import os
import logging
import time
from typing import List, Dict, Tuple, Optional
from pathlib import Path

logger = logging.getLogger("sentinel.ml.h2o")

MODEL_DIR = Path(os.getenv("MODEL_DIR", "/tmp/sentinel_models"))  # nosec B108 - development default; production config refuses /tmp (app/config.py)
H2O_MODEL_PATH = MODEL_DIR / "h2o_automl"


class H2OAutoMLAdapter:
    """
    H2O AutoML adapter for SentinelNG.
    
    H2O automatically trains and compares:
    - GBM (Gradient Boosting Machine)
    - XGBoost
    - DRF (Distributed Random Forest)
    - GLM (Generalized Linear Model)
    - Deep Learning (Multi-layer Perceptron)
    - Stacked Ensemble (all of the above combined)
    
    The best model is automatically selected by cross-validated AUC.
    """

    def __init__(self):
        self.h2o = None
        self.model = None
        self.leaderboard = None
        self.is_available = False
        self.is_trained = False
        self.best_model_id: Optional[str] = None
        self.metrics: dict = {}

    def initialize(self, max_mem_gb: int = 4, nthreads: int = -1) -> bool:
        """
        Initialize H2O JVM cluster.
        Returns True if H2O is available, False otherwise.
        """
        try:
            import h2o
            h2o.init(max_mem_size=f"{max_mem_gb}G", nthreads=nthreads, verbose=False)
            self.h2o = h2o
            self.is_available = True
            logger.info(f"[H2O] Initialized with {max_mem_gb}GB RAM")
            return True
        except ImportError:
            logger.warning("[H2O] h2o package not installed. Run: pip install h2o")
            self.is_available = False
            return False
        except Exception as e:
            logger.error(f"[H2O] Initialization failed: {e}")
            self.is_available = False
            return False

    def train(
        self,
        X: List[List[float]],
        y: List[int],
        feature_names: List[str],
        max_runtime_secs: int = 300,
        max_models: int = 20,
        seed: int = 42,
    ) -> dict:
        """
        Train H2O AutoML on the provided dataset.
        
        Args:
            X: Feature matrix
            y: Labels (0=legit, 1=fraud)
            feature_names: Names for each feature column
            max_runtime_secs: Maximum training time in seconds
            max_models: Maximum number of models to train
            seed: Random seed for reproducibility
        """
        if not self.is_available:
            if not self.initialize():
                return self._fallback_train(X, y, feature_names)

        try:
            import h2o
            from h2o.automl import H2OAutoML

            logger.info(f"[H2O] Training AutoML with {len(X)} samples, "
                         f"max_runtime={max_runtime_secs}s, max_models={max_models}")

            # Convert to H2O Frame
            data = [features + [label] for features, label in zip(X, y)]
            columns = feature_names + ["is_fraud"]
            h2o_frame = h2o.H2OFrame(data, column_names=columns)

            # Set target as categorical (binary classification)
            h2o_frame["is_fraud"] = h2o_frame["is_fraud"].asfactor()

            # Split: 80% train, 20% validation
            train, valid = h2o_frame.split_frame(ratios=[0.8], seed=seed)

            # Train AutoML
            aml = H2OAutoML(
                max_runtime_secs=max_runtime_secs,
                max_models=max_models,
                seed=seed,
                balance_classes=True,  # Handle class imbalance
                sort_metric="AUC",
                project_name="sentinel_fraud_detection",
            )

            start_time = time.time()
            aml.train(
                x=feature_names,
                y="is_fraud",
                training_frame=train,
                validation_frame=valid,
            )
            train_duration = time.time() - start_time

            # Get best model
            self.model = aml.leader
            self.leaderboard = aml.leaderboard
            self.best_model_id = aml.leader.model_id
            self.is_trained = True

            # Extract metrics
            perf = self.model.model_performance(valid)
            self.metrics = {
                "best_model_id": self.best_model_id,
                "best_model_type": str(type(self.model).__name__),
                "auc": round(perf.auc(), 4),
                "accuracy": round(1 - perf.mean_per_class_error(), 4),
                "f1_score": round(perf.F1()[0][1], 4) if perf.F1() else 0.0,
                "precision": round(perf.precision()[0][1], 4) if perf.precision() else 0.0,
                "recall": round(perf.recall()[0][1], 4) if perf.recall() else 0.0,
                "training_duration_s": round(train_duration, 2),
                "models_trained": len(aml.leaderboard),
                "engine": "h2o_automl",
            }

            # Save model
            self._save_model()

            logger.info(f"[H2O] Training complete. Best model: {self.best_model_id} "
                         f"(AUC: {self.metrics['auc']})")

            return self.metrics

        except Exception as e:
            logger.error(f"[H2O] Training failed: {e}")
            return self._fallback_train(X, y, feature_names)

    def predict_proba(self, features: List[float], feature_names: List[str]) -> float:
        """Predict fraud probability using the best H2O model."""
        if not self.is_trained or self.model is None:
            return self._fallback_predict(features)

        try:
            import h2o
            h2o_frame = h2o.H2OFrame([features], column_names=feature_names)
            prediction = self.model.predict(h2o_frame)
            # H2O returns [predict, p0, p1] — we want p1 (fraud probability)
            return float(prediction[0, 2])
        except Exception as e:
            logger.error(f"[H2O] Prediction failed: {e}")
            return self._fallback_predict(features)

    def get_leaderboard(self) -> List[dict]:
        """Returns the AutoML leaderboard showing all trained models."""
        if self.leaderboard is None:
            return [{"message": "No leaderboard available. Train first."}]

        try:
            lb_df = self.leaderboard.as_data_frame()
            return lb_df.to_dict('records')
        except Exception:
            return [{"message": "Leaderboard conversion failed"}]

    def get_variable_importance(self) -> dict:
        """Get feature importance from the best model."""
        if not self.is_trained or self.model is None:
            return {"message": "No model available"}

        try:
            varimp = self.model.varimp()
            return {
                "features": [
                    {"name": v[0], "relative_importance": round(v[2], 4), "percentage": round(v[3], 2)}
                    for v in varimp[:20]  # Top 20
                ]
            }
        except Exception:
            return {"message": "Variable importance not available for this model type"}

    def _save_model(self):
        """Save the best H2O model to disk."""
        try:
            import h2o
            H2O_MODEL_PATH.mkdir(parents=True, exist_ok=True)
            path = h2o.save_model(self.model, str(H2O_MODEL_PATH), force=True)
            logger.info(f"[H2O] Model saved to {path}")
        except Exception as e:
            logger.error(f"[H2O] Model save failed: {e}")

    def load_model(self) -> bool:
        """Load a previously saved H2O model."""
        try:
            import h2o
            if not self.is_available:
                self.initialize()

            model_files = list(H2O_MODEL_PATH.glob("*"))
            if model_files:
                self.model = h2o.load_model(str(model_files[0]))
                self.is_trained = True
                self.best_model_id = self.model.model_id
                logger.info(f"[H2O] Model loaded: {self.best_model_id}")
                return True
        except Exception as e:
            logger.error(f"[H2O] Model load failed: {e}")
        return False

    # ──────────────────── Fallback (No H2O) ────────────────────

    def _fallback_train(self, X: List[List[float]], y: List[int],
                        feature_names: List[str]) -> dict:
        """Train using SentinelNG's built-in ensemble when H2O isn't available."""
        logger.info("[H2O] Falling back to built-in ensemble training")

        from .ensemble_scorer import EnsembleScorer
        ensemble = EnsembleScorer()
        metrics = ensemble.train(X, y)

        self.is_trained = True
        self.metrics = {**metrics, "engine": "sentinel_ensemble_fallback"}
        return self.metrics

    def _fallback_predict(self, features: List[float]) -> float:
        """Predict using built-in ensemble when H2O isn't available."""
        try:
            from .ensemble_scorer import ensemble_scorer
            return ensemble_scorer.predict_proba(features)
        except Exception:
            return 0.5

    def shutdown(self):
        """Shutdown H2O JVM cluster."""
        try:
            if self.h2o:
                self.h2o.cluster().shutdown()
                logger.info("[H2O] Cluster shut down")
        except Exception:
            pass


# Singleton
h2o_adapter = H2OAutoMLAdapter()
