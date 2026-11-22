"""
ML-Powered Dynamic Fraud Scorer
Replaces static rule-based scoring with probability-based inference.
Combines ML model predictions with rule-based flags for a hybrid approach.
"""
import logging
import os
from typing import Dict, List, Tuple, Optional
from .feature_engineering import feature_extractor, FeatureExtractor
from .ml_pipeline import fraud_trainer, FraudModelTrainer, FEATURE_NAMES, train_initial_model
from .models import RiskLevel, Action

logger = logging.getLogger("sentinel.ml.scorer")


class MLScorer:
    """
    Hybrid scoring engine that combines:
    1. ML model probability (XGBoost/sklearn) for the base score
    2. Rule-based flags for explainability and edge cases
    3. Geo intelligence and KYC boosts as overlays
    
    The ML model provides the dynamic, adaptive component.
    The rules provide explainability and regulatory compliance.
    """

    def __init__(self):
        self.model = fraud_trainer
        self.extractor = feature_extractor
        self.ml_available = True
        self._ensure_model_loaded()

    def _ensure_model_loaded(self):
        """
        Load a trained model on first use.

        Development bootstraps by auto-training on synthetic data so the
        endpoint is usable immediately. Production NEVER auto-trains on
        synthetic data: an untrained system stays explicitly unavailable
        until an operator trains on real data.
        """
        if self.model.model is None:
            self.model._load_model()
        if self.model.model is None:
            if os.getenv("ENV", "development").lower() == "production":
                self.ml_available = False
                logger.error(
                    "[ML] No trained model in production; ML scoring unavailable. "
                    "Train on real data via /v1/admin/ml/train (synthetic bootstrap disabled)."
                )
                return
            logger.info("[ML] No trained model found. Training initial model with synthetic data...")
            train_initial_model(n_samples=50000)
            self.model._load_model()

    def provenance(self) -> dict:
        """Disclose what the current model's scores are actually based on."""
        return {
            "ml_available": self.ml_available and self.model.model is not None,
            "data_source": self.model.data_source or "unknown",
            "model_type": self.model.model_type,
            "trained_at": self.model.trained_at,
            "metrics": self.model.metrics,
        }

    def score_transaction(
        self,
        amount: float,
        currency: str,
        channel: str,
        timestamp: str,
        sender_id: str,
        receiver_id: str,
        total_deposits: float = 0.0,
        total_withdrawals: float = 0.0,
        account_status: str = "ACTIVE",
        total_txn_count: int = 0,
        location: Optional[str] = None,
        ip_address: Optional[str] = None,
        last_known_ip: Optional[str] = None,
        is_cross_border: bool = False,
        distance_from_home_km: float = 0.0,
        regional_risk_score: float = 0.0,
        hardware_imei: Optional[str] = None,
        device_fingerprint: Optional[str] = None,
        last_known_imei: Optional[str] = None,
        last_known_device: Optional[str] = None,
        is_new_recipient: bool = False,
        terminal_id: Optional[str] = None,
        # Additional context boosts from other services
        kyc_risk_boost: float = 0.0,
        geo_risk_boost: float = 0.0,
        merchant_risk_boost: float = 0.0,
    ) -> dict:
        """
        Scores a transaction using the hybrid ML + Rules approach.
        Results cached by sender+amount hash for 5 minutes.
        
        Returns:
            dict with score (0-100), risk_level, action, flags, confidence, and analysis
        """
        self._ensure_model_loaded()

        # ── Cache-aside: check Redis/in-memory first ──
        try:
            from .redis_cache import cache
            cache_key = cache.hash_key(f"{sender_id}:{receiver_id}:{amount}:{channel}")
            cached = cache.get_risk_score(cache_key)
            if cached is not None:
                cached["cached"] = True
                return cached
        except Exception:
            cache_key = None

        # 1. Extract features
        features_dict = self.extractor.extract_all_features(
            amount=amount,
            currency=currency,
            channel=channel,
            timestamp=timestamp,
            sender_id=sender_id,
            receiver_id=receiver_id,
            total_deposits=total_deposits,
            total_withdrawals=total_withdrawals,
            account_status=account_status,
            total_txn_count=total_txn_count,
            location=location,
            ip_address=ip_address,
            last_known_ip=last_known_ip,
            is_cross_border=is_cross_border,
            distance_from_home_km=distance_from_home_km,
            regional_risk_score=regional_risk_score,
            hardware_imei=hardware_imei,
            device_fingerprint=device_fingerprint,
            last_known_imei=last_known_imei,
            last_known_device=last_known_device,
            is_new_recipient=is_new_recipient,
            terminal_id=terminal_id,
        )

        # 2. Build feature vector in the correct order
        feature_vector = [features_dict.get(f, 0.0) for f in FEATURE_NAMES]

        # Record served features for drift monitoring (bounded window).
        try:
            from .drift_monitor import drift_monitor
            drift_monitor.record({name: features_dict.get(name, 0.0) for name in FEATURE_NAMES})
        except Exception:
            pass

        # 3. Get ML probability
        ml_probability = self.model.predict_proba(feature_vector)
        ml_score = ml_probability * 100  # Convert to 0-100 scale

        # 4. Collect explainable flags from feature values
        flags = self._extract_flags(features_dict)

        # 5. Apply context boosts (from KYC, Geo, Merchant services)
        context_boost = min(kyc_risk_boost + geo_risk_boost + merchant_risk_boost, 30)

        # 6. Final hybrid score: 70% ML + 20% context + 10% rule flags
        rule_score = len(flags) * 5  # Each flag adds 5 points
        final_score = min(
            (ml_score * 0.70) + (context_boost * 0.20) + (rule_score * 0.10),
            100.0
        )

        # 7. Determine action thresholds
        risk_level, action = self._get_recommendation(final_score)

        # 8. Build analysis narrative
        analysis = self._build_analysis(
            ml_probability, final_score, flags,
            context_boost, risk_level, action
        )

        result = {
            "score": round(final_score, 2),
            "ml_probability": round(ml_probability, 4),
            "ml_raw_score": round(ml_score, 2),
            "context_boost": round(context_boost, 2),
            "risk_level": risk_level,
            "recommended_action": action,
            "flags": flags,
            "confidence": round(min(ml_probability * 2, 1.0), 2) if ml_probability > 0.5 else round(1 - ml_probability, 2),
            "model_type": self.model.model_type or "unknown",
            "model_data_source": self.model.data_source or "unknown",
            "analysis": analysis,
            "cached": False,
        }
        # Every synthetic-data model score carries an explicit disclosure flag.
        if self.model.data_source == "synthetic":
            flags.append("ML_SYNTHETIC_MODEL")
            result["flags"] = flags

        # ── Cache the result (5 min TTL) ──
        try:
            if cache_key:
                from .redis_cache import cache
                cache.cache_risk_score(cache_key, result)
        except Exception:
            pass

        return result

    def _extract_flags(self, features: Dict[str, float]) -> List[str]:
        """Extract human-readable flags from feature values."""
        flags = []

        if features.get("is_large", 0) > 0.5:
            flags.append("LARGE_AMOUNT")
        if features.get("is_night", 0) > 0.5:
            flags.append("NIGHT_TRANSACTION")
        if features.get("is_weekend", 0) > 0.5:
            flags.append("WEEKEND_TRANSACTION")
        if features.get("imei_changed", 0) > 0.5:
            flags.append("IMEI_CHANGED")
        if features.get("device_changed", 0) > 0.5:
            flags.append("DEVICE_CHANGED")
        if features.get("ip_changed", 0) > 0.5:
            flags.append("IP_CHANGED")
        if features.get("both_device_and_ip_changed", 0) > 0.5:
            flags.append("DEVICE_AND_IP_BOTH_CHANGED")
        if features.get("is_cross_border", 0) > 0.5:
            flags.append("CROSS_BORDER")
        if features.get("is_new_recipient", 0) > 0.5:
            flags.append("NEW_RECIPIENT")
        if features.get("is_blacklisted_terminal", 0) > 0.5:
            flags.append("BLACKLISTED_TERMINAL")
        if features.get("is_ratio_spike", 0) > 0.5:
            flags.append("WITHDRAWAL_RATIO_SPIKE")
        if features.get("is_dormant_account", 0) > 0.5:
            flags.append("DORMANT_ACCOUNT")
        if features.get("is_small_test", 0) > 0.5:
            flags.append("POSSIBLE_CARD_TESTING")
        if features.get("is_self_transfer", 0) > 0.5:
            flags.append("SELF_TRANSFER")
        if features.get("account_status_risk", 0) > 0.5:
            flags.append("ACCOUNT_UNDER_INVESTIGATION")

        return flags if flags else ["NONE"]

    def _get_recommendation(self, score: float) -> Tuple[str, str]:
        """Maps score to risk level and recommended action."""
        if score >= 85:
            return "CRITICAL", "BLOCK"
        elif score >= 70:
            return "HIGH", "ACCOUNT_FREEZE"
        elif score >= 50:
            return "HIGH", "MANUAL_REVIEW"
        elif score >= 30:
            return "MEDIUM", "MFA_REQUIRED"
        elif score >= 15:
            return "LOW", "MONITOR"
        else:
            return "LOW", "APPROVE"

    def _build_analysis(
        self,
        ml_prob: float,
        final_score: float,
        flags: List[str],
        context_boost: float,
        risk_level: str,
        action: str
    ) -> str:
        """Builds a human-readable analysis string."""
        parts = [
            f"ML Dynamic Score: {final_score:.1f}/100 (Model confidence: {ml_prob:.2%})",
            f"Risk Level: {risk_level} | Action: {action}",
        ]
        if context_boost > 0:
            parts.append(f"Context boosts applied: +{context_boost:.1f} (KYC/Geo/Merchant)")
        if flags and flags != ["NONE"]:
            parts.append(f"Triggered flags: {', '.join(flags)}")
        else:
            parts.append("No anomalous patterns detected.")

        return " | ".join(parts)


# Singleton
ml_scorer = MLScorer()
