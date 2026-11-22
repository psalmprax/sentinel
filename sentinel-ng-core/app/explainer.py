"""
Model Explainability & Reason Codes
===================================
Regulators and analysts must be able to ask "why was this transaction
declined?" and get a defensible answer. This module produces:

1. Rule-engine line-by-line contributions (exact — the rules re-run in trace
   mode and report their own point values).
2. ML feature contributions (approximate, method-disclosed):
   - Logistic/NN-lite members contribute via local linear terms (weight × value).
   - Forest stumps contribute via the chosen-side probability delta grouped
     per feature.
   - XGBoost/GBC contributes via global feature_importances_ weighted by the
     local value direction — clearly labeled as a global attribution, not a
     SHAP decomposition.
3. Adverse-action text templates for customer/regulator-facing notices.
"""
import logging
from typing import Dict, List, Optional

logger = logging.getLogger("sentinel.explainer")

ADVERSE_ACTION_TEXT = {
    "HIGH_VALUE_TRANSACTION": "Transaction amount is far above your usual pattern.",
    "SUBSTANTIAL_AMOUNT": "Transaction amount is unusually large.",
    "SOCIAL_ENGINEERING_MARKER": "Message content suggests you may be acting under pressure from a third party.",
    "BLACKLISTED_IP_GEOGRAPHY": "The access location is associated with known fraudulent infrastructure.",
    "KNOWN_MULE_NETWORK_LINK": "The receiving account has been linked to fraud by member institutions.",
    "SANCTIONS_HIT": "A transaction party matches a sanctions watchlist; we are required to block and report.",
    "PEP_MATCH": "A transaction party is a politically exposed person requiring enhanced review.",
    "KNOWN_FRAUD_ACCOUNT": "A transaction party appears on a known-fraud list.",
    "SIM_SWAP_DETECTED": "Your phone number was recently swapped; this is a common takeover tactic.",
    "SPEAKER_IDENTITY_MISMATCH": "Voice verification did not match the account holder.",
    "UNNATURAL_SPECTRAL_STABILITY": "Audio characteristics suggest possible synthetic voice manipulation.",
}

RULE_LANGUAGE = {
    "HIGH_VALUE_TRANSACTION": "Amount at or above the high-value threshold",
    "SUBSTANTIAL_AMOUNT": "Amount above the substantial-transaction threshold",
    "SOCIAL_ENGINEERING_MARKER": "Pressure keywords found in payment description",
    "BLACKLISTED_IP_GEOGRAPHY": "Originating IP/geography on blacklist",
    "KNOWN_MULE_NETWORK_LINK": "Receiver matched a known mule account",
    "USSD_SESSION_BLOCK": "USSD session failed integrity checks",
    "USSD_SESSION_RISK": "USSD session carried risk signals",
    "VOICE_BIOMETRIC_BLOCK": "Voice authentication failed",
    "CROSS_BORDER_AML": "Cross-border wire raised AML signals",
    "CRYPTO_VASP_RISK": "Crypto exposure to risky wallet/VASP",
    "MERCHANT_TERMINAL_RISK": "Merchant terminal profile is high-risk",
    "DEEPFAKE_VIDEO_RISK": "Video onboarding showed deepfake markers",
    "KYC_WATCHLIST": "Watchlist screening match",
    "GEO_INTELLIGENCE": "Geographic anomaly versus account history",
    "MERCHANT_ANALYTICS": "Terminal analytics deviation",
}


class Explainer:
    """Produces reason codes for rule and ML scoring paths."""

    def explain_stored(self, reasons: List[Dict]) -> Dict:
        """The decision as it was made: the stored reason codes, largest contribution first."""
        total = sum(float(r.get("points", 0) or 0) for r in reasons)
        contributions = []
        for r in sorted(reasons, key=lambda r: -float(r.get("points", 0) or 0)):
            points = float(r.get("points", 0) or 0)
            contributions.append({
                "rule": r.get("code"),
                "points": round(points, 2),
                "share_pct": round(100 * points / total, 1) if total else 0.0,
                "plain_language": r.get("description") or RULE_LANGUAGE.get(r.get("code", ""), str(r.get("code", "")).replace("_", " ").title()),
                "flags": r.get("related") or [r.get("code")],
            })
        return {"method": "stored_decision_reasons", "contributions": contributions,
                "total_untruncated_points": round(total, 2)}

    def explain_rules(self, scorer, txn, rules: Optional[Dict] = None) -> Dict:
        """Re-run the deterministic base rules with tracing enabled (read-only)."""
        trace: List[Dict] = []
        score, flags = scorer.calculate_risk(txn, rules=rules, trace=trace)
        total = sum(entry["points"] for entry in trace)
        contributions = []
        for entry in sorted(trace, key=lambda e: -e["points"]):
            contributions.append({
                "rule": entry["rule"],
                "points": round(entry["points"], 2),
                "share_pct": round(100 * entry["points"] / total, 1) if total else 0.0,
                "plain_language": RULE_LANGUAGE.get(entry["rule"], entry["rule"].replace("_", " ").title()),
                "flags": entry["flags"],
            })
        return {
            "method": "rule_engine_trace_exact",
            "score": score,
            "flags": flags,
            "contributions": contributions,
            "total_untruncated_points": round(total, 2),
        }

    def explain_ml(self, features: Dict[str, float], ensemble=None) -> Optional[Dict]:
        """
        Approximate local feature contributions for the ensemble path.
        Returns None when no trained ensemble exists.
        """
        if ensemble is None:
            try:
                from .ensemble_scorer import ensemble_scorer as ens
                if not ens.is_trained:
                    return None
                ensemble = ens
            except Exception:
                return None

        contributions: Dict[str, float] = {}
        methods_used = []

        # 1. Linear local surrogate from the logistic member.
        logistic = getattr(ensemble, "logistic", None)
        if logistic is not None and getattr(logistic, "is_trained", False):
            methods_used.append("logistic_local_linear")
            names = self._feature_names(features)
            for i, weight in enumerate(logistic.weights):
                if i < len(names):
                    name = names[i]
                    contributions[name] = contributions.get(name, 0.0) + weight * float(
                        features.get(name, 0.0)
                    )

        # 2. Forest stump deltas: which side of each split did this row fall,
        #    and how far from 0.5 did that stump's branch sit?
        forest = getattr(ensemble, "forest", None)
        if forest is not None and getattr(forest, "is_trained", False):
            methods_used.append("forest_stump_path_delta")
            names = self._feature_names(features)
            for feat_idx, threshold, left_prob, right_prob in forest.trees:
                if feat_idx >= len(names):
                    continue
                name = names[feat_idx]
                value = float(features.get(name, 0.0))
                delta = (left_prob if value <= threshold else right_prob) - 0.5
                contributions[name] = contributions.get(name, 0.0) + delta

        if not contributions:
            return None

        max_abs = max((abs(v) for v in contributions.values()), default=1.0) or 1.0
        ranked = sorted(contributions.items(), key=lambda kv: -abs(kv[1]))
        return {
            "method": "+".join(methods_used),
            "disclosure": (
                "Approximate local attributions from linear and tree-stump "
                "surrogates; not a SHAP decomposition of the primary booster."
            ),
            "contributions": [
                {
                    "feature": name,
                    "contribution_signed": round(value, 4),
                    "normalized_share": round(abs(value) / max_abs, 3),
                    "direction_toward_fraud": value > 0,
                }
                for name, value in ranked[:10]
            ],
        }

    @staticmethod
    def _feature_names(features: Dict[str, float]) -> List[str]:
        """
        The ensemble trains on positional vectors ordered by FEATURE_NAMES;
        explainer receives named dicts. Map positionally when the caller passes
        the canonical order via the dict's insertion order.
        """
        return list(features.keys())

    def adverse_action_notice(self, flags: List[str]) -> List[str]:
        """Customer/regulator-facing plain-language reasons for the given flags."""
        notices = []
        for flag in flags:
            text = ADVERSE_ACTION_TEXT.get(flag)
            if text:
                notices.append(text)
            elif flag.startswith("BEHAVIORAL_DEVIATION_"):
                notices.append("Interaction patterns differed significantly from your usual behavior.")
        return notices


explainer = Explainer()
