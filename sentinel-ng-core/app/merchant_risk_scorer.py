"""
Merchant Risk Scorer (Phase 9)
Detects synthetic merchants, terminal hijacking, and bust-out fraud.
"""
import logging
import time
from typing import Dict, Any, List

logger = logging.getLogger("sentinel.merchant_risk")

class MerchantRiskScorer:
    """
    Advanced merchant behavior analytics.
    """

    def calculate_merchant_score(self, merchant_id: str, terminal_data: Dict[str, Any], history: List[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Analyzes merchant activity for signs of "Bust-out" or "Synthetic" fraud.
        """
        risk_score = 0.0
        flags = []

        # 1. Bust-out Fraud Detection (Velocity Surge)
        # New merchant processing massive amounts instantly
        tenure_days = terminal_data.get("tenure_days", 365)
        volume_last_hour = terminal_data.get("volume_hour", 0.0)
        
        if tenure_days < 7 and volume_last_hour > 500000:
            risk_score += 85
            flags.append("MERCHANT_BUST_OUT_PATTERN")

        # 2. Synthetic Merchant Detection (Registration Anomalies)
        # Check for multiple merchants registered with same address/SSN/TIN
        matching_entities = terminal_data.get("sibling_merchants_count", 0)
        if matching_entities > 5:
            risk_score += 40
            flags.append("SYNTHETIC_MERCHANT_CLUSTER")

        # 3. Terminal Hijacking (Location Drift)
        current_lat = terminal_data.get("lat")
        registered_lat = terminal_data.get("registered_lat")
        if current_lat and registered_lat and abs(current_lat - registered_lat) > 0.5:
            risk_score += 50
            flags.append("TERMINAL_GEOGRAPHIC_DRIFT")

        # 4. MCC Mismatch (Phase 9)
        # Detecting a grocery store processing jewelry-sized transactions
        mcc = terminal_data.get("mcc")
        avg_txn_amount = terminal_data.get("avg_txn", 0.0)
        if mcc == "5411" and avg_txn_amount > 100000: # Grocery stores don't usually average 100k
            risk_score += 30
            flags.append("MCC_TRANSACTION_VALUE_MISMATCH")

        return {
            "merchant_id": merchant_id,
            "risk_score": min(risk_score, 100.0),
            "flags": flags,
            "decision": "BLOCK" if risk_score > 75 else "REVIEW" if risk_score > 40 else "ALLOW"
        }

merchant_risk_scorer = MerchantRiskScorer()
