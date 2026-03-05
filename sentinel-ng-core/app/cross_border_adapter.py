"""
Cross-border Payment Adapter (Phase 8)
Specialized monitor for SWIFT (MT103) and ISO-20022 message formats.
Focuses on AML layering and high-risk corridor detection.
"""
import logging
from typing import Dict, Any, List

logger = logging.getLogger("sentinel.cross_border")

# High-risk jurisdiction list (FATF target list example)
HIGH_RISK_CORRIDORS = {"KP", "IR", "MM", "SY", "YE", "SS"}

class CrossBorderAdapter:
    """
    Analyzes international wire transfers for suspicious laundering patterns.
    """

    def score_wire_transfer(self, wire_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        ISO-20022 compliant scoring logic.
        
        Parameters:
        - swift_msg_type: e.g. MT103
        - beneficiary_bank_bic: BIC/SWIFT code
        - originating_country: ISO country code (e.g. NG)
        - destination_country: ISO country code (e.g. US)
        - intermediary_banks: List of intermediary BICs
        - remittance_info: Purpose of payment
        """
        dest_country = wire_data.get("destination_country")
        amount = wire_data.get("amount", 0.0)
        intermediaries = wire_data.get("intermediary_banks", [])
        
        risk_score = 0.0
        flags = []

        # 1. High-Risk Jurisdiction Check
        if dest_country in HIGH_RISK_CORRIDORS:
            risk_score += 65
            flags.append("HIGH_RISK_JURISDICTION_TARGET")

        # 2. Layering Detection (Excessive Intermediaries)
        if len(intermediaries) > 2:
            risk_score += 35
            flags.append("POTENTIAL_AML_LAYERING_PATTERN")

        # 3. Structuring/Round-Sum Detection (Phase 8)
        if amount > 0 and amount % 5000 == 0:
            risk_score += 15
            flags.append("ROUND_SUM_STRUCTURING_SUSPICION")

        # 4. Correspondent Bank Risk
        # (In production, lookup BIC against Sanctions/Watchlists)
        
        return {
            "transaction_id": wire_data.get("transaction_id"),
            "risk_score": min(risk_score, 100.0),
            "flags": flags,
            "decision": "BLOCK" if risk_score > 80 else "MANUAL_REVIEW" if risk_score > 50 else "ALLOW"
        }

cross_border_adapter = CrossBorderAdapter()
