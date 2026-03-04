import re
from typing import List, Tuple, Set
from .models import Transaction, RiskLevel, Action

class Scorer:
    def __init__(self, mule_accounts: Set[str] = None, blacklisted_locations: Set[str] = None):
        # Default mock data if none provided (useful for initial migration)
        self.mule_accounts = mule_accounts if mule_accounts is not None else {"ACC001", "ACC999"}
        self.blacklisted_locations = blacklisted_locations if blacklisted_locations is not None else {"LAGOS_OFFSHORE_IP", "PROXIED_VPN_01"}
        
    def calculate_risk(self, txn: Transaction) -> Tuple[float, List[str]]:
        score = 0.0
        flags = []

        # 1. Amount Threshold Check (Anomaly)
        if txn.amount > 1_000_000:
            score += 40
            flags.append("HIGH_VALUE_TRANSACTION")
        elif txn.amount > 500_000:
            score += 20
            flags.append("SUBSTANTIAL_AMOUNT")

        # 2. Velocity / Pattern (Simplified Mock)
        if txn.description and "Urgently" in txn.description: # Pattern matching
            score += 30
            flags.append("SOCIAL_ENGINEERING_MARKER")

        # 3. Location Risk
        if txn.location in self.blacklisted_locations:
            score += 50
            flags.append("BLACKLISTED_IP_GEOGRAPHY")

        # 4. Intelligence Mesh (Mule Check)
        if txn.receiver_id in self.mule_accounts:
            score += 60
            flags.append("KNOWN_MULE_NETWORK_LINK")

        # Cap score at 100
        score = min(score, 100)
        return score, flags

    def get_recommendation(self, score: float) -> Tuple[RiskLevel, Action]:
        if score >= 80:
            return RiskLevel.CRITICAL, Action.FREEZE
        if score >= 50:
            return RiskLevel.HIGH, Action.MFA
        if score >= 30:
            return RiskLevel.MEDIUM, Action.REVIEW
        return RiskLevel.LOW, Action.APPROVE

    def analyze_behavior(self, txn: Transaction, score: float, flags: List[str]) -> str:
        if not flags:
            return "Transaction parameters within normal baseline bounds."
        
        analysis = f"Elevated risk detected ({score}%). "
        if "KNOWN_MULE_NETWORK_LINK" in flags:
            analysis += "Target account identified in Nigeria's unified mule monitoring mesh. "
        if "SOCIAL_ENGINEERING_MARKER" in flags:
            analysis += "Transaction metadata indicates potential APP fraud / social engineering pressure. "
        if "BLACKLISTED_IP_GEOGRAPHY" in flags:
            analysis += "Access attempt from identified fraudulent infrastructure. "
            
        return analysis.strip()
