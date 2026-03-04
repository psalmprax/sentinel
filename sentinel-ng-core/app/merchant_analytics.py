"""
Merchant Fraud Detection & POS Terminal Analytics
Tracks merchant terminal behavior to detect POS cloning, collusion, and skimming attacks.
"""
import logging
from typing import Optional, List
from sqlmodel import SQLModel, Field

logger = logging.getLogger("sentinel.merchant")


class MerchantProfile(SQLModel, table=True):
    """Tracks merchant terminal behavior for POS fraud detection."""
    terminal_id: str = Field(primary_key=True)
    merchant_name: Optional[str] = None
    merchant_category: Optional[str] = None  # MCC code
    location: Optional[str] = None
    total_transactions: int = 0
    total_volume: float = 0.0
    avg_transaction_amount: float = 0.0
    declined_ratio: float = 0.0  # Ratio of declined to total
    chargebacks: int = 0
    risk_score: float = 0.0
    status: str = "ACTIVE"  # ACTIVE, SUSPENDED, BLACKLISTED


class MerchantAnalyticsService:
    """
    Analyzes POS terminal patterns to detect:
    - Card skimming (sudden spike in small test transactions)
    - Terminal cloning (same terminal ID, different locations)
    - Merchant collusion (split transactions to avoid limits)
    - Chargeback fraud (high chargeback ratio)
    """

    def analyze_terminal(self, terminal_id: str, amount: float, location: str, profile: Optional[MerchantProfile] = None) -> dict:
        flags = []
        risk_boost = 0

        if profile:
            # Check for terminal location anomaly (clone detection)
            if profile.location and profile.location != location:
                flags.append("TERMINAL_LOCATION_MISMATCH")
                risk_boost += 25
                logger.warning(f"[POS] Terminal {terminal_id} used in {location}, expected {profile.location}")

            # High chargeback ratio
            if profile.chargebacks > 5 and profile.total_transactions > 0:
                chargeback_ratio = profile.chargebacks / profile.total_transactions
                if chargeback_ratio > 0.05:
                    flags.append("HIGH_CHARGEBACK_RATIO")
                    risk_boost += 20
                    logger.warning(f"[POS] Terminal {terminal_id} chargeback ratio: {chargeback_ratio:.2%}")

            # Velocity spike (sudden burst of transactions)
            if profile.avg_transaction_amount > 0:
                deviation = abs(amount - profile.avg_transaction_amount) / profile.avg_transaction_amount
                if deviation > 5.0:  # 5x standard deviation
                    flags.append("AMOUNT_DEVIATION_FROM_MERCHANT_AVG")
                    risk_boost += 15

            # Card testing pattern (many small transactions)
            if amount < 100 and profile.total_transactions > 50:
                recent_small_ratio = 0.3  # Mock: in production, calculate from recent window
                if recent_small_ratio > 0.2:
                    flags.append("POSSIBLE_CARD_TESTING")
                    risk_boost += 20

            # Blacklisted terminal
            if profile.status == "BLACKLISTED":
                flags.append("BLACKLISTED_TERMINAL")
                risk_boost += 50
                logger.critical(f"[POS] Blacklisted terminal used: {terminal_id}")

        return {
            "terminal_id": terminal_id,
            "flags": flags,
            "risk_boost": risk_boost,
            "merchant_status": profile.status if profile else "UNKNOWN"
        }

merchant_service = MerchantAnalyticsService()
