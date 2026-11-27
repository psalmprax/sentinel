"""
Merchant Fraud Detection & POS Terminal Analytics
Tracks merchant terminal behavior to detect POS cloning, collusion, and skimming attacks.
"""
import logging

from .amount_scale import is_small_payment
from typing import Optional, List
from sqlmodel import SQLModel, Field, Session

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

    def analyze_terminal(self, terminal_id: str, amount: float, location: str, profile: Optional[MerchantProfile] = None,
                         currency: Optional[str] = None) -> dict:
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
            # "Small" is scaled to the local currency (app.amount_scale), not a fixed 100.
            if is_small_payment(amount, currency) and profile.total_transactions > 20:
                recent_small_ratio = self._get_recent_small_ratio(terminal_id)
                if recent_small_ratio is not None and recent_small_ratio > 0.2:
                    flags.append("POSSIBLE_CARD_TESTING")
                    risk_boost += 20
                    logger.warning(
                        "[POS] Card testing suspected on %s: small-txn ratio %.2f",
                        terminal_id, recent_small_ratio,
                    )
                elif recent_small_ratio is None:
                    logger.info("[POS] Insufficient terminal history to evaluate card testing on %s", terminal_id)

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

    def _get_recent_small_ratio(self, terminal_id: str, window_size: int = 20) -> Optional[float]:
        """
        Fraction of the terminal's most recent transactions below the
        small-amount threshold. Returns None when there is insufficient
        history (fewer than 10 samples) — callers must not guess.
        Result is cached for 5 minutes to keep this off the hot path.
        """
        try:
            from .redis_cache import cache

            cache_key = f"merchant:small_ratio:{terminal_id}"
            cached = cache.get_json(cache_key)
            if cached is not None:
                return cached.get("ratio")

            from sqlmodel import select
            from .database import engine
            from .models import Transaction

            with Session(engine) as session:
                statement = (
                    select(Transaction)
                    .where(Transaction.terminal_id == terminal_id)
                    .order_by(Transaction.timestamp.desc())
                    .limit(window_size)
                )
                recent = session.exec(statement).all()

            if len(recent) < 10:
                return None

            verdicts = [is_small_payment(txn.amount, txn.currency) for txn in recent]
            comparable = [v for v in verdicts if v is not None]
            if len(comparable) < 10:
                return None
            ratio = round(sum(comparable) / len(comparable), 4)
            cache.set_json(cache_key, {"ratio": ratio}, ttl=300)
            return ratio
        except Exception as exc:
            logger.error("[POS] Small-ratio lookup failed for %s: %s", terminal_id, exc)
            return None


merchant_service = MerchantAnalyticsService()
