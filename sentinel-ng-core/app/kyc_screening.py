"""
KYC/AML Watchlist Screening Service
Screens transaction parties against PEP (Politically Exposed Persons),
sanctions lists, and known fraud watchlists.
"""
import logging
from typing import Optional, List

logger = logging.getLogger("sentinel.kyc")

# Mock Watchlists (In production: connect to WorldCheck, Dow Jones, OFAC, or CBN's own lists)
PEP_WATCHLIST = {
    "ACC-GOV-001", "ACC-GOV-002", "ACC-PEP-MINISTER-001",
    "ACC-DIPLOMAT-NG-045", "ACC-ARMY-GEN-012"
}

SANCTIONS_LIST = {
    "ACC-SANCTIONED-001", "ACC-SANCTIONED-002", "ACC-TERRORIST-FINANCE-001",
    "ACC-IRAN-TRADE-001", "ACC-DPRK-PROXY-001"
}

KNOWN_FRAUD_ACCOUNTS = {
    "ACC-MULE-NETWORK-001", "ACC-MULE-NETWORK-002",
    "ACC-SIM-SWAP-SYNDICATE-001", "ACC-BEC-SCAM-001"
}


class WatchlistScreeningResult:
    def __init__(self):
        self.is_pep: bool = False
        self.is_sanctioned: bool = False
        self.is_known_fraud: bool = False
        self.risk_boost: int = 0
        self.flags: List[str] = []


class KYCScreeningService:
    """
    Screens sender and receiver IDs against multiple watchlists.
    Returns risk adjustments and flags for the scoring engine.
    """

    def screen_account(self, account_id: str) -> WatchlistScreeningResult:
        # ── Cache-aside: check Redis/in-memory first (24h TTL) ──
        try:
            from .redis_cache import cache
            cached = cache.get_kyc_result(account_id)
            if cached is not None:
                result = WatchlistScreeningResult()
                result.is_pep = cached.get("is_pep", False)
                result.is_sanctioned = cached.get("is_sanctioned", False)
                result.is_known_fraud = cached.get("is_known_fraud", False)
                result.risk_boost = cached.get("risk_boost", 0)
                result.flags = cached.get("flags", [])
                return result
        except Exception:
            pass

        result = WatchlistScreeningResult()

        if account_id in PEP_WATCHLIST:
            result.is_pep = True
            result.risk_boost += 15
            result.flags.append("PEP_MATCH")
            logger.warning(f"[KYC] PEP match detected: {account_id}")

        if account_id in SANCTIONS_LIST:
            result.is_sanctioned = True
            result.risk_boost += 50
            result.flags.append("SANCTIONS_HIT")
            logger.critical(f"[KYC] SANCTIONS match detected: {account_id}")

        if account_id in KNOWN_FRAUD_ACCOUNTS:
            result.is_known_fraud = True
            result.risk_boost += 30
            result.flags.append("KNOWN_FRAUD_ACCOUNT")
            logger.warning(f"[KYC] Known fraud account detected: {account_id}")

        # ── Cache the result (24h TTL) ──
        try:
            from .redis_cache import cache
            cache.cache_kyc_result(account_id, {
                "is_pep": result.is_pep, "is_sanctioned": result.is_sanctioned,
                "is_known_fraud": result.is_known_fraud, "risk_boost": result.risk_boost,
                "flags": result.flags,
            })
        except Exception:
            pass

        return result

    def screen_transaction(self, sender_id: str, receiver_id: str) -> WatchlistScreeningResult:
        """Screens both parties of a transaction and returns the combined result."""
        sender_result = self.screen_account(sender_id)
        receiver_result = self.screen_account(receiver_id)

        combined = WatchlistScreeningResult()
        combined.is_pep = sender_result.is_pep or receiver_result.is_pep
        combined.is_sanctioned = sender_result.is_sanctioned or receiver_result.is_sanctioned
        combined.is_known_fraud = sender_result.is_known_fraud or receiver_result.is_known_fraud
        combined.risk_boost = sender_result.risk_boost + receiver_result.risk_boost
        combined.flags = sender_result.flags + receiver_result.flags

        return combined

kyc_service = KYCScreeningService()
