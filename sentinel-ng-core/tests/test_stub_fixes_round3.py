"""
Round-3 stub fixes: real card-testing ratio.
"""
import os

import pytest

HEADERS = {"X-Sentinel-Key": os.getenv("SENTINEL_API_KEY", "test-only-api-key")}


class TestCardTestingRatio:
    def _seed_transactions(self, terminal_id: str, small: int, large: int):
        """Insert real Transaction rows so the ratio query has data."""
        from sqlmodel import Session
        from app.database import engine
        from app.models import Transaction

        with Session(engine) as session:
            for i in range(small + large):
                amount = 50.0 if i < small else 5000.0
                session.add(Transaction(
                    transaction_id=f"TXN_CT_{terminal_id}_{i}",
                    sender_id=f"S_{i}", receiver_id="MERCHANT_ACC",
                    amount=amount, currency="NGN", channel="POS",
                    terminal_id=terminal_id,
                    timestamp=f"2024-03-20T10:{i:02d}:00Z",
                ))
            session.commit()

    def test_card_testing_fires_only_on_computed_ratio(self):
        from app.merchant_analytics import MerchantAnalyticsService, MerchantProfile

        self._seed_transactions("TERM_CARDTEST", small=15, large=2)
        svc = MerchantAnalyticsService()
        profile = MerchantProfile(terminal_id="TERM_CARDTEST", total_transactions=100)

        result = svc.analyze_terminal("TERM_CARDTEST", 50.0, "Lagos", profile)
        assert "POSSIBLE_CARD_TESTING" in result["flags"]

    def test_healthy_terminal_not_flagged(self):
        from app.merchant_analytics import MerchantAnalyticsService, MerchantProfile

        self._seed_transactions("TERM_HEALTHY", small=1, large=18)
        svc = MerchantAnalyticsService()
        profile = MerchantProfile(terminal_id="TERM_HEALTHY", total_transactions=100)

        result = svc.analyze_terminal("TERM_HEALTHY", 50.0, "Lagos", profile)
        assert "POSSIBLE_CARD_TESTING" not in result["flags"]

    def test_insufficient_history_never_flags(self):
        from app.merchant_analytics import MerchantAnalyticsService, MerchantProfile

        # Only 3 prior transactions: below the minimum sample size.
        self._seed_transactions("TERM_THIN", small=3, large=0)
        svc = MerchantAnalyticsService()
        profile = MerchantProfile(terminal_id="TERM_THIN", total_transactions=100)

        result = svc.analyze_terminal("TERM_THIN", 50.0, "Lagos", profile)
        assert "POSSIBLE_CARD_TESTING" not in result["flags"]
