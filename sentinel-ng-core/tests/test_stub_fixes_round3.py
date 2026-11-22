"""
Round-3 stub fixes: mobile push delivery honesty and real card-testing ratio.
"""
import os

import pytest

HEADERS = {"X-Sentinel-Key": os.getenv("SENTINEL_API_KEY", "test-only-api-key")}


# ──────────────────── Mobile push: no fabricated delivery ────────────────────

class TestPushDelivery:
    def _service(self):
        from app.mobile_sdk import MobileSDKService, PUSH_PROVIDER_URL, PUSH_PROVIDER_API_KEY
        return MobileSDKService()

    def test_unconfigured_provider_reports_explicit_reason(self, monkeypatch):
        from app import mobile_sdk as mod
        monkeypatch.setattr(mod, "PUSH_PROVIDER_URL", "")
        svc = self._service()
        svc.push_tokens["ACC_PUSH_1"] = "token-123"
        result = svc.send_push_alert("ACC_PUSH_1", "HIGH_RISK", "message")
        assert result["sent"] is False
        assert result["reason"] == "PUSH_PROVIDER_NOT_CONFIGURED"
        assert svc.stats["push_sent"] == 0

    def test_missing_token_reported_without_provider_call(self, monkeypatch):
        from app import mobile_sdk as mod
        monkeypatch.setattr(mod, "PUSH_PROVIDER_URL", "https://push.example")
        monkeypatch.setattr(mod, "PUSH_PROVIDER_API_KEY", "k")
        svc = self._service()
        result = svc.send_push_alert("NEVER_REGISTERED", "HIGH_RISK", "message")
        assert result == {"sent": False, "reason": "NO_PUSH_TOKEN_REGISTERED"}

    def test_successful_delivery_counts_only_on_real_success(self, monkeypatch):
        from app import mobile_sdk as mod

        class FakeResponse:
            status_code = 200
            def json(self):
                return {"message_id": "msg-1"}

        class FakeClient:
            def __init__(self, *a, **k): pass
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def post(self, *a, **k): return FakeResponse()

        monkeypatch.setattr(mod.httpx, "Client", FakeClient)
        monkeypatch.setattr(mod, "PUSH_PROVIDER_URL", "https://push.example")
        monkeypatch.setattr(mod, "PUSH_PROVIDER_API_KEY", "k")

        svc = self._service()
        svc.push_tokens["ACC_PUSH_2"] = "token-456"
        before = svc.stats["push_sent"]
        result = svc.send_push_alert("ACC_PUSH_2", "SUSPICIOUS_LOGIN", "body")
        assert result["sent"] is True
        assert result["provider_message_id"] == "msg-1"
        assert svc.stats["push_sent"] == before + 1

    def test_provider_rejection_is_not_counted_as_sent(self, monkeypatch):
        from app import mobile_sdk as mod

        class FakeResponse:
            status_code = 429
            def json(self):
                return {}

        class FakeClient:
            def __init__(self, *a, **k): pass
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def post(self, *a, **k): return FakeResponse()

        monkeypatch.setattr(mod.httpx, "Client", FakeClient)
        monkeypatch.setattr(mod, "PUSH_PROVIDER_URL", "https://push.example")
        monkeypatch.setattr(mod, "PUSH_PROVIDER_API_KEY", "k")

        svc = self._service()
        svc.push_tokens["ACC_PUSH_3"] = "token-789"
        result = svc.send_push_alert("ACC_PUSH_3", "ALERT", "body")
        assert result["sent"] is False
        assert result["reason"] == "PUSH_PROVIDER_ERROR_429"


# ──────────────────── Card testing: computed ratio, not constant ────────────────────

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
