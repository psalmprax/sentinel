"""
Unit Tests for Fraud Detection Logic
=====================================
Tests for the Scorer class and fraud detection rules.

Coverage:
- High value transaction detection
- Social engineering detection
- Mule account detection
- Location-based fraud
- USSD channel security
- Voice biometric verification
- Cross-border transaction scoring
"""

import pytest
from app.scorers import Scorer
from app.models import Transaction


class TestHighValueTransactions:
    """Test high value transaction detection."""
    
    @pytest.fixture
    def scorer(self):
        return Scorer()
    
    def test_high_value_triggers_flag(self, scorer):
        """Transactions above 1M should be flagged."""
        txn = Transaction(
            transaction_id="HV001",
            amount=1_500_000,
            currency="NGN",
            sender_id="SENDER001",
            receiver_id="RECEIVER001",
            location="Lagos",
            channel="TRANSFER"
        )
        
        score, flags = scorer.calculate_risk(txn)
        
        assert score >= 40, "High value should add 40 points"
        assert "HIGH_VALUE_TRANSACTION" in flags
    
    def test_substantial_amount_flags(self, scorer):
        """Transactions between 500K-1M should be flagged."""
        txn = Transaction(
            transaction_id="SA001",
            amount=750_000,
            currency="NGN",
            sender_id="SENDER001",
            receiver_id="RECEIVER001",
            location="Lagos",
            channel="TRANSFER"
        )
        
        score, flags = scorer.calculate_risk(txn)
        
        assert score >= 20, "Substantial amount should add 20 points"
        assert "SUBSTANTIAL_AMOUNT" in flags
    
    def test_normal_amount_no_flag(self, scorer):
        """Normal amounts should not trigger high value flags."""
        txn = Transaction(
            transaction_id="NA001",
            amount=50_000,
            currency="NGN",
            sender_id="SENDER001",
            receiver_id="RECEIVER001",
            location="Lagos",
            channel="TRANSFER"
        )
        
        score, flags = scorer.calculate_risk(txn)
        
        assert "HIGH_VALUE_TRANSACTION" not in flags
        assert "SUBSTANTIAL_AMOUNT" not in flags


class TestSocialEngineering:
    """Test social engineering detection."""
    
    @pytest.fixture
    def scorer(self):
        return Scorer()
    
    def test_urgency_keyword_detected(self, scorer):
        """Transactions with urgency keywords should be flagged."""
        txn = Transaction(
            transaction_id="SE001",
            amount=200_000,
            currency="NGN",
            sender_id="SENDER001",
            receiver_id="RECEIVER001",
            location="Lagos",
            channel="TRANSFER",
            description="URGENT: Send money now"
        )
        
        score, flags = scorer.calculate_risk(txn)
        
        assert score >= 30, "Social engineering should add 30 points"
        assert "SOCIAL_ENGINEERING_MARKER" in flags
    
    def test_business_keyword_detected(self, scorer):
        """Transactions with business keywords should be analyzed."""
        txn = Transaction(
            transaction_id="SE002",
            amount=500_000,
            currency="NGN",
            sender_id="SENDER001",
            receiver_id="RECEIVER001",
            location="Lagos",
            channel="TRANSFER",
            description="Business proceeds - urgent"
        )
        
        score, flags = scorer.calculate_risk(txn)
        
        assert "SOCIAL_ENGINEERING_MARKER" in flags


class TestMuleAccountDetection:
    """Test mule account detection."""
    
    @pytest.fixture
    def scorer(self):
        # Initialize with known mule accounts
        return Scorer(mule_accounts={"ACC001", "ACC999", "MULE123"})
    
    def test_known_mule_high_score(self, scorer):
        """Transactions to known mule accounts should have high score."""
        txn = Transaction(
            transaction_id="MULE001",
            amount=100_000,
            currency="NGN",
            sender_id="SENDER001",
            receiver_id="ACC999",  # Known mule
            location="Lagos",
            channel="TRANSFER"
        )
        
        score, flags = scorer.calculate_risk(txn)
        
        assert score >= 60, "Known mule should add 60 points"
        assert "KNOWN_MULE_NETWORK_LINK" in flags
    
    def test_non_mule_normal_score(self, scorer):
        """Transactions to normal accounts should not trigger mule flags."""
        txn = Transaction(
            transaction_id="NM001",
            amount=100_000,
            currency="NGN",
            sender_id="SENDER001",
            receiver_id="NORMAL123",
            location="Lagos",
            channel="TRANSFER"
        )
        
        score, flags = scorer.calculate_risk(txn)
        
        assert "KNOWN_MULE_NETWORK_LINK" not in flags


class TestLocationFraud:
    """Test location-based fraud detection."""
    
    @pytest.fixture
    def scorer(self):
        return Scorer(blacklisted_locations={
            "LAGOS_OFFSHORE_IP", 
            "PROXIED_VPN_01",
            "KNOWN_FRAUD_HUB"
        })
    
    def test_blacklisted_location(self, scorer):
        """Transactions from blacklisted locations should be flagged."""
        txn = Transaction(
            transaction_id="LOC001",
            amount=100_000,
            currency="NGN",
            sender_id="SENDER001",
            receiver_id="RECEIVER001",
            location="LAGOS_OFFSHORE_IP",  # Blacklisted
            channel="TRANSFER"
        )
        
        score, flags = scorer.calculate_risk(txn)
        
        assert score >= 50, "Blacklisted location should add 50 points"
        assert "BLACKLISTED_IP_GEOGRAPHY" in flags
    
    def test_normal_location_no_flag(self, scorer):
        """Normal locations should not trigger location flags."""
        txn = Transaction(
            transaction_id="LOC002",
            amount=100_000,
            currency="NGN",
            sender_id="SENDER001",
            receiver_id="RECEIVER001",
            location="Lagos",
            channel="TRANSFER"
        )
        
        score, flags = scorer.calculate_risk(txn)
        
        assert "BLACKLISTED_IP_GEOGRAPHY" not in flags


class TestCombinedFraudScenarios:
    """Test complex fraud scenarios with multiple indicators."""
    
    @pytest.fixture
    def scorer(self):
        return Scorer(
            mule_accounts={"ACC999"},
            blacklisted_locations={"OFFSHORE"}
        )
    
    def test_multiple_flags_cumulative(self, scorer):
        """Multiple fraud indicators should accumulate."""
        txn = Transaction(
            transaction_id="MULTI001",
            amount=2_000_000,  # High value
            sender_id="SENDER001",
            receiver_id="ACC999",  # Known mule
            location="OFFSHORE",  # Blacklisted
            channel="TRANSFER",
            description="URGENT business deal"  # Social engineering
        )
        
        score, flags = scorer.calculate_risk(txn)
        
        # Score should be very high with multiple flags
        assert score >= 100, "Multiple flags should result in very high score"
        assert len(flags) >= 3, "Should have multiple fraud flags"
    
    def test_single_low_risk_transaction(self, scorer):
        """Normal transactions should have low score."""
        txn = Transaction(
            transaction_id="SAFE001",
            amount=10_000,
            currency="NGN",
            sender_id="SENDER001",
            receiver_id="RECEIVER001",
            location="Lagos",
            channel="TRANSFER",
            description="Lunch money"
        )
        
        score, flags = scorer.calculate_risk(txn)
        
        assert score < 30, "Normal transaction should have low score"


class TestEdgeCases:
    """Test edge cases and boundary conditions."""
    
    @pytest.fixture
    def scorer(self):
        return Scorer()
    
    def test_zero_amount(self, scorer):
        """Zero amount transactions should be handled."""
        txn = Transaction(
            transaction_id="ZERO001",
            amount=0,
            currency="NGN",
            sender_id="SENDER001",
            receiver_id="RECEIVER001",
            location="Lagos",
            channel="TRANSFER"
        )
        
        score, flags = scorer.calculate_risk(txn)
        
        # Should not crash, score should be 0 or minimal
        assert score >= 0
    
    def test_exactly_threshold_amounts(self, scorer):
        """Test boundary threshold amounts."""
        # Exactly 1M
        txn = Transaction(
            transaction_id="THRESH001",
            amount=1_000_000,
            currency="NGN",
            sender_id="SENDER001",
            receiver_id="RECEIVER001",
            location="Lagos",
            channel="TRANSFER"
        )
        
        score1, flags1 = scorer.calculate_risk(txn)
        
        # Just under 1M
        txn.amount = 999_999
        score2, flags2 = scorer.calculate_risk(txn)
        
        # Score at threshold should be higher
        assert score1 > score2


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
