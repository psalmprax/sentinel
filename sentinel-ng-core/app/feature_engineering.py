"""
Feature Engineering Pipeline for ML-Based Fraud Detection
Extracts behavioral, temporal, geographic, and network features
from raw transaction data for model training and real-time inference.
"""
import math
import logging
from typing import Dict, List, Optional, Tuple
from datetime import datetime, timedelta, timezone
from sqlmodel import Session, select

logger = logging.getLogger("sentinel.ml.features")


class FeatureExtractor:
    """
    Transforms raw transaction data into ML-ready feature vectors.
    
    Feature Categories:
    1. Transaction Features (amount, currency, channel)
    2. Temporal Features (hour, day, is_weekend, velocity)
    3. Behavioral Features (deposit/withdrawal ratio, account age patterns)
    4. Geographic Features (distance from home, cross-border, regional risk)
    5. Device Features (device changes, IP changes, IMEI mismatches)
    6. Network Features (sender-receiver patterns, new recipients)
    """

    # ──────────────────── Transaction Features ────────────────────

    @staticmethod
    def extract_transaction_features(amount: float, currency: str, channel: str) -> Dict[str, float]:
        """Core transaction value and channel features."""
        channel_encoding = {
            "WEB": 0, "MOBILE": 1, "POS": 2, "ATM": 3,
            "USSD": 4, "BANK_TRANSFER": 5, "NIP": 6
        }
        # Relative to the deployment: the home currency carries no risk, a foreign fiat currency a
        # little, crypto-assets more.
        from .fx import normalise_code, reporting_currency

        home = reporting_currency()
        crypto = {"BTC": 0.8, "ETH": 0.8, "XMR": 0.9, "USDT": 0.7, "USDC": 0.7}
        code = normalise_code(currency) or home
        currency_risk_value = 0.0 if code == home else crypto.get(code, 0.3)

        return {
            "amount": amount,
            "amount_log": math.log1p(max(amount, 0.0)),  # Log-transform for skewed distributions (refunds can be < 0)
            "amount_normalized": min(amount / 1_000_000, 1.0),  # Normalize to 0-1
            "is_round_amount": 1.0 if amount % 1000 == 0 and amount > 0 else 0.0,
            "is_small_test": 1.0 if amount < 100 else 0.0,
            "is_large": 1.0 if amount > 500_000 else 0.0,
            "channel_code": float(channel_encoding.get(channel.upper(), 7)),
            "is_card_not_present": 1.0 if channel.upper() in ("WEB", "MOBILE", "USSD") else 0.0,
            "currency_risk": currency_risk_value,
        }

    # ──────────────────── Temporal Features ────────────────────

    @staticmethod
    def extract_temporal_features(timestamp: str) -> Dict[str, float]:
        """Time-based patterns that correlate with fraudulent activity."""
        try:
            dt = datetime.fromisoformat(timestamp)
        except (ValueError, TypeError):
            dt = datetime.now(timezone.utc)

        hour = dt.hour
        day_of_week = dt.weekday()  # 0=Monday, 6=Sunday

        return {
            "hour_of_day": float(hour),
            "hour_sin": math.sin(2 * math.pi * hour / 24),  # Cyclical encoding
            "hour_cos": math.cos(2 * math.pi * hour / 24),
            "day_of_week": float(day_of_week),
            "is_weekend": 1.0 if day_of_week >= 5 else 0.0,
            "is_night": 1.0 if hour < 6 or hour > 22 else 0.0,  # High fraud hours
            "is_business_hours": 1.0 if 9 <= hour <= 17 and day_of_week < 5 else 0.0,
            "is_month_end": 1.0 if dt.day >= 25 else 0.0,  # Salary fraud pattern
            "is_month_start": 1.0 if dt.day <= 5 else 0.0,
        }

    # ──────────────────── Behavioral Features ────────────────────

    @staticmethod
    def extract_behavioral_features(
        total_deposits: float,
        total_withdrawals: float,
        amount: float,
        account_status: str = "ACTIVE",
        total_txn_count: int = 0
    ) -> Dict[str, float]:
        """Account behavioral patterns and anomaly indicators."""
        withdrawal_ratio = (
            total_withdrawals / max(total_deposits, 1.0)
        )
        projected_ratio = (
            (total_withdrawals + amount) / max(total_deposits, 1.0)
        )

        avg_txn = total_withdrawals / max(total_txn_count, 1)
        amount_deviation = abs(amount - avg_txn) / max(avg_txn, 1.0) if avg_txn > 0 else 0.0

        status_encoding = {
            "ACTIVE": 0.0, "UNDER_INVESTIGATION": 0.7, "FROZEN": 1.0
        }

        return {
            "withdrawal_deposit_ratio": min(withdrawal_ratio, 5.0),
            "projected_ratio_after_txn": min(projected_ratio, 5.0),
            "is_ratio_spike": 1.0 if projected_ratio > 2.0 and withdrawal_ratio < 1.5 else 0.0,
            "amount_deviation_from_avg": min(amount_deviation, 10.0),
            "account_status_risk": status_encoding.get(account_status, 0.5),
            "is_dormant_account": 1.0 if total_txn_count < 3 else 0.0,
            "is_high_velocity": 1.0 if total_txn_count > 50 else 0.0,
        }

    # ──────────────────── Geographic Features ────────────────────

    @staticmethod
    def extract_geographic_features(
        location: Optional[str] = None,
        ip_address: Optional[str] = None,
        last_known_ip: Optional[str] = None,
        is_cross_border: bool = False,
        distance_from_home_km: float = 0.0,
        regional_risk_score: float = 0.0
    ) -> Dict[str, float]:
        """Geographic risk indicators."""
        return {
            "has_location": 1.0 if location else 0.0,
            "has_ip": 1.0 if ip_address else 0.0,
            "ip_changed": 1.0 if (ip_address and last_known_ip and ip_address != last_known_ip) else 0.0,
            "is_cross_border": 1.0 if is_cross_border else 0.0,
            "distance_from_home_km": min(distance_from_home_km / 1000, 1.0),  # Normalize
            "regional_risk_score": regional_risk_score / 10.0,  # Normalize to 0-1
        }

    # ──────────────────── Device Features ────────────────────

    @staticmethod
    def extract_device_features(
        hardware_imei: Optional[str] = None,
        device_fingerprint: Optional[str] = None,
        last_known_imei: Optional[str] = None,
        last_known_device: Optional[str] = None,
    ) -> Dict[str, float]:
        """Device identity and spoofing indicators."""
        imei_changed = (
            hardware_imei and last_known_imei and
            hardware_imei != last_known_imei
        )
        device_changed = (
            device_fingerprint and last_known_device and
            device_fingerprint != last_known_device
        )

        return {
            "has_imei": 1.0 if hardware_imei else 0.0,
            "has_device_fp": 1.0 if device_fingerprint else 0.0,
            "imei_changed": 1.0 if imei_changed else 0.0,
            "device_changed": 1.0 if device_changed else 0.0,
            "both_device_and_ip_changed": 1.0 if (imei_changed and device_changed) else 0.0,
        }

    # ──────────────────── Network Features ────────────────────

    @staticmethod
    def extract_network_features(
        sender_id: str,
        receiver_id: str,
        is_new_recipient: bool = False,
        terminal_id: Optional[str] = None
    ) -> Dict[str, float]:
        """Sender-receiver relationship and network patterns."""
        return {
            "is_self_transfer": 1.0 if sender_id == receiver_id else 0.0,
            "is_new_recipient": 1.0 if is_new_recipient else 0.0,
            "has_terminal": 1.0 if terminal_id else 0.0,
            "is_blacklisted_terminal": 1.0 if (terminal_id and terminal_id.startswith("TERM_BLACK_")) else 0.0,
        }

    # ──────────────────── Full Feature Vector ────────────────────

    def extract_all_features(
        self,
        amount: float,
        currency: str,
        channel: str,
        timestamp: str,
        sender_id: str,
        receiver_id: str,
        total_deposits: float = 0.0,
        total_withdrawals: float = 0.0,
        account_status: str = "ACTIVE",
        total_txn_count: int = 0,
        location: Optional[str] = None,
        ip_address: Optional[str] = None,
        last_known_ip: Optional[str] = None,
        is_cross_border: bool = False,
        distance_from_home_km: float = 0.0,
        regional_risk_score: float = 0.0,
        hardware_imei: Optional[str] = None,
        device_fingerprint: Optional[str] = None,
        last_known_imei: Optional[str] = None,
        last_known_device: Optional[str] = None,
        is_new_recipient: bool = False,
        terminal_id: Optional[str] = None
    ) -> Dict[str, float]:
        """
        Extracts the complete feature vector for a transaction.
        Returns a flat dictionary of ~35 features ready for model input.
        """
        features = {}
        features.update(self.extract_transaction_features(amount, currency, channel))
        features.update(self.extract_temporal_features(timestamp))
        features.update(self.extract_behavioral_features(
            total_deposits, total_withdrawals, amount, account_status, total_txn_count
        ))
        features.update(self.extract_geographic_features(
            location, ip_address, last_known_ip,
            is_cross_border, distance_from_home_km, regional_risk_score
        ))
        features.update(self.extract_device_features(
            hardware_imei, device_fingerprint, last_known_imei, last_known_device
        ))
        features.update(self.extract_network_features(
            sender_id, receiver_id, is_new_recipient, terminal_id
        ))

        return features

    def get_feature_names(self) -> List[str]:
        """Returns ordered list of feature names for model training."""
        sample = self.extract_all_features(
            amount=0, currency="", channel="WEB",
            timestamp=datetime.now(timezone.utc).isoformat(),
            sender_id="X", receiver_id="Y"
        )
        return sorted(sample.keys())


# Singleton
feature_extractor = FeatureExtractor()
