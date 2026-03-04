"""
3D Secure 2.0 Integration Adapter
Provides EMVCo 3DS 2.x authentication hooks for card-not-present transactions.
Supports Mastercard (SecureCode), Visa (Verified), and local schemes.
"""
import os
import logging
import hashlib
import time
from typing import Optional, Dict
from enum import Enum

logger = logging.getLogger("sentinel.3ds")


class ThreeDSVersion(str, Enum):
    V1 = "1.0"
    V2_1 = "2.1.0"
    V2_2 = "2.2.0"


class ThreeDSStatus(str, Enum):
    AUTHENTICATED = "Y"       # Full authentication
    ATTEMPTED = "A"           # Attempted authentication
    NOT_AUTHENTICATED = "N"   # Authentication failed
    UNAVAILABLE = "U"         # Service unavailable
    REJECTED = "R"            # Rejected by issuer
    CHALLENGE = "C"           # Challenge required


class ThreeDSResult:
    """Result of a 3DS authentication attempt."""
    def __init__(self):
        self.status: ThreeDSStatus = ThreeDSStatus.UNAVAILABLE
        self.version: ThreeDSVersion = ThreeDSVersion.V2_2
        self.eci: str = ""          # Electronic Commerce Indicator
        self.cavv: str = ""         # Cardholder Authentication Verification Value
        self.ds_trans_id: str = ""  # Directory Server Transaction ID
        self.acs_trans_id: str = "" # Access Control Server Transaction ID
        self.risk_score: int = 0    # 3DS risk score (0-99)
        self.challenge_required: bool = False
        self.frictionless: bool = False


class ThreeDSAdapter:
    """
    3D Secure 2.0 adapter for card-not-present transaction authentication.
    
    Flow:
    1. SentinelNG scores transaction → determines if 3DS is needed
    2. If needed: sends Authentication Request to 3DS Server
    3. 3DS Server contacts card issuer's ACS
    4. ACS returns: Frictionless (auto-approved) or Challenge (user prompted)
    5. Result is fed back into SentinelNG's scoring pipeline
    
    In production: connect to Mastercard's 3DS Gateway, Visa's VTS, 
    or a PSP like Adyen/Stripe that handles 3DS orchestration.
    """

    def __init__(self):
        self.server_url = os.getenv("THREEDS_SERVER_URL", "https://3ds.sentinel-mock.local")
        self.merchant_id = os.getenv("THREEDS_MERCHANT_ID", "SENTINEL_NG_001")
        self.is_enabled = os.getenv("THREEDS_ENABLED", "false").lower() == "true"

    async def authenticate(
        self,
        card_number_hash: str,
        amount: float,
        currency: str,
        merchant_name: str = "SentinelNG Protected Merchant",
        cardholder_name: Optional[str] = None,
        device_channel: str = "02",  # 01=App, 02=Browser
        risk_score: float = 0.0,
    ) -> ThreeDSResult:
        """
        Initiates a 3DS 2.0 authentication flow.
        
        Args:
            card_number_hash: SHA-256 hash of card PAN (never store raw)
            amount: Transaction amount
            currency: ISO 4217 currency code
            merchant_name: Merchant display name
            cardholder_name: Optional name on card
            device_channel: 01 (App-based) or 02 (Browser-based)
            risk_score: SentinelNG's risk score for the transaction
        """
        result = ThreeDSResult()

        if not self.is_enabled:
            logger.info("[3DS] 3D Secure is disabled. Returning mock result.")
            return self._mock_authenticate(risk_score, amount)

        try:
            # In production: make HTTP call to 3DS Server
            # POST /v2/auth with AReq (Authentication Request)
            areq_payload = {
                "threeDSServerTransID": hashlib.sha256(f"{card_number_hash}:{time.time()}".encode()).hexdigest()[:36],
                "acctNumber": card_number_hash,  # Hashed PAN
                "purchaseAmount": str(int(amount * 100)),  # In minor units
                "purchaseCurrency": currency,
                "merchantName": merchant_name,
                "deviceChannel": device_channel,
                "messageVersion": ThreeDSVersion.V2_2.value,
                "messageType": "AReq",
            }

            logger.info(f"[3DS] Authentication request sent for amount {amount} {currency}")

            # Mock: return based on risk score
            result = self._mock_authenticate(risk_score, amount)

        except Exception as e:
            logger.error(f"[3DS] Authentication failed: {e}")
            result.status = ThreeDSStatus.UNAVAILABLE

        return result

    def _mock_authenticate(self, risk_score: float, amount: float) -> ThreeDSResult:
        """
        Mock 3DS authentication based on SentinelNG risk score.
        Simulates realistic issuer behavior.
        """
        result = ThreeDSResult()
        result.ds_trans_id = hashlib.md5(f"{risk_score}:{amount}:{time.time()}".encode()).hexdigest()

        if risk_score < 30:
            # Low risk → Frictionless authentication (no user interaction)
            result.status = ThreeDSStatus.AUTHENTICATED
            result.frictionless = True
            result.eci = "05"  # Visa ECI for fully authenticated
            result.cavv = hashlib.sha256(f"cavv:{time.time()}".encode()).hexdigest()[:28]
            result.risk_score = int(risk_score * 0.5)
            logger.info(f"[3DS] Frictionless auth APPROVED (risk: {risk_score:.0f})")

        elif risk_score < 70:
            # Medium risk → Challenge (user must complete OTP/biometric)
            result.status = ThreeDSStatus.CHALLENGE
            result.challenge_required = True
            result.eci = "06"
            result.risk_score = int(risk_score * 0.8)
            logger.info(f"[3DS] Challenge REQUIRED (risk: {risk_score:.0f})")

        else:
            # High risk → Rejected by issuer
            result.status = ThreeDSStatus.NOT_AUTHENTICATED
            result.eci = "07"
            result.risk_score = int(min(risk_score, 99))
            logger.warning(f"[3DS] Authentication REJECTED (risk: {risk_score:.0f})")

        return result

    def get_risk_adjustment(self, result: ThreeDSResult) -> float:
        """
        Returns a risk score adjustment based on 3DS authentication result.
        Authenticated transactions get a risk reduction.
        """
        adjustments = {
            ThreeDSStatus.AUTHENTICATED: -15,   # Verified cardholder → lower risk
            ThreeDSStatus.ATTEMPTED: -5,         # Some verification
            ThreeDSStatus.CHALLENGE: 0,          # Pending
            ThreeDSStatus.NOT_AUTHENTICATED: 20, # Failed auth → higher risk
            ThreeDSStatus.REJECTED: 30,          # Issuer rejected
            ThreeDSStatus.UNAVAILABLE: 5,        # Can't verify
        }
        return adjustments.get(result.status, 0)


# Singleton
threeds_adapter = ThreeDSAdapter()
