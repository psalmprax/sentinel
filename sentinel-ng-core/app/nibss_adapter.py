"""
NIBSS Integration Adapters

Adapters for NIBSS (Nigerian Interbank Settlement Scheme) services:
- BVN Verification
- Fraud Database Lookup and Suspicious Activity Reporting
- NIP (NIBSS Instant Payment) name inquiry and transaction status

Every call goes through the shared resilient client (integrations.ResilientClient):
retries with back-off, a circuit breaker, mTLS from NIBSS_MTLS_* and the provider status
shown on the console's System page. Reports carry an Idempotency-Key, so a retry can't
file the same report twice. When a service is not configured or can't answer, the result
says so (``available=False`` / ``status``) — never a made-up answer such as an "UNKNOWN"
account name.
"""

import logging
import os
from datetime import datetime, timezone
from typing import Optional

from pydantic import BaseModel, Field

logger = logging.getLogger("sentinel.nibss")

# Configuration
NIBSS_BVN_API_URL = os.getenv("NIBSS_BVN_API_URL", "").strip().rstrip("/")
NIBSS_BVN_API_KEY = os.getenv("NIBSS_BVN_API_KEY", "")
NIBSS_FRAUD_API_URL = os.getenv("NIBSS_FRAUD_API_URL", "").strip().rstrip("/")
NIBSS_FRAUD_API_KEY = os.getenv("NIBSS_FRAUD_API_KEY", "")
NIBSS_NIP_API_URL = os.getenv("NIBSS_NIP_API_URL", "").strip().rstrip("/")
NIBSS_BANK_CODE = os.getenv("NIBSS_BANK_CODE", "058")
NIBSS_TIMEOUT = int(os.getenv("NIBSS_TIMEOUT_SECONDS", "5"))


def _client(name: str, retries: int = 1):
    from .integrations import ResilientClient
    from .tls_client import mtls_client_kwargs

    mtls = mtls_client_kwargs("NIBSS")
    return ResilientClient(name, "nibss", timeout=NIBSS_TIMEOUT, retries=retries,
                           cert=mtls.get("cert"), verify=mtls.get("verify", True))


def _failure(exc: Exception) -> str:
    from .integrations import CircuitOpenError

    return "NIBSS_CIRCUIT_OPEN" if isinstance(exc, CircuitOpenError) else f"NIBSS_UNAVAILABLE: {str(exc)[:200]}"


class BVNDetails(BaseModel):
    """BVN details from NIBSS."""
    bvn: str
    first_name: str
    last_name: str
    middle_name: Optional[str] = None
    date_of_birth: str
    phone_number: str
    registration_date: str
    gender: str
    nationality: str
    state_of_origin: str
    lga_of_origin: str
    address: Optional[str] = None
    watch_listed: bool = False
    risk_score: int = 0


class BVNVerificationResult(BaseModel):
    """Result of BVN verification. ``available`` is False when NIBSS gave no answer."""
    is_verified: bool
    bvn_details: Optional[BVNDetails] = None
    match_score: Optional[float] = None
    error: Optional[str] = None
    available: bool = True


class BVNVerifier:
    """NIBSS BVN Verification Adapter."""
    
    def __init__(self):
        self.api_url = NIBSS_BVN_API_URL
        self.api_key = NIBSS_BVN_API_KEY
        self.timeout = NIBSS_TIMEOUT
    
    async def verify(
        self,
        bvn: str,
        fingerprint: Optional[str] = None,
        face: Optional[str] = None,
        phone: Optional[str] = None
    ) -> BVNVerificationResult:
        """
        Verify BVN with biometric matching.
        
        Args:
            bvn: Bank Verification Number
            fingerprint: Base64 encoded fingerprint template
            face: Base64 encoded face image
            phone: Phone number to verify against BVN
            
        Returns:
            BVNVerificationResult with verification status and details
        """
        if not self.api_key or not self.api_url:
            return BVNVerificationResult(is_verified=False, available=False, error="NIBSS_BVN_PROVIDER_NOT_CONFIGURED")
        try:
            response = await _client("nibss_bvn").request(
                "POST", f"{self.api_url}/verify",
                json_body={"bvn": bvn, "bank_code": NIBSS_BANK_CODE,
                           "biometrics": {"fingerprint": fingerprint, "face": face}, "phone_verification": phone},
                headers={"Authorization": f"Bearer {self.api_key}"})
            data = response.json()
        except Exception as exc:  # provider errors, circuit open, malformed body
            logger.error("BVN verification unavailable: %s", exc)
            return BVNVerificationResult(is_verified=False, available=False, error=_failure(exc))
        return BVNVerificationResult(
            is_verified=bool(data.get("is_verified", False)),
            bvn_details=BVNDetails(**data["bvn_details"]) if data.get("bvn_details") else None,
            match_score=data.get("match_score"),
        )

    async def get_details(self, bvn: str) -> Optional[BVNDetails]:
        """Get BVN details without biometric verification."""
        if not self.api_key or not self.api_url:
            return None
        
        try:
            response = await _client("nibss_bvn").request(
                "GET", f"{self.api_url}/{bvn}", headers={"Authorization": f"Bearer {self.api_key}"})
            return BVNDetails(**response.json())
        except Exception as exc:
            logger.error("Error fetching BVN details: %s", exc)
            return None


class FraudCheckResult(BaseModel):
    """Result of fraud database check."""
    is_blacklisted: bool
    fraud_type: Optional[str] = None
    first_seen: Optional[datetime] = None
    report_count: int = 0
    total_amount: float = 0.0
    history: list = Field(default_factory=list)
    available: bool = True
    error: Optional[str] = None


class NIBSSFraudDB:
    """NIBSS Fraud Database Adapter."""
    
    def __init__(self):
        self.api_url = NIBSS_FRAUD_API_URL
        self.api_key = NIBSS_FRAUD_API_KEY
        self.timeout = NIBSS_TIMEOUT
    
    async def lookup(
        self,
        account: str,
        include_history: bool = False
    ) -> FraudCheckResult:
        """
        Check account against NIBSS fraud database.
        
        Args:
            account: Account number to check
            include_history: Include fraud history details
            
        Returns:
            FraudCheckResult with blacklist status and details
        """
        if not self.api_key or not self.api_url:
            return FraudCheckResult(is_blacklisted=False, available=False, error="NIBSS_FRAUD_PROVIDER_NOT_CONFIGURED")
        
        try:
            response = await _client("nibss_fraud").request(
                "POST", f"{self.api_url}/lookup",
                json_body={"account": account, "bank_code": NIBSS_BANK_CODE, "include_history": include_history},
                headers={"Authorization": f"Bearer {self.api_key}"})
            data = response.json()
            return FraudCheckResult(
                is_blacklisted=bool(data.get("is_blacklisted", False)),
                fraud_type=data.get("fraud_type"),
                first_seen=datetime.fromisoformat(data["first_seen"]) if data.get("first_seen") else None,
                report_count=data.get("report_count", 0),
                total_amount=data.get("total_amount", 0.0),
                history=data.get("history", []),
            )
        except Exception as exc:
            logger.error("Fraud lookup unavailable: %s", exc)
            return FraudCheckResult(is_blacklisted=False, available=False, error=_failure(exc))

    async def report_suspicious_activity(
        self,
        transaction_id: str,
        amount: float,
        parties: dict,
        suspicion_reason: str
    ) -> bool:
        """Report suspicious activity to NIBSS fraud database."""
        if not self.api_key or not self.api_url:
            return False
        
        try:
            await _client("nibss_fraud", retries=2).request(
                "POST", f"{self.api_url}/report",
                json_body={"transaction_id": transaction_id, "amount": amount, "parties": parties,
                           "suspicion_reason": suspicion_reason, "reporting_bank": NIBSS_BANK_CODE,
                           "timestamp": datetime.now(timezone.utc).isoformat()},
                headers={"Authorization": f"Bearer {self.api_key}"},
                # One report per transaction: retries (ours or the caller's) can't file it twice.
                idempotency_key=f"sar-{NIBSS_BANK_CODE}-{transaction_id}")
            return True
        except Exception as exc:
            logger.error("Error reporting %s to NIBSS: %s", transaction_id, exc)
            return False


class NIPTransaction(BaseModel):
    """NIP (N Instant Payment) transaction message."""
    rrn: str  # Retrieval Reference Number
    transaction_type: str
    sender_account: str
    sender_bank: str
    recipient_account: str
    recipient_bank: str
    amount: float
    currency: str = "NGN"
    sender_name: str
    recipient_name: str
    sender_location: Optional[str] = None
    transaction_time: datetime


class NIBSSNIPAdapter:
    """NIBSS NIP Gateway Adapter."""
    
    def __init__(self):
        self.api_url = NIBSS_NIP_API_URL
        self.api_key = os.getenv("NIBSS_NIP_API_KEY", "")
        self.bank_code = NIBSS_BANK_CODE
        self.timeout = NIBSS_TIMEOUT
    
    async def query_account(
        self,
        account_number: str,
        bank_code: Optional[str] = None
    ) -> dict:
        """
        Query account name confirmation (NIP name inquiry).
        
        Args:
            account_number: Account to query
            bank_code: Destination bank code (optional)
            
        Returns:
            Dictionary with account details
        """
        if not self.api_key or not self.api_url:
            return {"account_number": account_number, "valid": False, "status": "NOT_CONFIGURED"}
        
        try:
            response = await _client("nibss_nip").request(
                "POST", f"{self.api_url}/name-inquiry",
                json_body={"account_number": account_number, "bank_code": bank_code or self.bank_code},
                headers={"Authorization": f"Bearer {self.api_key}"})
            return response.json()
        except Exception as exc:
            logger.error("NIP name inquiry unavailable: %s", exc)
            return {"account_number": account_number, "valid": False, "status": "UNAVAILABLE", "error": _failure(exc)}

    async def get_transaction_status(self, rrn: str) -> dict:
        """Get NIP transaction status."""
        if not self.api_key or not self.api_url:
            return {"rrn": rrn, "status": "UNAVAILABLE", "completed": False}
        
        try:
            response = await _client("nibss_nip").request(
                "GET", f"{self.api_url}/transaction/{rrn}/status", headers={"Authorization": f"Bearer {self.api_key}"})
            return response.json()
        except Exception as exc:
            logger.error("NIP status query unavailable: %s", exc)
            return {"rrn": rrn, "status": "UNAVAILABLE", "completed": False, "error": _failure(exc)}


# Singleton instances
bvn_verifier = BVNVerifier()
fraud_db = NIBSSFraudDB()
nip_adapter = NIBSSNIPAdapter()
