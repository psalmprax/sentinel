"""
NIBSS Integration Adapters

This module provides adapters for integrating with NIBSS (Nigerian Interbank Settlement Scheme)
services:
- BVN Verification
- Fraud Database Lookup
- NIP (N Instant Payments) Transaction Scoring
- Suspicious Activity Reporting
"""

import os
import httpx
from typing import Optional
from pydantic import BaseModel, Field
from datetime import datetime, timezone
import logging

logger = logging.getLogger("sentinel.nibss")

# Configuration
NIBSS_BVN_API_URL = os.getenv("NIBSS_BVN_API_URL", "").strip().rstrip("/")
NIBSS_BVN_API_KEY = os.getenv("NIBSS_BVN_API_KEY", "")
NIBSS_FRAUD_API_URL = os.getenv("NIBSS_FRAUD_API_URL", "").strip().rstrip("/")
NIBSS_FRAUD_API_KEY = os.getenv("NIBSS_FRAUD_API_KEY", "")
NIBSS_NIP_API_URL = os.getenv("NIBSS_NIP_API_URL", "").strip().rstrip("/")
NIBSS_BANK_CODE = os.getenv("NIBSS_BANK_CODE", "058")
NIBSS_TIMEOUT = int(os.getenv("NIBSS_TIMEOUT_SECONDS", "5"))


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
    """Result of BVN verification."""
    is_verified: bool
    bvn_details: Optional[BVNDetails] = None
    match_score: Optional[float] = None
    error: Optional[str] = None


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
            return BVNVerificationResult(is_verified=False, error="NIBSS_BVN_PROVIDER_NOT_CONFIGURED")
        
        from .tls_client import mtls_client_kwargs
        async with httpx.AsyncClient(timeout=self.timeout, **mtls_client_kwargs("NIBSS")) as client:
            try:
                response = await client.post(
                    f"{self.api_url}/verify",
                    json={
                        "bvn": bvn,
                        "bank_code": NIBSS_BANK_CODE,
                        "biometrics": {
                            "fingerprint": fingerprint,
                            "face": face
                        },
                        "phone_verification": phone
                    },
                    headers={
                        "Authorization": f"Bearer {self.api_key}",
                        "Content-Type": "application/json"
                    }
                )
                
                if response.status_code == 200:
                    data = response.json()
                    return BVNVerificationResult(
                        is_verified=data.get("is_verified", False),
                        bvn_details=BVNDetails(**data["bvn_details"]) if data.get("bvn_details") else None,
                        match_score=data.get("match_score")
                    )
                else:
                    return BVNVerificationResult(
                        is_verified=False,
                        error=f"NIBSS API error: {response.status_code}"
                    )
                    
            except httpx.TimeoutException:
                return BVNVerificationResult(
                    is_verified=False,
                    error="NIBSS BVN verification timed out"
                )
            except Exception as e:
                logger.error(f"BVN verification error: {e}")
                return BVNVerificationResult(
                    is_verified=False,
                    error=str(e)
                )
    
    async def get_details(self, bvn: str) -> Optional[BVNDetails]:
        """Get BVN details without biometric verification."""
        if not self.api_key or not self.api_url:
            return None
        
        from .tls_client import mtls_client_kwargs
        async with httpx.AsyncClient(timeout=self.timeout, **mtls_client_kwargs("NIBSS")) as client:
            try:
                response = await client.get(
                    f"{self.api_url}/{bvn}",
                    headers={"Authorization": f"Bearer {self.api_key}"}
                )
                
                if response.status_code == 200:
                    return BVNDetails(**response.json())
                    
            except Exception as e:
                logger.error(f"Error fetching BVN details: {e}")
        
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
        
        from .tls_client import mtls_client_kwargs
        async with httpx.AsyncClient(timeout=self.timeout, **mtls_client_kwargs("NIBSS")) as client:
            try:
                response = await client.post(
                    f"{self.api_url}/lookup",
                    json={
                        "account": account,
                        "bank_code": NIBSS_BANK_CODE,
                        "include_history": include_history
                    },
                    headers={
                        "Authorization": f"Bearer {self.api_key}",
                        "Content-Type": "application/json"
                    }
                )
                
                if response.status_code == 200:
                    data = response.json()
                    return FraudCheckResult(
                        is_blacklisted=data.get("is_blacklisted", False),
                        fraud_type=data.get("fraud_type"),
                        first_seen=datetime.fromisoformat(data["first_seen"]) if data.get("first_seen") else None,
                        report_count=data.get("report_count", 0),
                        total_amount=data.get("total_amount", 0.0),
                        history=data.get("history", [])
                    )
                else:
                    return FraudCheckResult(
                        is_blacklisted=False,
                        available=False,
                        error=f"NIBSS Fraud API error: {response.status_code}"
                    )
                    
            except httpx.TimeoutException:
                return FraudCheckResult(
                    is_blacklisted=False,
                    available=False,
                    error="NIBSS fraud lookup timed out"
                )
            except Exception as e:
                logger.error(f"Fraud lookup error: {e}")
                return FraudCheckResult(
                    is_blacklisted=False,
                    available=False,
                    error=str(e)
                )
    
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
        
        from .tls_client import mtls_client_kwargs
        async with httpx.AsyncClient(timeout=self.timeout, **mtls_client_kwargs("NIBSS")) as client:
            try:
                response = await client.post(
                    f"{self.api_url}/report",
                    json={
                        "transaction_id": transaction_id,
                        "amount": amount,
                        "parties": parties,
                        "suspicion_reason": suspicion_reason,
                        "reporting_bank": NIBSS_BANK_CODE,
                        "timestamp": datetime.now(timezone.utc).isoformat()
                    },
                    headers={
                        "Authorization": f"Bearer {self.api_key}",
                        "Content-Type": "application/json"
                    }
                )
                
                return response.status_code in (200, 201)
                
            except Exception as e:
                logger.error(f"Error reporting to NIBSS: {e}")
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
        
        from .tls_client import mtls_client_kwargs
        async with httpx.AsyncClient(timeout=self.timeout, **mtls_client_kwargs("NIBSS")) as client:
            try:
                response = await client.post(
                    f"{self.api_url}/name-inquiry",
                    json={
                        "account_number": account_number,
                        "bank_code": bank_code or self.bank_code
                    },
                    headers={
                        "Authorization": f"Bearer {self.api_key}",
                        "Content-Type": "application/json"
                    }
                )
                
                if response.status_code == 200:
                    return response.json()
                    
            except Exception as e:
                logger.error(f"NIP name inquiry error: {e}")
        
        return {"account_name": "UNKNOWN", "valid": False}
    
    async def get_transaction_status(self, rrn: str) -> dict:
        """Get NIP transaction status."""
        if not self.api_key or not self.api_url:
            return {"rrn": rrn, "status": "UNAVAILABLE", "completed": False}
        
        from .tls_client import mtls_client_kwargs
        async with httpx.AsyncClient(timeout=self.timeout, **mtls_client_kwargs("NIBSS")) as client:
            try:
                response = await client.get(
                    f"{self.api_url}/transaction/{rrn}/status",
                    headers={"Authorization": f"Bearer {self.api_key}"}
                )
                
                if response.status_code == 200:
                    return response.json()
                    
            except Exception as e:
                logger.error(f"NIP status query error: {e}")
        
        return {"rrn": rrn, "status": "UNKNOWN", "completed": False}
    

# Singleton instances
bvn_verifier = BVNVerifier()
fraud_db = NIBSSFraudDB()
nip_adapter = NIBSSNIPAdapter()
