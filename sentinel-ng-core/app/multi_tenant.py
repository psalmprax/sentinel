"""
Multi-Tenant Bank Models
Supports both individual bank deployment and inter-bank federation.
"""
from sqlmodel import SQLModel, Field, Relationship
from typing import Optional, List
from enum import Enum
from datetime import datetime, timezone


class BankStatus(str, Enum):
    ACTIVE = "ACTIVE"
    SUSPENDED = "SUSPENDED"
    PENDING_APPROVAL = "PENDING_APPROVAL"


class BankType(str, Enum):
    COMMERCIAL = "COMMERCIAL"
    MICROFINANCE = "MICROFINANCE"
    DIGITAL = "DIGITAL"
    PAYMENT_SERVICE = "PAYMENT_SERVICE"


class Bank(SQLModel, table=True):
    """
    Represents a participating bank in the SentinelNG federation.
    Each bank is a tenant with its own configuration and API keys.
    """
    id: Optional[int] = Field(default=None, primary_key=True)
    bank_code: str = Field(unique=True, index=True)  # e.g., "044" for Access, "058" for GTBank
    bank_name: str
    bank_type: BankType = Field(default=BankType.COMMERCIAL)
    status: BankStatus = Field(default=BankStatus.PENDING_APPROVAL)
    
    # Connection details
    api_base_url: Optional[str] = None
    nats_subject_prefix: str = ""  # e.g., "zenith", "gtb" - used for inter-bank NATS topics
    
    # Security
    api_key_hash: str  # Hashed API key for this bank
    jwt_secret: Optional[str] = None
    
    # Federation settings
    is_federation_enabled: bool = Field(default=True)
    sharing_level: str = "peers"  # "none", "peers", "all"
    
    # Metadata
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    approved_at: Optional[str] = None


class BankAPIKey(SQLModel, table=True):
    """
    API Key management per bank for tenant isolation.
    """
    id: Optional[int] = Field(default=None, primary_key=True)
    bank_id: int = Field(foreign_key="bank.id")
    key_prefix: str  # First 8 chars for identification
    key_hash: str
    key_name: str = "primary"  # primary, readonly, analyst
    is_active: bool = True
    expires_at: Optional[str] = None
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class InterBankAlert(SQLModel, table=True):
    """
    Cross-bank fraud alerts shared between federation participants.
    """
    id: Optional[int] = Field(default=None, primary_key=True)
    
    # Alert details
    alert_type: str  # MULE_DETECTED, COMPROMISED_CARD, PHISHING, SUSPICIOUS_PATTERN
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    
    # Related entities (can be from other banks)
    account_id: str
    account_bank_code: str  # Bank that detected/owns the account
    related_accounts: Optional[str] = None  # JSON array of related account IDs
    
    # Transaction context
    transaction_id: Optional[str] = None
    amount: Optional[float] = None
    currency: str = "NGN"
    
    # Alert content
    description: str
    recommended_action: Optional[str] = None
    
    # Sharing
    originating_bank_id: int = Field(foreign_key="bank.id")
    target_banks: Optional[str] = None  # JSON array of bank codes, or "ALL"
    
    # Status
    status: str = "ACTIVE"  # ACTIVE, ACKNOWLEDGED, RESOLVED, EXPIRED
    
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    expires_at: Optional[str] = None


class InterBankCaseReferral(SQLModel, table=True):
    """
    Formal case referrals between banks for collaborative investigation.
    """
    id: Optional[int] = Field(default=None, primary_key=True)
    
    # Case details
    case_reference: str = Field(unique=True)  # e.g., "REF-001-2024-ZENITH-GTB"
    referring_bank_id: int = Field(foreign_key="bank.id")
    receiving_bank_id: int = Field(foreign_key="bank.id")
    
    # Subject
    subject_account_id: str
    subject_name: Optional[str] = None
    
    # Case content
    case_type: str  # FRAUD_INVESTIGATION, ASSISTANCE_REQUEST, INTELLIGENCE_SHARING
    description: str
    evidence_summary: Optional[str] = None
    
    # Status
    status: str = "PENDING"  # PENDING, ACCEPTED, IN_PROGRESS, COMPLETED, REJECTED
    
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    resolved_at: Optional[str] = None


class FederationNode(SQLModel, table=True):
    """
    Tracks federated node connectivity and health.
    """
    id: Optional[int] = Field(default=None, primary_key=True)
    bank_id: int = Field(foreign_key="bank.id")
    
    # Connection info
    nats_connected: bool = False
    last_heartbeat: Optional[str] = None
    last_sync: Optional[str] = None
    
    # Stats
    alerts_shared: int = 0
    alerts_received: int = 0
    queries_sent: int = 0
    queries_received: int = 0
    
    # Status
    is_active: bool = True


# Extended models with tenant isolation

class TenantTransaction(SQLModel, table=True):
    """
    Tenant-scoped transaction for multi-bank deployment.
    Replaces the original Transaction model in multi-tenant mode.
    """
    id: Optional[int] = Field(default=None, primary_key=True)
    bank_id: int = Field(foreign_key="bank.id", index=True)
    
    transaction_id: str = Field(index=True)
    sender_id: str
    receiver_id: str
    amount: float
    currency: str = "NGN"
    channel: str
    terminal_id: Optional[str] = None
    hardware_imei: Optional[str] = None
    ip_address: Optional[str] = None
    device_fingerprint: Optional[str] = None
    location: Optional[str] = None
    description: Optional[str] = None
    timestamp: str
    
    # Ensure unique transaction per bank
    __table_args__ = (
        {'sqlite_autoincrement': True},
    )


class TenantRiskAssessment(SQLModel, table=True):
    """
    Tenant-scoped risk assessment.
    """
    id: Optional[int] = Field(default=None, primary_key=True)
    bank_id: int = Field(foreign_key="bank.id", index=True)
    transaction_id: str = Field(index=True)
    risk_score: float
    risk_level: str
    recommended_action: str
    flags: str
    analysis: str
    
    __table_args__ = (
        {'sqlite_autoincrement': True},
    )
