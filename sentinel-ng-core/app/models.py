from pydantic import field_validator
from datetime import datetime, timezone
from enum import Enum
from typing import List, Optional

from sqlmodel import Field, SQLModel


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()

class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

class Action(str, Enum):
    APPROVE = "APPROVE"
    MFA = "MFA_REQUIRED"
    FREEZE = "ACCOUNT_FREEZE"
    REVIEW = "MANUAL_REVIEW"

class AccountStatus(str, Enum):
    ACTIVE = "ACTIVE"
    FROZEN = "FROZEN"
    UNDER_INVESTIGATION = "UNDER_INVESTIGATION"

class AccountProfile(SQLModel, table=True):
    account_id: str = Field(primary_key=True)
    status: AccountStatus = Field(default=AccountStatus.ACTIVE)
    total_deposit_volume: float = 0.0
    total_withdrawal_volume: float = 0.0
    last_known_imei: Optional[str] = None
    last_known_ip: Optional[str] = None
    last_known_device_id: Optional[str] = None
    last_activity: Optional[str] = None
    home_branch: Optional[str] = None
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)

class TransactionBase(SQLModel):
    """Validated transaction payload (shared by the request schema and the table)."""
    transaction_id: str = Field(min_length=1, max_length=128)
    sender_id: str = Field(min_length=1, max_length=128)
    receiver_id: str = Field(min_length=1, max_length=128)
    amount: float = Field(ge=0)
    currency: str = Field(default="NGN", min_length=3, max_length=8)
    channel: str = Field(min_length=1, max_length=32)  # ATM, POS, WEB, MOBILE, USSD, SWIFT
    terminal_id: Optional[str] = None
    hardware_imei: Optional[str] = None
    ip_address: Optional[str] = None
    device_fingerprint: Optional[str] = None
    location: Optional[str] = None
    branch_id: Optional[str] = None
    branch_city: Optional[str] = None
    description: Optional[str] = None
    # USSD & Voice Metadata
    ussd_imsi: Optional[str] = None
    ussd_lac: Optional[str] = None
    voice_sample_hash: Optional[str] = None
    # Links the payment to device/session signals sent with the session SDK
    session_id: Optional[str] = Field(default=None, max_length=128)
    # "outflow" (our customer is paying) or "inflow" (our customer is being paid)
    direction: str = Field(default="outflow", max_length=8)
    # Channel signal payloads (populated by clients that can supply them;
    # scorers skip the corresponding checks when absent instead of guessing)
    crypto_asset: Optional[str] = Field(default=None, max_length=16)        # BTC, ETH, XMR ...
    vasp_name: Optional[str] = Field(default=None, max_length=128)          # exchange/wallet provider
    vasp_jurisdiction: Optional[str] = Field(default=None, max_length=8)    # ISO country of VASP HQ
    mcc: Optional[str] = Field(default=None, max_length=8)                  # merchant category code (POS)
    terminal_tenure_days: Optional[int] = Field(default=None, ge=0)         # days since terminal registration
    video_facial_jitter: Optional[float] = None                             # MOBILE_ONBOARDING signals
    video_texture_entropy: Optional[float] = None
    video_blink_rate_bpm: Optional[float] = None
    video_audio_sync_diff_ms: Optional[float] = None
    timestamp: str


class Transaction(TransactionBase, table=True):
    transaction_id: str = Field(primary_key=True, min_length=1, max_length=128)
    sender_id: str = Field(min_length=1, max_length=128, index=True)
    receiver_id: str = Field(min_length=1, max_length=128, index=True)
    # Set from the caller's credential, never from the request body
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)


class TransactionIn(TransactionBase):
    """Request body for /v1/score. Table models skip validation, so requests use this."""

    @field_validator("direction")
    @classmethod
    def _direction(cls, value: str) -> str:
        value = (value or "outflow").lower()
        if value not in ("outflow", "inflow"):
            raise ValueError("direction must be 'outflow' or 'inflow'")
        return value



class VoiceEnrollment(SQLModel, table=True):
    """Enrolled voiceprint hash per account — prerequisite for speaker verification."""
    id: Optional[int] = Field(default=None, primary_key=True)
    account_id: str = Field(index=True, max_length=128)
    voiceprint_hash: str = Field(max_length=128)
    enrolled_at: str = Field(max_length=40)
    active: bool = True
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)


class EventOutbox(SQLModel, table=True):
    """Events NATS could not take yet; the broker's connector delivers them in order when it recovers."""
    __tablename__ = "event_outbox"
    id: Optional[int] = Field(default=None, primary_key=True)
    subject: str = Field(max_length=200, index=True)
    payload: str
    attempts: int = 0
    created_at: str = Field(default_factory=utc_now_iso, max_length=40)
    published_at: Optional[str] = Field(default=None, index=True, max_length=40)


class RiskAssessment(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    transaction_id: str = Field(foreign_key="transaction.transaction_id")
    risk_score: float = Field(..., ge=0, le=100)
    risk_level: RiskLevel
    recommended_action: Action
    flags: str  # Comma-separated for portability across SQLite/PostgreSQL
    analysis: str
    created_at: Optional[str] = Field(default_factory=utc_now_iso)
    # Explainability: JSON list of {code, points, description}
    reasons: Optional[str] = None
    # Probability from the ML model (0-1) when the model is enabled
    ml_score: Optional[float] = None
    # Shadow-mode decision for the candidate rule set (never enforced)
    shadow_score: Optional[float] = None
    shadow_level: Optional[str] = None
    # Scam warning returned to the bank's app, and the customer's answer (cancelled / proceeded)
    customer_warning: Optional[str] = None
    warning_response: Optional[str] = None
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)

class InvestigationReport(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    transaction_id: str = Field(foreign_key="transaction.transaction_id")
    narrative: str
    liability_assignment: str
    status: str
    # Workflow: ownership and the CBN response-time SLA
    assigned_to: Optional[str] = None
    created_at: Optional[str] = Field(default_factory=utc_now_iso)
    sla_due_at: Optional[str] = None
    resolved_at: Optional[str] = None
    resolved_by: Optional[str] = None
    resolution_notes: Optional[str] = None
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)
    # SLA clock control: paused while waiting on the customer; escalated once breached
    paused_at: Optional[str] = None
    paused_reason: Optional[str] = None
    escalated_at: Optional[str] = None

class SystemRule(SQLModel, table=True):
    """Dynamic risk engine configuration - adjustable without code deployment."""
    rule_key: str = Field(primary_key=True)
    rule_value: str
    description: Optional[str] = None
    category: str = "scoring"  # scoring, velocity, kyc, notification

# Non-persistent models can remain as SQLModel without table=True (similar to Pydantic)
class MeshQueryResponse(SQLModel):
    receiver_id: str
    mule_cluster_hits: int
    threat_level: str
    peer_nodes_queried: int
    status: str = "NO_FEDERATION_DATA"

class StaffRiskReport(SQLModel):
    staff_id: str
    branch_id: str
    risk_score: int
    alerts: List[str]
    status: str

class AuthResponse(SQLModel):
    user_id: str
    auth_method: str
    status: str
    otp_used: bool

class RegistrationRequest(SQLModel):
    bvn: str
    email: str
    phone: str
    device_id: str
    ip_address: str

class OnboardingResponse(SQLModel):
    score: float
    flags: List[str]
    recommendation: str
    bvn_verified: bool
