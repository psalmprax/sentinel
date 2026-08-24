from sqlmodel import SQLModel, Field, Relationship
from typing import Optional, List
from enum import Enum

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

class Transaction(SQLModel, table=True):
    transaction_id: str = Field(primary_key=True)
    sender_id: str
    receiver_id: str
    amount: float
    currency: str = "NGN"
    channel: str  # ATM, POS, WEB, MOBILE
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
    # Channel signal payloads (populated by clients that can supply them;
    # scorers skip the corresponding checks when absent instead of guessing)
    crypto_asset: Optional[str] = None          # BTC, ETH, XMR ...
    vasp_name: Optional[str] = None             # exchange/wallet provider
    vasp_jurisdiction: Optional[str] = None     # ISO country of VASP HQ
    mcc: Optional[str] = None                   # merchant category code (POS)
    terminal_tenure_days: Optional[int] = None  # days since terminal registration
    video_facial_jitter: Optional[float] = None     # MOBILE_ONBOARDING signals
    video_texture_entropy: Optional[float] = None
    video_blink_rate_bpm: Optional[float] = None
    video_audio_sync_diff_ms: Optional[float] = None
    timestamp: str

class VoiceEnrollment(SQLModel, table=True):
    """Enrolled voiceprint hash per account — prerequisite for speaker verification."""
    id: Optional[int] = Field(default=None, primary_key=True)
    account_id: str = Field(index=True)
    voiceprint_hash: str
    enrolled_at: str
    active: bool = True

class RiskAssessment(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    transaction_id: str = Field(foreign_key="transaction.transaction_id")
    risk_score: float = Field(..., ge=0, le=100)
    risk_level: RiskLevel
    recommended_action: Action
    flags: str # Stored as comma-separated string for simplicity in SQLite
    analysis: str

class InvestigationReport(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    transaction_id: str = Field(foreign_key="transaction.transaction_id")
    narrative: str
    liability_assignment: str
    status: str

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
