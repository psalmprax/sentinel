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

class Transaction(SQLModel, table=True):
    transaction_id: str = Field(primary_key=True)
    sender_id: str
    receiver_id: str
    amount: float
    currency: str = "NGN"
    channel: str  # ATM, POS, WEB, MOBILE
    terminal_id: Optional[str] = None
    location: Optional[str] = None
    description: Optional[str] = None
    timestamp: str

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

# Non-persistent models can remain as SQLModel without table=True (similar to Pydantic)
class MeshQueryResponse(SQLModel):
    receiver_id: str
    mule_cluster_hits: int
    threat_level: str
    peer_nodes_queried: int

class StaffRiskReport(SQLModel):
    staff_id: str
    risk_score: int
    alerts: List[str]
    status: str

class AuthResponse(SQLModel):
    user_id: str
    auth_method: str
    status: str
    otp_used: bool
