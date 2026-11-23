"""
Fraud Claim Workflow
Handles customer dispute lifecycle from submission through investigation to resolution.
"""
import logging
from typing import Optional, List, Tuple
from datetime import datetime, timezone
from sqlmodel import SQLModel, Field
from fastapi import APIRouter, Depends, HTTPException, Request, Query
from sqlmodel import Session, select
from .database import get_session
from .security import verify_api_key

logger = logging.getLogger("sentinel.claims")


class FraudClaim(SQLModel, table=True):
    """Tracks the full lifecycle of a customer fraud dispute."""
    id: Optional[int] = Field(default=None, primary_key=True)
    transaction_id: str
    claimant_account_id: str
    claim_type: str  # UNAUTHORIZED_TXN, CARD_NOT_PRESENT, ATM_DISPUTE, POS_DISPUTE, PHISHING
    description: str
    amount_disputed: float
    status: str = "SUBMITTED"  # SUBMITTED, UNDER_REVIEW, APPROVED, DENIED, REFUNDED
    submitted_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    resolved_at: Optional[str] = None
    resolution_notes: Optional[str] = None
    assigned_analyst: Optional[str] = None
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)
    # Resolution deadline (rule dispute_resolution_days); overdue disputes are reported
    due_at: Optional[str] = None


router = APIRouter(
    prefix="/v1/claims",
    tags=["Fraud Claims"],
    dependencies=[Depends(verify_api_key)]
)

def check_friendly_fraud_propensity(account_id: str, session: Session) -> Tuple[float, List[str]]:
    """
    Calculate the likelihood of a dispute being first-party (friendly) fraud.
    """
    # 1. Lifetime Dispute Count
    statement = select(FraudClaim).where(FraudClaim.claimant_account_id == account_id)
    existing_claims = session.exec(statement).all()
    
    # 2. Approved-to-Submitted Ratio
    # If a user has 5+ claims and more than 50% were DENIED or SUSPICIOUS
    total = len(existing_claims)
    denied = len([c for c in existing_claims if c.status == "DENIED"])
    
    score = 0.0
    flags = []
    
    if total >= 3:
        score += 20 * total
        flags.append(f"HIGH_CLAIM_VOLUME ({total})")
        
    if total > 0 and (denied / total) > 0.4:
        score += 40
        flags.append("PRIOR_DENIED_CLAIMS_FREQUENT")
        
    return min(score, 100), flags

OPEN_CLAIM_STATES = ("SUBMITTED", "UNDER_REVIEW")


def _due_date(session: Session) -> str:
    from datetime import timedelta, timezone

    from .rules_engine import rules_provider

    days = int(rules_provider.get(session).get("dispute_resolution_days", 14))
    return (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()


def _with_deadline(claim: "FraudClaim") -> dict:
    from datetime import timezone

    data = claim.model_dump()
    now = datetime.now(timezone.utc).isoformat()
    data["overdue"] = bool(claim.due_at and claim.status in OPEN_CLAIM_STATES and claim.due_at < now)
    return data


@router.post("/")
async def submit_claim(
    transaction_id: str,
    claimant_account_id: str,
    claim_type: str,
    description: str,
    amount_disputed: float,
    session: Session = Depends(get_session)
):
    """
    Customer submits a fraud dispute claim.
    """
    # Calculate Friendly Fraud Propensity Score
    propensity_score, propensity_flags = check_friendly_fraud_propensity(claimant_account_id, session)

    claim = FraudClaim(
        transaction_id=transaction_id,
        claimant_account_id=claimant_account_id,
        claim_type=claim_type,
        description=description,
        amount_disputed=amount_disputed,
        status="UNDER_REVIEW" if propensity_score > 50 else "SUBMITTED",
        due_at=_due_date(session),
        resolution_notes=f"Propensity Score: {propensity_score}%. Flags: {','.join(propensity_flags)}" if propensity_flags else None
    )
    session.add(claim)
    session.commit()
    session.refresh(claim)

    logger.info(f"[CLAIM] New fraud claim #{claim.id} submitted for txn {transaction_id}. Propensity: {propensity_score}%")

    if propensity_score >= 80:
        return {
            "status": "flagged",
            "claim_id": claim.id,
            "message": "Security Alert: This claim has triggered an automated 'Friendly Fraud' review and requires manual bank verification.",
            "propensity_score": propensity_score
        }

    return {
        "status": "success",
        "claim_id": claim.id,
        "message": "Your fraud claim has been submitted and is under review."
    }


@router.get("/")
async def list_claims(status: Optional[str] = None, limit: int = Query(100, ge=1, le=1000), session: Session = Depends(get_session)):
    """Lists fraud claims newest first, optionally filtered by status."""
    statement = select(FraudClaim)
    if status:
        statement = statement.where(FraudClaim.status == status.upper())
    statement = statement.order_by(FraudClaim.id.desc()).limit(max(1, min(limit, 500)))

    claims = session.exec(statement).all()
    rows = [_with_deadline(c) for c in claims]
    return {"claims": rows, "overdue": sum(1 for r in rows if r["overdue"])}


@router.get("/{claim_id}")
async def get_claim(claim_id: int, session: Session = Depends(get_session)):
    """Gets details of a specific fraud claim."""
    claim = session.get(FraudClaim, claim_id)
    if not claim:
        raise HTTPException(status_code=404, detail="Claim not found")
    return claim


@router.put("/{claim_id}/resolve")
async def resolve_claim(
    claim_id: int,
    new_status: str,
    resolution_notes: str,
    request: Request,
    assigned_analyst: Optional[str] = None,
    session: Session = Depends(get_session)
):
    """
    Analyst resolves a fraud claim - approve for refund, deny, or escalate.
    """
    claim = session.get(FraudClaim, claim_id)
    if not claim:
        raise HTTPException(status_code=404, detail="Claim not found")

    valid_statuses = ["UNDER_REVIEW", "APPROVED", "DENIED", "REFUNDED"]
    if new_status.upper() not in valid_statuses:
        raise HTTPException(status_code=400, detail=f"Invalid status. Must be one of: {valid_statuses}")

    from .security import current_actor

    assigned_analyst = current_actor(request, assigned_analyst) or "analyst"
    claim.status = new_status.upper()
    claim.resolution_notes = resolution_notes
    claim.assigned_analyst = assigned_analyst
    claim.resolved_at = datetime.now(timezone.utc).isoformat()

    session.add(claim)
    session.commit()

    logger.info(f"[CLAIM] Claim #{claim_id} resolved as {new_status} by {assigned_analyst}")

    return {
        "status": "success",
        "claim_id": claim_id,
        "new_status": claim.status,
        "resolution_notes": resolution_notes
    }
