"""
Tenant-Aware API Endpoints
Multi-bank scoring and case management with tenant isolation.
"""
from fastapi import APIRouter, Depends, HTTPException
from sqlmodel import Session, select
from typing import List, Optional
from .database import get_session
from .tenant_service import TenantContext, get_current_bank
from .multi_tenant import (
    Bank, TenantTransaction, TenantRiskAssessment, 
    InterBankAlert, InterBankCaseReferral
)
from .scorers import Scorer
from .investigator import SentinelInvestigator
from .federation_service import federation_service
from .models import RiskAssessment, InvestigationReport, RiskLevel, Action


router = APIRouter(prefix="/v1/tenant", tags=["Tenant APIs"])


# ============================================================================
# BANK MANAGEMENT (Super Admin)
# ============================================================================

@router.post("/banks")
async def register_bank(
    bank_code: str,
    bank_name: str,
    bank_type: str = "COMMERCIAL",
    session: Session = Depends(get_session),
    tenant: TenantContext = Depends(get_current_bank)
):
    """
    Register a new bank in the federation. (Super admin only)
    """
    # Check if bank code already exists
    existing = session.exec(select(Bank).where(Bank.bank_code == bank_code)).first()
    if existing:
        raise HTTPException(status_code=400, detail="Bank code already exists")
    
    from .tenant_service import generate_api_key
    _, key_hash = generate_api_key()
    
    bank = Bank(
        bank_code=bank_code,
        bank_name=bank_name,
        bank_type=bank_type,
        api_key_hash=key_hash,
        status="PENDING_APPROVAL"
    )
    session.add(bank)
    session.commit()
    session.refresh(bank)
    
    return {
        "bank_id": bank.id,
        "bank_code": bank.bank_code,
        "bank_name": bank.bank_name,
        "status": bank.status,
        "message": "Bank registered. API key generated."
    }


@router.get("/banks")
async def list_banks(
    status: Optional[str] = None,
    session: Session = Depends(get_session),
    tenant: TenantContext = Depends(get_current_bank)
):
    """List all banks in the federation."""
    if status:
        banks = session.exec(select(Bank).where(Bank.status == status)).all()
    else:
        banks = session.exec(select(Bank)).all()
    
    return {"banks": [
        {
            "bank_code": b.bank_code,
            "bank_name": b.bank_name,
            "bank_type": b.bank_type,
            "status": b.status,
            "is_federation_enabled": b.is_federation_enabled
        }
        for b in banks
    ]}


# ============================================================================
# TENANT-AWARE TRANSACTION SCORING
# ============================================================================

@router.post("/score")
async def score_transaction_tenant(
    transaction_id: str,
    sender_id: str,
    receiver_id: str,
    amount: float,
    channel: str,
    currency: str = "NGN",
    location: str = None,
    description: str = None,
    session: Session = Depends(get_session),
    tenant: TenantContext = Depends(get_current_bank)
):
    """
    Score a transaction with tenant isolation.
    Each bank's transactions are isolated by bank_id.
    """
    # Create tenant-scoped transaction
    txn = TenantTransaction(
        bank_id=tenant.bank_id,
        transaction_id=transaction_id,
        sender_id=sender_id,
        receiver_id=receiver_id,
        amount=amount,
        currency=currency,
        channel=channel,
        location=location,
        description=description,
        timestamp=datetime.now(timezone.utc).isoformat()
    )
    session.add(txn)
    session.commit()
    
    # Score the transaction
    scorer = Scorer()
    score, flags = scorer.calculate_risk(txn)
    level, action = scorer.get_recommendation(score)
    analysis = scorer.analyze_behavior(txn, score, flags)
    
    # Store risk assessment with tenant isolation
    assessment = TenantRiskAssessment(
        bank_id=tenant.bank_id,
        transaction_id=transaction_id,
        risk_score=score,
        risk_level=level.value,
        recommended_action=action.value,
        flags=",".join(flags),
        analysis=analysis
    )
    session.add(assessment)
    session.commit()
    
    # If federated and high risk, share with other banks
    if tenant.is_federated and score > 50:
        await federation_service.share_alert(
            session=session,
            bank_id=tenant.bank_id,
            alert_type="HIGH_RISK_TRANSACTION",
            severity="HIGH" if score < 80 else "CRITICAL",
            account_id=receiver_id,
            bank_code=tenant.bank_code,
            description=analysis,
            transaction_id=transaction_id,
            amount=amount,
            target_banks="ALL"
        )
    
    return RiskAssessment(
        transaction_id=transaction_id,
        risk_score=score,
        risk_level=level,
        recommended_action=action,
        flags=flags,
        analysis=analysis
    )


# ============================================================================
# INTER-BANK ALERTS
# ============================================================================

@router.get("/alerts")
async def get_federation_alerts(
    status: str = "ACTIVE",
    limit: int = 50,
    session: Session = Depends(get_session),
    tenant: TenantContext = Depends(get_current_bank)
):
    """
    Get fraud alerts shared from other banks in the federation.
    """
    alerts = federation_service.get_alerts_for_bank(
        session=session,
        bank_id=tenant.bank_id,
        bank_code=tenant.bank_code,
        status=status,
        limit=limit
    )
    
    return {"alerts": [
        {
            "id": a.id,
            "alert_type": a.alert_type,
            "severity": a.severity,
            "account_id": a.account_id,
            "account_bank_code": a.account_bank_code,
            "description": a.description,
            "transaction_id": a.transaction_id,
            "amount": a.amount,
            "created_at": a.created_at
        }
        for a in alerts
    ]}


@router.post("/alerts/share")
async def share_alert(
    alert_type: str,
    severity: str,
    account_id: str,
    description: str,
    related_accounts: str = None,
    transaction_id: str = None,
    amount: float = None,
    target_banks: str = "ALL",
    session: Session = Depends(get_session),
    tenant: TenantContext = Depends(get_current_bank)
):
    """
    Share a fraud alert with federation participants.
    """
    alert = await federation_service.share_alert(
        session=session,
        bank_id=tenant.bank_id,
        alert_type=alert_type,
        severity=severity,
        account_id=account_id,
        bank_code=tenant.bank_code,
        description=description,
        related_accounts=related_accounts.split(",") if related_accounts else None,
        transaction_id=transaction_id,
        amount=amount,
        target_banks=target_banks
    )
    
    return {
        "alert_id": alert.id,
        "status": "shared",
        "target_banks": target_banks
    }


# ============================================================================
# CROSS-BANK QUERY
# ============================================================================

@router.get("/query/{account_id}")
async def query_account_federation(
    account_id: str,
    session: Session = Depends(get_session),
    tenant: TenantContext = Depends(get_current_bank)
):
    """
    Query other banks for information about an account.
    """
    result = await federation_service.query_account_cross_bank(
        session=session,
        bank_id=tenant.bank_id,
        account_id=account_id,
        requesting_bank_code=tenant.bank_code
    )
    
    return result


# ============================================================================
# CASE REFERRALS
# ============================================================================

@router.post("/cases/refer")
async def create_case_referral(
    receiving_bank_code: str,
    subject_account_id: str,
    case_type: str,
    description: str,
    session: Session = Depends(get_session),
    tenant: TenantContext = Depends(get_current_bank)
):
    """
    Create a formal case referral to another bank.
    """
    # Find receiving bank
    recv_bank = session.exec(
        select(Bank).where(Bank.bank_code == receiving_bank_code)
    ).first()
    
    if not recv_bank:
        raise HTTPException(status_code=404, detail="Receiving bank not found")
    
    result = await federation_service.create_case_referral(
        session=session,
        referring_bank_id=tenant.bank_id,
        receiving_bank_id=recv_bank.id,
        subject_account_id=subject_account_id,
        case_type=case_type,
        description=description
    )
    
    return result


@router.get("/cases/referrals")
async def get_case_referrals(
    direction: str = "received",  # sent or received
    session: Session = Depends(get_session),
    tenant: TenantContext = Depends(get_current_bank)
):
    """
    Get case referrals sent to or received from other banks.
    """
    if direction == "sent":
        cases = session.exec(
            select(InterBankCaseReferral).where(
                InterBankCaseReferral.referring_bank_id == tenant.bank_id
            )
        ).all()
    else:
        cases = session.exec(
            select(InterBankCaseReferral).where(
                InterBankCaseReferral.receiving_bank_id == tenant.bank_id
            )
        ).all()
    
    return {"cases": [
        {
            "case_reference": c.case_reference,
            "case_type": c.case_type,
            "subject_account_id": c.subject_account_id,
            "status": c.status,
            "created_at": c.created_at
        }
        for c in cases
    ]}


# Import datetime
from datetime import datetime, timezone
