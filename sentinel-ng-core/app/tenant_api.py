"""
Tenant-Aware API Endpoints
Multi-bank scoring and case management with tenant isolation.
"""
from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from sqlmodel import Session, select

from .audit import AuditAction, audit_logger
from .database import get_session
from .tenant_service import TenantContext, get_current_bank
from .multi_tenant import (
    Bank, BankAPIKey, TenantTransaction, TenantRiskAssessment, 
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

async def require_platform_admin(
    request: Request,
    x_sentinel_key: Optional[str] = Header(None, alias="X-Sentinel-Key"),
    authorization: Optional[str] = Header(None),
) -> dict:
    """Platform operators (master key, admin-scoped key or SSO admin) manage the federation."""
    from .security import authenticate, has_scope

    bearer = authorization.split(" ", 1)[1] if authorization and authorization.lower().startswith("bearer ") else None
    principal = authenticate(x_sentinel_key, bearer)
    # A bank's own admin key carries a tenant: it may run its bank, never register, activate or suspend banks
    if not principal or not has_scope(principal, "admin") or principal.get("tenant_id"):
        raise HTTPException(status_code=403, detail="Platform administrator credentials required")
    request.state.principal = principal
    return principal


@router.post("/banks", status_code=201)
async def register_bank(
    bank_code: str = Query(..., min_length=3, max_length=10, pattern=r"^[0-9A-Za-z]+$"),
    bank_name: str = Query(..., min_length=2, max_length=120),
    bank_type: str = "COMMERCIAL",
    activate: bool = Query(False, description="Activate immediately instead of PENDING_APPROVAL"),
    session: Session = Depends(get_session),
    admin: dict = Depends(require_platform_admin),
):
    """
    Register a bank (tenant) and issue its first API key. Platform admin only.

    The key is returned once; only its hash is stored.
    """
    from .multi_tenant import BankStatus, BankType
    from .tenant_service import generate_api_key

    if session.exec(select(Bank).where(Bank.bank_code == bank_code)).first():
        raise HTTPException(status_code=409, detail="Bank code already exists")
    try:
        btype = BankType(bank_type.upper())
    except ValueError:
        raise HTTPException(422, f"bank_type must be one of {[t.value for t in BankType]}")

    full_key, key_hash = generate_api_key()
    bank = Bank(
        bank_code=bank_code,
        bank_name=bank_name,
        bank_type=btype,
        api_key_hash=key_hash,
        status=BankStatus.ACTIVE if activate else BankStatus.PENDING_APPROVAL,
        approved_at=datetime.utcnow().isoformat() if activate else None,
        nats_subject_prefix=bank_code.lower(),
    )
    session.add(bank)
    session.commit()
    session.refresh(bank)
    session.add(BankAPIKey(bank_id=bank.id, key_prefix=full_key[:8], key_hash=key_hash, key_name="primary"))
    session.commit()

    audit_logger.log(AuditAction.TENANT_CREATE, actor_id=admin.get("name"), resource_type="bank",
                     resource_id=bank_code, details={"bank_name": bank_name, "activated": activate})
    return {
        "bank_id": bank.id,
        "bank_code": bank.bank_code,
        "bank_name": bank.bank_name,
        "status": bank.status,
        "api_key": full_key,
        "message": "Store this key now; it will not be shown again.",
    }


@router.patch("/banks/{bank_code}/status")
async def set_bank_status(
    bank_code: str,
    status: str = Query(..., description="ACTIVE | SUSPENDED | PENDING_APPROVAL"),
    session: Session = Depends(get_session),
    admin: dict = Depends(require_platform_admin),
):
    """Approve, suspend or re-activate a bank. Platform admin only."""
    from .multi_tenant import BankStatus

    bank = session.exec(select(Bank).where(Bank.bank_code == bank_code)).first()
    if not bank:
        raise HTTPException(404, "Bank not found")
    try:
        bank.status = BankStatus(status.upper())
    except ValueError:
        raise HTTPException(422, f"status must be one of {[s.value for s in BankStatus]}")
    if bank.status == BankStatus.ACTIVE and not bank.approved_at:
        bank.approved_at = datetime.utcnow().isoformat()
    bank.updated_at = datetime.utcnow().isoformat()
    session.add(bank)
    session.commit()
    audit_logger.log(AuditAction.UPDATE, actor_id=admin.get("name"), resource_type="bank", resource_id=bank_code,
                     details={"status": bank.status.value if hasattr(bank.status, "value") else bank.status})
    return {"bank_code": bank_code, "status": bank.status}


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
    request: Request,
    response: Response,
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
    Score a transaction for this bank with the live decision pipeline (the same decision,
    holds, cases and alerts as POST /v1/score), isolated to the bank: every query and stored
    row is scoped to its tenant (the bank code).

    The bank's own copy (TenantTransaction / TenantRiskAssessment) is still written so
    existing per-bank reports keep working, and high-risk results are shared with the
    federation when the bank participates.
    """
    from .main import score_transaction
    from .models import TransactionIn
    from .tenancy import reset_current_tenant, set_current_tenant

    payload = TransactionIn(
        transaction_id=transaction_id, sender_id=sender_id, receiver_id=receiver_id, amount=amount,
        currency=currency, channel=channel, location=location, description=description,
        timestamp=datetime.now(timezone.utc).isoformat(),
    )
    token = set_current_tenant(tenant.bank_code)
    request.state.principal = {"kind": "bank", "name": tenant.bank_code, "key_id": f"bank:{tenant.bank_code}",
                               "tenant_id": tenant.bank_code, "scopes": ["score"]}
    try:
        decision = await score_transaction(request, response, payload, session)
    finally:
        reset_current_tenant(token)

    level = getattr(decision.risk_level, "value", decision.risk_level)
    action = getattr(decision.recommended_action, "value", decision.recommended_action)
    if response.headers.get("Idempotent-Replayed") != "true":
        session.add(TenantTransaction(
            bank_id=tenant.bank_id, transaction_id=transaction_id, sender_id=sender_id, receiver_id=receiver_id,
            amount=amount, currency=currency, channel=channel, location=location, description=description,
            timestamp=payload.timestamp))
        session.add(TenantRiskAssessment(
            bank_id=tenant.bank_id, transaction_id=transaction_id, risk_score=decision.risk_score,
            risk_level=level, recommended_action=action, flags=decision.flags, analysis=decision.analysis))
        session.commit()

        if tenant.is_federated and decision.risk_score > 50:
            await federation_service.share_alert(
                session=session,
                bank_id=tenant.bank_id,
                alert_type="HIGH_RISK_TRANSACTION",
                severity="HIGH" if decision.risk_score < 80 else "CRITICAL",
                account_id=receiver_id,
                bank_code=tenant.bank_code,
                description=decision.analysis,
                transaction_id=transaction_id,
                amount=amount,
                target_banks="ALL"
            )
    return decision


# ============================================================================
# INTER-BANK ALERTS
# ============================================================================

@router.get("/alerts")
async def get_federation_alerts(
    status: str = "ACTIVE",
    limit: int = Query(50, ge=1, le=1000),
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


