from fastapi import APIRouter, Depends, HTTPException
from sqlmodel import Session, select
from typing import List, Dict, Any
from .database import get_session
from .models import InvestigationReport, Transaction
from .security import verify_api_key
from .core_banking_adapter import core_adapter

router = APIRouter(
    prefix="/v1/admin",
    tags=["Admin Case Management"],
    dependencies=[Depends(verify_api_key)]
)

@router.get("/cases")
async def get_investigation_cases(session: Session = Depends(get_session)):
    """
    Fetches all investigation reports along with their original transaction details 
    for the human analysts to review.
    """
    # Fetch latest 50 investigations
    statement = select(InvestigationReport).order_by(InvestigationReport.id.desc()).limit(50)
    reports = session.exec(statement).all()
    
    cases = []
    for rep in reports:
        # Fetch associated transaction
        txn = session.get(Transaction, rep.transaction_id)
        cases.append({
            "investigation_id": rep.id,
            "transaction_id": rep.transaction_id,
            "status": rep.status,
            "narrative": rep.narrative,
            "liability_assignment": rep.liability_assignment,
            "transaction_amount": txn.amount if txn else "Unknown",
            "transaction_currency": txn.currency if txn else "Unknown",
            "sender": txn.sender_id if txn else "Unknown",
            "receiver": txn.receiver_id if txn else "Unknown"
        })
        
    return {"cases": cases}

@router.post("/cases/{investigation_id}/resolve")
async def resolve_case(investigation_id: int, action: str, resolution_notes: str, session: Session = Depends(get_session)):
    """
    Allows a human analyst to mark a case as resolved. 
    If action == 'REVERSE', it triggers the Core Banking Adapter.
    """
    report = session.get(InvestigationReport, investigation_id)
    if not report:
        raise HTTPException(status_code=404, detail="Investigation report not found")
        
    core_response = None
    if action.upper() == "REVERSE":
        core_response = await core_adapter.reverse_transaction(
            report.transaction_id, 
            reason=resolution_notes
        )
        report.status = "REVERSED_BY_ANALYST"
    else:
        report.status = "DISMISSED_BY_ANALYST"
        
    session.add(report)
    session.commit()
    
    return {
        "status": "success", 
        "investigation_id": investigation_id, 
        "new_status": report.status,
        "core_banking": core_response
    }
