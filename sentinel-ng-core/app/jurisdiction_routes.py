"""
Jurisdiction-neutral API surface.

These endpoints route through the active jurisdiction pack so any client
integration (SDK, bank core, mobile app) works unchanged across markets.
Legacy /v1/nibss/* endpoints remain as Nigeria-specific aliases; new
integrations should use these.

Every capability endpoint returns 501 NOT_SUPPORTED_IN_JURISDICTION when the
active pack lacks the capability — never a fabricated success.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlmodel import Session

from .database import get_session
from .jurisdictions import get_jurisdiction
from .security import verify_api_key

router = APIRouter(
    prefix="/v1",
    tags=["Jurisdiction Services"],
    dependencies=[Depends(verify_api_key)],
)


class IdentityVerifyRequest(BaseModel):
    id_number: str
    biometrics: Optional[Dict[str, Any]] = None


class FraudLookupRequest(BaseModel):
    account: str
    include_history: bool = False


class FraudReportRequest(BaseModel):
    transaction_id: str
    amount: float
    parties: Dict[str, str]
    reason: str


@router.get("/jurisdiction")
async def jurisdiction_info():
    """Discovery: which market capabilities are active on this deployment."""
    pack = get_jurisdiction()
    return {
        "code": pack.code,
        "name": pack.name,
        "default_currency": pack.default_currency,
        "capabilities": pack.capabilities,
    }


@router.post("/identity/verify")
async def verify_identity(request: IdentityVerifyRequest):
    """Verify a customer identifier against the jurisdiction's identity registry."""
    pack = get_jurisdiction()
    if pack.identity is None:
        raise HTTPException(status_code=501, detail="NOT_SUPPORTED_IN_JURISDICTION")
    result = await pack.identity.verify_identity(request.id_number, request.biometrics)
    if not result.available:
        raise HTTPException(status_code=503, detail=result.error or "IDENTITY_PROVIDER_UNAVAILABLE")
    return result


@router.post("/intel/fraud/lookup")
async def fraud_lookup(request: FraudLookupRequest):
    """Check an account against the jurisdiction's shared fraud intelligence."""
    pack = get_jurisdiction()
    if pack.fraud_intel is None:
        raise HTTPException(status_code=501, detail="NOT_SUPPORTED_IN_JURISDICTION")
    result = await pack.fraud_intel.fraud_lookup(request.account, request.include_history)
    if not result.available:
        raise HTTPException(status_code=503, detail=result.error or "FRAUD_INTEL_PROVIDER_UNAVAILABLE")
    return result


@router.post("/intel/fraud/report")
async def fraud_report(request: FraudReportRequest):
    """File a suspicious-activity report with the jurisdiction's fraud database."""
    pack = get_jurisdiction()
    if pack.fraud_intel is None:
        raise HTTPException(status_code=501, detail="NOT_SUPPORTED_IN_JURISDICTION")
    reported = await pack.fraud_intel.report_suspicious_activity(
        transaction_id=request.transaction_id,
        amount=request.amount,
        parties=request.parties,
        reason=request.reason,
    )
    if not reported:
        raise HTTPException(status_code=503, detail="FRAUD_REPORT_REJECTED_OR_UNAVAILABLE")
    return {"reported": True}


@router.get("/payments/name-inquiry/{account_number}")
async def name_inquiry(account_number: str, bank_code: Optional[str] = None):
    """Confirm a beneficiary account name before payment (VoP-style check)."""
    pack = get_jurisdiction()
    if pack.name_inquiry is None:
        raise HTTPException(status_code=501, detail="NOT_SUPPORTED_IN_JURISDICTION")
    result = await pack.name_inquiry.confirm_name(account_number, bank_code)
    if not result.available:
        raise HTTPException(status_code=503, detail=result.error or "NAME_INQUIRY_UNAVAILABLE")
    return result


@router.get("/admin/regulatory/export")
async def regulatory_export(session: Session = Depends(get_session),
                            start_date: Optional[str] = None,
                            end_date: Optional[str] = None):
    """Export the regulator-format return for this jurisdiction (CSV)."""
    pack = get_jurisdiction()
    if pack.regulatory is None:
        raise HTTPException(status_code=501, detail="NOT_SUPPORTED_IN_JURISDICTION")
    csv_content = pack.regulatory.export_regulatory_csv(session, start_date=start_date, end_date=end_date)
    from fastapi.responses import StreamingResponse
    import io
    return StreamingResponse(
        io.StringIO(csv_content),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{pack.code}_regulatory_return.csv"'},
    )
