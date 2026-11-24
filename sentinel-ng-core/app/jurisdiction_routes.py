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

from fastapi import APIRouter, Depends, HTTPException, Query, Request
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
    from .jurisdictions import available_packs

    pack = get_jurisdiction()
    return {
        "code": pack.code,
        "name": pack.name,
        "default_currency": pack.default_currency,
        "capabilities": pack.capabilities,
        **{k: v for k, v in pack.describe().items() if k not in ("code", "name", "capabilities")},
        "available_packs": available_packs(),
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
async def fraud_report(request: FraudReportRequest, http_request: Request):
    """File a suspicious-activity report with the jurisdiction's fraud database (audited)."""
    from .audit import AuditAction, audit_logger
    from .security import current_actor

    pack = get_jurisdiction()
    if pack.fraud_intel is None:
        raise HTTPException(status_code=501, detail="NOT_SUPPORTED_IN_JURISDICTION")
    reported = await pack.fraud_intel.report_suspicious_activity(
        transaction_id=request.transaction_id,
        amount=request.amount,
        parties=request.parties,
        reason=request.reason,
    )
    audit_logger.log(AuditAction.REGULATORY_REPORT_FILED if reported else AuditAction.REGULATORY_REPORT_FAILED,
                     actor_id=current_actor(http_request), resource_type="transaction",
                     resource_id=request.transaction_id, details={"jurisdiction": pack.code, "amount": request.amount})
    if not reported:
        raise HTTPException(status_code=503, detail="FRAUD_REPORT_REJECTED_OR_UNAVAILABLE")
    return {"reported": True}


@router.get("/payments/name-inquiry/{account_number}")
async def name_inquiry(account_number: str, bank_code: Optional[str] = None,
                       expected_name: Optional[str] = Query(None, max_length=200)):
    """Confirm a beneficiary before payment (Confirmation of Payee). Pass ``expected_name`` (what
    the payer typed) to get MATCH / CLOSE_MATCH / NO_MATCH; a mismatch is a classic sign of an
    authorised-push-payment scam or a mule account."""
    pack = get_jurisdiction()
    if pack.name_inquiry is None:
        raise HTTPException(status_code=501, detail="NOT_SUPPORTED_IN_JURISDICTION")
    result = await pack.name_inquiry.confirm_name(account_number, bank_code, expected_name=expected_name)
    if not result.available:
        raise HTTPException(status_code=503, detail=result.error or "NAME_INQUIRY_UNAVAILABLE")
    return result


@router.get("/admin/regulatory/export")
async def regulatory_export(request: Request, session: Session = Depends(get_session),
                            start_date: Optional[str] = None,
                            end_date: Optional[str] = None,
                            report_format: Optional[str] = Query(None, alias="format", max_length=16)):
    """Export the regulator-format return for this jurisdiction: the pack's own format (CBN-F-102 CSV,
    FinCEN SAR or UK SAR worksheet, goAML ZIP), or ``format=goaml`` in any market. Contains customer data:
    admin only, and every export is audited."""
    from datetime import date

    from .audit import AuditAction, audit_logger
    from .security import current_actor

    pack = get_jurisdiction()
    if pack.regulatory is None:
        raise HTTPException(status_code=501, detail="NOT_SUPPORTED_IN_JURISDICTION")
    for label, value in (("start_date", start_date), ("end_date", end_date)):
        if value:
            try:
                date.fromisoformat(value[:10])
            except ValueError:
                raise HTTPException(status_code=422, detail=f"{label} must be YYYY-MM-DD")
    audit_logger.log(AuditAction.DATA_EXPORT, actor_id=current_actor(request), resource_type="regulatory_return",
                     resource_id=pack.code, details={"start_date": start_date, "end_date": end_date})
    from .reporting_formats import FORMATS

    reporter = pack.regulatory
    if report_format in FORMATS:
        reporter = FORMATS[report_format]()
    elif report_format not in (None, "", "default"):
        raise HTTPException(status_code=422, detail="format must be 'default' (the pack's return) or one of "
                                                    + ", ".join(sorted(FORMATS)))
    errors = reporter.configuration_errors() if hasattr(reporter, "configuration_errors") else []
    if errors:
        raise HTTPException(status_code=503, detail={"message": "This filing format is not configured for production",
                                                     "missing": errors})
    if getattr(reporter, "needs_profiles", False):
        from .customer_profiles import profiles_for
        from .reporting_formats import own_accounts

        from .fincen_preflight import PreflightFailed

        profiles = await profiles_for(session, own_accounts(session, start_date, end_date))
        try:
            content = reporter.export_regulatory_csv(session, start_date=start_date, end_date=end_date,
                                                     profiles=profiles)
        except PreflightFailed as exc:
            raise HTTPException(status_code=422, detail={"message": "The filing would be rejected; fix these first",
                                                         "problems": exc.problems})
    else:
        content = reporter.export_regulatory_csv(session, start_date=start_date, end_date=end_date)
    from fastapi.responses import Response as RawResponse
    media = getattr(reporter, "media_type", "text/csv")
    extension = getattr(reporter, "extension", "csv")
    return RawResponse(
        content=content if isinstance(content, bytes) else content.encode("utf-8"), media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{pack.code}_regulatory_return.{extension}"'},
    )
