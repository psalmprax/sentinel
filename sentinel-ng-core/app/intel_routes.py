"""HTTP routes for session intelligence, customer warnings and the bank consortium."""
from typing import Any, Dict, Optional

from fastapi import APIRouter, Body, Depends, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field as PField
from sqlmodel import Session, select

from .audit import AuditAction, audit_logger
from .consortium import consortium
from .database import get_session
from .models import RiskAssessment
from .rules_engine import rules_provider
from .security import current_actor, verify_api_key
from .session_intel import SessionSignalsIn, record

session_router = APIRouter(prefix="/v1/session", tags=["Session intelligence"],
                           dependencies=[Depends(verify_api_key)])
consortium_router = APIRouter(tags=["Consortium"], dependencies=[Depends(verify_api_key)])
compliance_router = APIRouter(prefix="/v1/admin/compliance", tags=["Compliance"],
                               dependencies=[Depends(verify_api_key)])
channel_router = APIRouter(prefix="/v1/channel", tags=["Channel controls"], dependencies=[Depends(verify_api_key)])
integrations_router = APIRouter(prefix="/v1/admin/integrations", tags=["Integrations"],
                                dependencies=[Depends(verify_api_key)])


# ─────────────────────────────── Session signals ───────────────────────────────

@session_router.post("/signals", status_code=202)
async def submit_signals(payload: SessionSignalsIn, session: Session = Depends(get_session)):
    """Record what was happening on the customer's device during a payment.

    Send this from the bank's backend just before ``/v1/score`` and put the same
    ``session_id`` on the transaction. Only signal values are accepted — never
    keystroke or screen content.
    """
    sig = payload.signals
    if sig.integrity_token and payload.platform == "android":
        from .integrations import CircuitOpenError, ProviderError, play_integrity
        from .session_intel import IntegrityVerdict

        if play_integrity.configured:
            try:
                sig.integrity = IntegrityVerdict(**await play_integrity.verify(sig.integrity_token, payload.session_id))
            except (ProviderError, CircuitOpenError) as exc:
                # Google unreachable: unknown, not failed. attestation_required decides how to treat it.
                sig.integrity = IntegrityVerdict(verified=False, provider="play_integrity", detail=str(exc)[:200])
    row = record(session, payload)
    verdict = sig.integrity.model_dump(exclude_none=True) if sig.integrity else None
    return {"accepted": True, "id": row.id, "session_id": row.session_id, "integrity": verdict}


class WarningResponse(BaseModel):
    transaction_id: str = PField(min_length=1, max_length=128)
    response: str = PField(pattern="^(cancelled|proceeded)$")


@session_router.post("/warning-response")
async def warning_response(body: WarningResponse, session: Session = Depends(get_session)):
    """Record whether the customer cancelled or went ahead after seeing the scam warning."""
    assessment = session.exec(select(RiskAssessment).where(
        RiskAssessment.transaction_id == body.transaction_id).order_by(RiskAssessment.id.desc())).first()
    if not assessment:
        raise HTTPException(404, "Transaction has not been scored")
    if not assessment.customer_warning:
        raise HTTPException(409, "No warning was shown for this transaction")
    if assessment.warning_response:
        raise HTTPException(409, f"Response already recorded ({assessment.warning_response})")
    assessment.warning_response = body.response
    session.add(assessment)
    session.commit()
    return {"transaction_id": body.transaction_id, "warning": assessment.customer_warning,
            "response": body.response}


# ─────────────────────────────── Consortium ───────────────────────────────

@consortium_router.get("/v1/consortium/feed")
async def consortium_feed(since: Optional[str] = Query(None, max_length=40), session: Session = Depends(get_session)):
    """This bank's hashed indicators for consortium peers, signed in ``X-Consortium-Signature``."""
    if not consortium.configured:
        raise HTTPException(503, "Consortium is not configured (CONSORTIUM_MEMBER_ID and CONSORTIUM_KEY)")
    if not rules_provider.get(session).get("consortium_sharing_enabled"):
        raise HTTPException(403, "Sharing with the consortium is switched off (rule consortium_sharing_enabled)")
    body, signature = consortium.feed(session, since)
    return JSONResponse(body, headers={"X-Consortium-Signature": signature} if signature else None)


@consortium_router.get("/v1/admin/consortium")
async def consortium_status(session: Session = Depends(get_session)):
    rules = rules_provider.get(session)
    return {**consortium.status(session),
            "using_indicators": bool(rules.get("consortium_enabled")),
            "sharing": bool(rules.get("consortium_sharing_enabled"))}


@consortium_router.post("/v1/admin/consortium/ingest")
async def consortium_ingest(request: Request, body: Dict[str, Any] = Body(...),
                            x_consortium_signature: str = Header(""),
                            session: Session = Depends(get_session)):
    """Accept a signed feed pushed by a hub or peer. The signature must match the peer's configured secret."""
    try:
        result = consortium.ingest(session, body, x_consortium_signature)
    except PermissionError as exc:
        raise HTTPException(403, str(exc))
    audit_logger.log(AuditAction.CONFIG_CHANGE, actor_id=current_actor(request, None),
                     resource_type="consortium", resource_id=result["member"], details=result)
    return result


@consortium_router.post("/v1/admin/consortium/sync")
async def consortium_sync(request: Request):
    """Pull every configured peer's feed now."""
    if not consortium.configured:
        raise HTTPException(503, "Consortium is not configured")
    results = await consortium.sync_peers()
    audit_logger.log(AuditAction.CONFIG_CHANGE, actor_id=current_actor(request, None),
                     resource_type="consortium", resource_id="sync", details={"results": results})
    return {"results": results}


# ─────────────────────────────── Integrations ───────────────────────────────

@integrations_router.get("")
async def integrations():
    """Which external systems are live or simulated, and how their recent calls went."""
    from .integrations import integration_status

    return integration_status()


class SmsTest(BaseModel):
    phone: str = PField(min_length=7, max_length=20)


@integrations_router.post("/sms/test")
async def sms_test(body: SmsTest, request: Request):
    """Send a test SMS through the configured gateway."""
    from .integrations import CircuitOpenError, ProviderError, sms_gateway

    try:
        result = await sms_gateway.send(body.phone, "SentinelNG test message: your SMS gateway is connected.")
    except (ProviderError, CircuitOpenError) as exc:
        raise HTTPException(502, str(exc))
    audit_logger.log(AuditAction.CONFIG_CHANGE, actor_id=current_actor(request, None),
                     resource_type="integration", resource_id="sms", details={"test": True, **result})
    return result


# ─────────────────────────────── CBN instant-payment controls ───────────────────────────────

class BindRequest(BaseModel):
    account_id: str = PField(min_length=1, max_length=128)
    device_id: str = PField(min_length=4, max_length=256)


@channel_router.post("/devices/bind")
async def bind(body: BindRequest, request: Request, session: Session = Depends(get_session)):
    """Activate the app on a device. Any other device for the account stops being bound, and the
    new-device cool-down starts (CBN: one device at a time, NGN 20,000 for the first 24 hours)."""
    from .payment_controls import bind_device

    binding = bind_device(session, body.account_id, body.device_id)
    audit_logger.log(AuditAction.UPDATE, actor_id=current_actor(request, None), resource_type="device_binding",
                     resource_id=body.account_id, details={"device_id": body.device_id})
    return {"account_id": binding.account_id, "device_id": binding.device_id, "bound_at": binding.bound_at,
            "active": binding.active}


class PaymentSettings(BaseModel):
    instant_transfers_enabled: Optional[bool] = None
    daily_limit: Optional[float] = PField(None, gt=0, le=1e12)
    account_type: Optional[str] = PField(None, pattern="^(individual|corporate)$")
    opened_at: Optional[str] = PField(None, max_length=40)
    language: Optional[str] = PField(None, pattern="^[a-z]{2,3}(-[A-Za-z]{2})?$")
    reset_limit: bool = False


@channel_router.get("/customers/{account_id}/payment-settings")
async def get_payment_settings(account_id: str, session: Session = Depends(get_session)):
    from .payment_controls import PaymentPreference, preference_dict

    return preference_dict(session.get(PaymentPreference, account_id), account_id, rules_provider.get(session))


@channel_router.put("/customers/{account_id}/payment-settings")
async def put_payment_settings(account_id: str, body: PaymentSettings, request: Request,
                               session: Session = Depends(get_session)):
    """Record the customer's choices after the bank has authenticated them with MFA:
    switching instant transfers off or on, or a limit raised after enhanced due diligence."""
    from datetime import datetime, timezone

    from .payment_controls import PaymentPreference, preference_dict

    pref = session.get(PaymentPreference, account_id) or PaymentPreference(account_id=account_id)
    changes = body.model_dump(exclude_none=True, exclude={"reset_limit"})
    for key, value in changes.items():
        setattr(pref, key, value)
    if body.reset_limit:
        pref.daily_limit = None
    actor = current_actor(request, None)
    pref.updated_at, pref.updated_by = datetime.now(timezone.utc).isoformat(), actor
    session.add(pref)
    session.commit()
    session.refresh(pref)
    audit_logger.log(AuditAction.UPDATE, actor_id=actor, resource_type="payment_settings", resource_id=account_id,
                     details={**changes, "reset_limit": body.reset_limit})
    return preference_dict(pref, account_id, rules_provider.get(session))


# ─────────────────────────────── Data protection ───────────────────────────────

@compliance_router.get("/retention")
async def retention_preview(session: Session = Depends(get_session)):
    """The retention policy and what a purge would remove today (nothing is deleted)."""
    from .compliance import retention_policy, run_retention

    return {"policy": retention_policy(), "preview": run_retention(session, dry_run=True)}


@compliance_router.post("/retention/run")
async def retention_run(request: Request, dry_run: bool = Query(True),
                        days: Optional[int] = Query(None, ge=365, le=36500),
                        signal_days: Optional[int] = Query(None, ge=1, le=3650),
                        session: Session = Depends(get_session)):
    """Purge records past retention. Defaults to a dry run; legal holds and the audit log are never touched."""
    from .compliance import run_retention

    result = run_retention(session, dry_run=dry_run, days=days, signal_days=signal_days)
    if not dry_run:
        audit_logger.log(AuditAction.DATA_RETENTION_PURGE, actor_id=current_actor(request, None),
                         resource_type="retention", resource_id="purge", details=result)
    return result


@compliance_router.get("/subject/{account_id}")
async def subject_access(account_id: str, request: Request, session: Session = Depends(get_session)):
    """Everything SentinelNG holds about one account (NDPA right of access). Admin only; audited."""
    from .compliance import subject_export

    export = subject_export(session, account_id)
    audit_logger.log(AuditAction.DATA_SUBJECT_EXPORT, actor_id=current_actor(request, None),
                     resource_type="account", resource_id=account_id, details=export["counts"])
    return export
