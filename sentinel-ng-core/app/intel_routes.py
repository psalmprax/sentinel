"""HTTP routes for session intelligence, customer warnings and the bank consortium."""
import os
from typing import Any, Dict, Literal, Optional

from fastapi import APIRouter, Body, Depends, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field as PField
from sqlmodel import Session, select

from .audit import AuditAction, audit_logger
from .consortium import ConsortiumDispute, consortium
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


class NetworkScoreIn(BaseModel):
    entity_type: Literal["account", "device", "phone"] = "account"
    value: str = PField(..., min_length=1, max_length=128)


@consortium_router.post("/v1/consortium/network-score")
async def consortium_network_score(body: NetworkScoreIn):
    """How strongly other member banks have reported this account, device or phone (0-100), and by whom.
    POST so the identifier stays out of URLs and access logs."""
    if not consortium.configured:
        raise HTTPException(503, "Consortium is not configured (CONSORTIUM_MEMBER_ID and CONSORTIUM_KEY)")
    hits = consortium.lookup([(body.entity_type, body.value, "party")])
    if not hits:
        return {"score": 0, "reporters": [], "categories": [], "latest": None}
    hit = hits[0]
    return {"score": hit["score"], "reporters": hit["reporters"], "categories": hit["categories"],
            "latest": hit["latest"]}


class DisputeIn(BaseModel):
    entity_type: Literal["account", "device", "phone"] = "account"
    value: str = PField(..., min_length=1, max_length=128)
    reason: str = PField(..., min_length=10, max_length=500)
    reporter: Optional[str] = PField(None, max_length=32)


def _dispute_view(d: ConsortiumDispute, own: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    view = d.model_dump()
    if own is not None and d.indicator in own:          # incoming: which of our reports this is
        view["entity_type"], view["value"] = own[d.indicator]
    return view


@consortium_router.post("/v1/admin/consortium/disputes", status_code=201)
async def consortium_open_dispute(request: Request, body: DisputeIn, session: Session = Depends(get_session)):
    """Dispute other banks' reports about one of this bank's own customers. The reports stop counting here at
    once; each reporter is sent the dispute to uphold or retract."""
    try:
        disputes = consortium.open_dispute(session, body.entity_type, body.value, body.reason, body.reporter)
    except ValueError as exc:
        raise HTTPException(503, str(exc))
    if not disputes:
        raise HTTPException(404, "No other bank has reported this " + body.entity_type)
    delivery = [await consortium.send_dispute(d) for d in disputes]
    audit_logger.log(AuditAction.CONFIG_CHANGE, actor_id=current_actor(request, None), resource_type="consortium",
                     resource_id="dispute", details={"disputes": [d.id for d in disputes], "delivery": delivery})
    return {"disputes": [_dispute_view(d) for d in disputes], "delivery": delivery}


@consortium_router.post("/v1/consortium/disputes", status_code=202)
async def consortium_receive_dispute(body: Dict[str, Any] = Body(...), x_consortium_signature: str = Header(""),
                                     session: Session = Depends(get_session)):
    """A member bank disputes one of this bank's reports (signed with that member's secret)."""
    try:
        dispute = consortium.receive_dispute(session, body, x_consortium_signature)
    except PermissionError as exc:
        raise HTTPException(403, str(exc))
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    return {"dispute_id": dispute.id, "status": dispute.status}


@consortium_router.get("/v1/admin/consortium/disputes")
async def consortium_disputes(direction: Optional[Literal["incoming", "outgoing"]] = None,
                              status: Optional[Literal["open", "upheld", "retracted"]] = None,
                              limit: int = Query(100, ge=1, le=1000), session: Session = Depends(get_session)):
    """Disputes this deployment sent and received. Incoming ones show which of its accounts they concern, so
    only a platform credential may read them in a shared deployment."""
    from .tenancy import current_tenant

    if current_tenant():
        raise HTTPException(403, "Consortium disputes need a platform credential")
    q = select(ConsortiumDispute).order_by(ConsortiumDispute.id.desc()).limit(limit)
    if direction:
        q = q.where(ConsortiumDispute.direction == direction)
    if status:
        q = q.where(ConsortiumDispute.status == status)
    rows = session.exec(q).all()
    own = consortium.own_values(session) if any(d.direction == "incoming" for d in rows) else None
    return {"disputes": [_dispute_view(d, own) for d in rows]}


class DisputeResolutionIn(BaseModel):
    action: Literal["uphold", "retract"]
    note: str = PField("", max_length=500)


@consortium_router.post("/v1/admin/consortium/disputes/{dispute_id}/resolve")
async def consortium_resolve_dispute(dispute_id: int, body: DisputeResolutionIn, request: Request,
                                     session: Session = Depends(get_session)):
    """Uphold a disputed report, or retract it: it leaves this bank's feed and peers drop it on their next sync."""
    actor = current_actor(request, None) or "unknown"
    try:
        dispute = consortium.resolve_dispute(session, dispute_id, body.action, actor, body.note)
    except LookupError as exc:
        raise HTTPException(404, str(exc))
    except ValueError as exc:
        raise HTTPException(409, str(exc))
    audit_logger.log(AuditAction.CONFIG_CHANGE, actor_id=actor, resource_type="consortium_dispute",
                     resource_id=str(dispute_id), details={"action": body.action})
    return _dispute_view(dispute)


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


class CoreTest(BaseModel):
    operation: Literal["profile", "contact"]
    account_id: str = PField(..., min_length=1, max_length=128)


@integrations_router.get("/core-banking/mapping")
async def core_mapping_check():
    """Which operations the CORE_BANKING_MAPPING file covers, and any problems in it."""
    from .integrations import CoreMapping, core_banking

    covered = {name: core_banking.mapping.operation(name) is not None for name in CoreMapping.OPERATIONS}
    return {"mapping_file": os.getenv("CORE_BANKING_MAPPING") or None, "core_banking_url_set": core_banking.live,
            "operations_mapped": covered, "problems": core_banking.mapping.errors()}


@integrations_router.post("/core-banking/test")
async def core_mapping_test(body: CoreTest, request: Request):
    """Try a read-only operation against the bank's core and show what SentinelNG understood from the reply.
    Restrictions and reversals are never run from here."""
    from .integrations import CircuitOpenError, NotConfiguredError, ProviderError, core_banking

    if not core_banking.live:
        raise HTTPException(503, "Core banking is not configured (CORE_BANKING_URL is not set)")
    try:
        if body.operation == "contact":
            result: Any = await core_banking.contact(body.account_id)
        else:
            profile = await core_banking.profile(body.account_id)
            result = profile.model_dump() if profile is not None else None
    except (ProviderError, CircuitOpenError, NotConfiguredError) as exc:
        raise HTTPException(502, str(exc))
    audit_logger.log(AuditAction.CONFIG_CHANGE, actor_id=current_actor(request, None), resource_type="integration",
                     resource_id="core_banking", details={"test": body.operation, "found": result is not None})
    return {"operation": body.operation, "found": result is not None, "result": result}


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
