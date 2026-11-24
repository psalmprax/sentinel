"""
Next-Platform Feature Routes
============================
Endpoints for: entity resolution, behavioral biometrics, payment holds,
follow-the-money tracing, explainability, feature-drift monitoring, model
governance, shadow replay, and bulk scoring. All require authentication;
destructive/admin surfaces live under /v1/admin.
"""
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Query
from pydantic import BaseModel
from sqlmodel import Session, select

from .database import get_session
from .security import verify_api_key

router = APIRouter(tags=["Platform"], dependencies=[Depends(verify_api_key)])

admin_router = APIRouter(
    prefix="/v1/admin",
    tags=["Platform Admin"],
    dependencies=[Depends(verify_api_key)],
)


# ───────────────────── Entity Resolution ─────────────────────

class LinkItem(BaseModel):
    account_id: str
    identifier_type: str   # DEVICE | IP | EMAIL | PHONE
    value: str


class LinkRequest(BaseModel):
    links: List[LinkItem]
    source: str = "manual"


@router.post("/v1/entities/link")
async def link_entities(request: LinkRequest):
    """Record observed identifier associations (device/IP/email/phone ↔ account)."""
    from .entity_resolution import entity_resolution
    counts = entity_resolution.link_identifiers(
        [item.model_dump() for item in request.links],
        source=request.source,
    )
    return {"status": "LINKED", **counts}


@router.get("/v1/entities/{account_id}/cluster")
async def get_entity_cluster(account_id: str):
    """Union-find cluster of accounts sharing identifiers with this account."""
    from .entity_resolution import entity_resolution
    return entity_resolution.get_cluster(account_id)


# ───────────────────── Behavioral Biometrics ─────────────────────

@router.post("/v1/behavior/profile")
async def ingest_behavior_profile(session_id: str, account_id: str, telemetry: Dict[str, Any]):
    """Fold raw interaction timing telemetry into the account baseline."""
    from .behavioral_biometrics import behavioral_biometrics
    return behavioral_biometrics.ingest_session(session_id, account_id, telemetry)


@router.post("/v1/behavior/analyze")
async def analyze_behavior(account_id: str, telemetry: Dict[str, Any]):
    """Score a live session's interaction patterns against the baseline."""
    from .behavioral_biometrics import behavioral_biometrics
    return behavioral_biometrics.analyze(account_id, telemetry)


# ───────────────────── Payment Holds ─────────────────────

@router.get("/v1/holds/pending")
async def list_pending_holds(limit: int = Query(100, ge=1, le=1000)):
    from .payment_hold import payment_hold_service
    return {"holds": payment_hold_service.pending_holds(limit=limit)}


@router.get("/v1/holds/{hold_id}")
async def get_hold(hold_id: str):
    from .payment_hold import payment_hold_service
    hold = payment_hold_service.get_hold(hold_id)
    if hold is None:
        raise HTTPException(status_code=404, detail="Hold not found")
    return hold


class HoldDecision(BaseModel):
    action: str          # RELEASE | DECLINE
    analyst: Optional[str] = None  # used for key-authenticated case systems; SSO users are always themselves
    notes: str = ""


@router.post("/v1/holds/{hold_id}/decision")
async def decide_hold(request: Request, hold_id: str, decision: HoldDecision):
    """Release or decline a held payment. Recorded against the SSO user (a body-supplied name
    can't override it) or, for key-authenticated case systems, the analyst they name; audited
    with the credential used, and published on sentinel.hold.decided."""
    from .audit import AuditAction, audit_logger
    from .payment_hold import payment_hold_service, HoldDecisionError
    from .security import current_actor

    actor = current_actor(request, decision.analyst)
    if not actor:
        raise HTTPException(status_code=422, detail="An identified analyst is required")
    if payment_hold_service.get_hold(hold_id) is None:  # tenant-scoped lookup
        raise HTTPException(status_code=404, detail="Hold not found")
    try:
        result = payment_hold_service.decide(hold_id, decision.action, actor, decision.notes)
    except HoldDecisionError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    audit_logger.log(AuditAction.HOLD_DECIDED, actor_id=actor, resource_type="payment_hold", resource_id=hold_id,
                     details={"action": decision.action.upper(), "transaction_id": result["transaction_id"],
                              "credential": (getattr(request.state, "principal", None) or {}).get("key_id")})
    return result


# ───────────────────── Explainability ─────────────────────

@router.get("/v1/explain/{txn_id}")
async def explain_decision(txn_id: str, session: Session = Depends(get_session)):
    """
    Line-by-line explanation of a stored decision.

    ``decision_explanation`` is authoritative: the reason codes stored with the decision, from
    the full pipeline (lists, velocity, consortium, screening, session signals, ML, policy).
    ``rule_recheck`` re-runs only the base rules under today's rules and says whether they
    still agree, which is useful after a rule change. Approximate ML attributions are added
    where a trained ensemble exists, plus plain-language adverse-action notices.
    """
    from sqlmodel import select
    from .models import Transaction, RiskAssessment
    from .scorers import Scorer
    from .explainer import explainer

    assessment = session.exec(
        select(RiskAssessment).where(RiskAssessment.transaction_id == txn_id).order_by(RiskAssessment.id)
    ).first()
    txn = session.get(Transaction, txn_id)
    if assessment is None and txn is None:
        raise HTTPException(status_code=404, detail="Transaction not found")

    result: Dict[str, Any] = {
        "transaction_id": txn_id,
        "stored_risk_score": assessment.risk_score if assessment else None,
        "stored_action": getattr(assessment.recommended_action, "value", assessment.recommended_action) if assessment else None,
        "stored_flags": [f for f in assessment.flags.split(",") if f] if assessment else [],
    }
    if assessment is not None:
        from .decisioning import stored_reasons

        result["decision_explanation"] = explainer.explain_stored(stored_reasons(assessment))
        result["adverse_action_notices"] = explainer.adverse_action_notice(result["stored_flags"])

    if txn is not None:
        from .rules_engine import rules_provider

        recheck = explainer.explain_rules(Scorer(), txn, rules=rules_provider.get(session))
        recheck["note"] = "Base rules only, under today's rules; the stored decision is authoritative."
        result["rule_recheck"] = recheck

    try:
        from .ensemble_scorer import ensemble_scorer
        if ensemble_scorer.is_trained:
            from .feature_engineering import feature_extractor
            from .ml_pipeline import FEATURE_NAMES
            features = feature_extractor.extract_all_features(
                amount=float(txn.amount) if txn else 0.0,
                currency=getattr(txn, "currency", "NGN") or "NGN",
                channel=getattr(txn, "channel", "WEB") or "WEB",
                timestamp=str(getattr(txn, "timestamp", "")) or "2024-01-01T00:00:00Z",
                sender_id=getattr(txn, "sender_id", "UNKNOWN") or "UNKNOWN",
                receiver_id=getattr(txn, "receiver_id", "UNKNOWN") or "UNKNOWN",
            )
            ordered = {name: float(features.get(name, 0.0)) for name in FEATURE_NAMES}
            ml_explanation = explainer.explain_ml(ordered, ensemble_scorer)
            if ml_explanation:
                result["ml_explanation"] = ml_explanation
    except Exception as exc:
        # ML explanation is best-effort; never fail the endpoint.
        result["ml_explanation"] = {"available": False, "reason": str(exc)}

    return result


# ───────────────────── Follow-the-Money (admin) ─────────────────────

@admin_router.post("/trace-funds")
async def trace_funds(
    request: Request,
    transaction_id: str,
    max_hops: int = Query(3, ge=1, le=6),                 # fan-out grows exponentially with hops
    lookback_hours: int = Query(72, ge=1, le=24 * 90),
    auto_freeze: bool = False,
    case_reference: str = "",
    hold_amounts: bool = False,
    hold_days: Optional[float] = Query(None, gt=0, le=365),
    min_share: float = Query(0.1, gt=0, le=1),
    recall_other_banks: bool = False,
):
    """
    Trace the money outward from a confirmed-fraud transaction (time-ordered, splits followed,
    up to five layers). The default produces the evidence pack only. ``hold_amounts`` blocks the
    traced money still in each account for ``hold_days`` (MED 2.0 style; payments out of those
    accounts go to review); ``auto_freeze`` freezes the terminal accounts outright.
    """
    from .funds_tracer import funds_tracer, MAX_HOPS_HARD_LIMIT

    trace_result = funds_tracer.trace(
        transaction_id=transaction_id,
        max_hops=min(max(max_hops, 1), MAX_HOPS_HARD_LIMIT),
        lookback_hours=max(lookback_hours, 1),
        value_decay_threshold=min(max(min_share, 0.0), 1.0),
    )
    response: Dict[str, Any] = {
        "trace": trace_result,
        "evidence_pack": funds_tracer.build_evidence_pack(trace_result, case_reference),
    }
    if hold_amounts and trace_result.get("status") == "TRACED":
        from .audit import AuditAction, audit_logger
        from .security import current_actor

        actor = current_actor(request)
        holds = funds_tracer.hold_traced_amounts(trace_result, case_reference, actor, hold_days)
        for hold in holds:
            audit_logger.log(AuditAction.HOLD_DECIDED, actor_id=actor, resource_type="recovery_hold",
                             resource_id=str(hold["id"]), details={**hold, "origin": transaction_id,
                                                                   "case_reference": case_reference})
        response["recovery_holds"] = holds
    if recall_other_banks and trace_result.get("status") == "TRACED":
        # Money that reached other consortium members: ask each to hold it (recall.py)
        from sqlmodel import Session as _Session

        from .database import engine as _engine
        from .recall import deliver, recalls_for_trace

        with _Session(_engine) as session:
            recalls = recalls_for_trace(session, trace_result, f"Funds traced from {transaction_id}",
                                        case_reference or None)
            for r in recalls:
                await deliver(r)
            response["recalls"] = [{"message_id": r.message_id, "member": r.counterpart, "account": r.account_id,
                                    "amount": r.amount} for r in recalls]
    if auto_freeze and trace_result.get("status") == "TRACED":
        # Same semantics as POST /v1/account/{id}/freeze: Post-No-Debit in the core, audited
        # against the operator, so every freeze from a trace can be accounted for and lifted.
        from .audit import AuditAction, audit_logger
        from .main import _core_restriction
        from .security import current_actor

        actor = current_actor(request)
        freezes = funds_tracer.freeze_downstream_accounts(trace_result, exclude=set())
        reason = f"Funds trace from {transaction_id}" + (f" ({case_reference})" if case_reference else "")
        for account_id, state in freezes.items():
            if state != "FROZEN":
                continue
            core = await _core_restriction(account_id, reason, lift=False)
            audit_logger.log(AuditAction.FREEZE_ACCOUNT, actor_id=actor, resource_type="account",
                             resource_id=account_id, details={"reason": reason, "source": "trace-funds",
                                                              "core_banking": core})
        response["freeze_results"] = freezes
    elif auto_freeze:
        response["freeze_results"] = {"skipped": trace_result.get("status")}
    return response


# ───────────────────── Drift Monitoring ─────────────────────

@admin_router.get("/drift/status")
async def drift_status(session: Session = Depends(get_session)):
    """Feature drift of the champion model (from stored decisions, identical on every replica);
    falls back to the legacy per-process window when no champion is promoted."""
    from fastapi.concurrency import run_in_threadpool

    from .drift_monitor import drift_monitor
    return await run_in_threadpool(drift_monitor.status, session)


@admin_router.post("/drift/reset-window")
async def drift_reset_window():
    from .drift_monitor import drift_monitor
    cleared = drift_monitor.reset_window()
    return {"status": "WINDOW_CLEARED", "cleared_samples": cleared}


# ───────────────────── Model Governance ─────────────────────

@admin_router.get("/model-artifacts")
async def list_models(name: Optional[str] = None):
    from .model_governance import model_governance as model_registry
    records = model_registry.list_records(name)
    return {"models": records, "count": len(records)}


class GovernanceAction(BaseModel):
    notes: str = ""
    actor: Optional[str] = None      # ignored: the authenticated identity is recorded instead


def _governance_step(record_id: int, request: Request, status_name: str, audit_action: str):
    from .audit import AuditAction, audit_logger
    from .model_governance import ModelStatus, model_governance
    from .security import current_actor

    actor = current_actor(request)
    try:
        record = model_governance.transition(record_id, ModelStatus[status_name], actor)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    audit_logger.log(getattr(AuditAction, audit_action, AuditAction.MODEL_PROMOTE), actor_id=actor,
                     resource_type="model_artifact", resource_id=str(record_id), details={"status": status_name})
    return {"status": record["status"], "model": record}


@admin_router.post("/model-artifacts/{record_id}/submit")
async def submit_model(record_id: int, request: Request):
    """Draft -> pending approval (a second person approves)."""
    return _governance_step(record_id, request, "PENDING_APPROVAL", "MODEL_PROMOTE")


@admin_router.post("/model-artifacts/{record_id}/approve")
async def approve_model(record_id: int, request: Request, action: Optional[GovernanceAction] = None):
    """Approve a pending artifact. In production the approver must not be its creator (four eyes)."""
    return _governance_step(record_id, request, "APPROVED", "MODEL_PROMOTE")


@admin_router.post("/model-artifacts/{record_id}/reject")
async def reject_model(record_id: int, request: Request, action: Optional[GovernanceAction] = None):
    return _governance_step(record_id, request, "REJECTED", "MODEL_PROMOTE")


@admin_router.post("/model-artifacts/{record_id}/retire")
async def retire_model(record_id: int, request: Request, action: Optional[GovernanceAction] = None):
    return _governance_step(record_id, request, "RETIRED", "MODEL_PROMOTE")


@admin_router.post("/model-artifacts/{record_id}/deploy")
async def deploy_model(record_id: int, request: Request):
    """Make an approved artifact the serving model (atomic; every worker reloads within MODEL_RELOAD_SECONDS)."""
    from fastapi.concurrency import run_in_threadpool

    from .audit import AuditAction, audit_logger
    from .model_governance import model_governance
    from .security import current_actor

    actor = current_actor(request)
    try:
        record = await run_in_threadpool(model_governance.deploy, record_id, actor)
    except (ValueError, OSError) as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    audit_logger.log(AuditAction.MODEL_PROMOTE, actor_id=actor, resource_type="model_artifact",
                     resource_id=str(record_id), details={"action": "deploy", "version": record["version"]})
    return {"status": "DEPLOYED", "model": record}


@admin_router.get("/model-artifacts/{record_id}/verify-integrity")
async def verify_model_integrity(record_id: int):
    """Re-hash the artifact on disk against its registered digest."""
    from .model_governance import model_governance as model_registry
    records = {r["id"] for r in model_registry.list_records()}
    if record_id not in records:
        raise HTTPException(status_code=404, detail="Model record not found")
    intact = model_registry.verify_artifact_integrity(record_id)
    return {"id": record_id, "integrity_ok": intact}


# ───────────────────── Shadow Replay ─────────────────────

@admin_router.post("/ml/shadow-replay")
async def start_shadow_replay(request: Request, n_samples: int = Query(1000, ge=10, le=100_000), version: Optional[str] = None):
    """Replay recent stored decisions against an outcome-trained candidate model (the newest,
    or ``version``) and report agreement, flips and precision/recall on confirmed outcomes."""
    from fastapi.concurrency import run_in_threadpool

    from .security import current_actor
    from .shadow_replay import shadow_replay_service

    request_id = await run_in_threadpool(shadow_replay_service.start_replay, n_samples, version,
                                         current_actor(request))
    job = shadow_replay_service.get_job(request_id)
    return {"status": job["status"] if job else "FAILED", "request_id": request_id}


@admin_router.get("/ml/shadow-replay/{request_id}")
async def shadow_replay_status(request_id: str):
    from .shadow_replay import shadow_replay_service
    job = shadow_replay_service.get_job(request_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Replay request not found")
    return job


# ───────────────────── Bulk Scoring ─────────────────────

@admin_router.post("/bulk/score", status_code=202)
async def submit_bulk_score(request: Request, payload: Dict[str, List[Dict[str, Any]]]):
    """Score a batch with the live decision pipeline, without storing the items (see bulk_scoring)."""
    from .security import current_actor

    transactions = payload.get("transactions") or []
    try:
        from .bulk_scoring import bulk_scoring_service
        return bulk_scoring_service.submit(transactions, submitted_by=current_actor(request) or "api")
    except ValueError as exc:
        code = str(exc)
        status = 413 if code.startswith("BATCH_TOO_LARGE") else 422
        raise HTTPException(status_code=status, detail=code)


@admin_router.get("/bulk/jobs/{request_id}")
async def bulk_job_status(request_id: str):
    from .bulk_scoring import bulk_scoring_service
    job = bulk_scoring_service.get_job(request_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Bulk job not found")
    return job


@admin_router.get("/bulk/jobs/{request_id}/results")
async def bulk_job_results(request_id: str, offset: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=1000)):
    from .bulk_scoring import bulk_scoring_service
    page = bulk_scoring_service.get_results_page(request_id, offset=offset, limit=limit)
    if page is None:
        raise HTTPException(status_code=404, detail="Results unavailable (job unknown, still running, or expired)")
    return {"results": page, "offset": offset, "count": len(page)}


@admin_router.put("/customer-profiles")
async def upload_customer_profiles(request: Request, profiles: List[Dict[str, Any]],
                                   session: Session = Depends(get_session)):
    """Load KYC profiles used by regulatory filings (up to 1,000 per call). Stored encrypted under
    CUSTOMER_DATA_KEYS. The shape is GET /v1/admin/customer-profiles/schema."""
    from .audit import AuditAction, audit_logger
    from .customer_profiles import CustomerProfile, ProfileKeyError, store
    from .security import current_actor

    if len(profiles) > 1000:
        raise HTTPException(status_code=413, detail="At most 1,000 profiles per call")
    parsed, errors = [], []
    for i, item in enumerate(profiles):
        try:
            parsed.append(CustomerProfile.model_validate(item))
        except ValueError as exc:
            errors.append({"index": i, "error": str(exc)[:500]})
    if errors:
        raise HTTPException(status_code=422, detail={"invalid_profiles": errors[:50]})
    try:
        count = store(session, parsed, tenant_id=getattr(request.state, "tenant_id", None))
    except ProfileKeyError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    audit_logger.log(AuditAction.DATA_EXPORT, actor_id=current_actor(request), resource_type="customer_profile",
                     resource_id="bulk", details={"action": "upload", "count": count})
    return {"stored": count}


@admin_router.get("/customer-profiles/schema")
async def customer_profile_schema():
    from .customer_profiles import profile_json_schema
    return profile_json_schema()


@admin_router.get("/customer-profiles/{account_id}")
async def read_customer_profile(account_id: str, request: Request, session: Session = Depends(get_session)):
    """One stored profile (audited: it is personal data)."""
    from .audit import AuditAction, audit_logger
    from .customer_profiles import ProfileKeyError, stored
    from .security import current_actor

    try:
        profile = stored(session, account_id)
    except ProfileKeyError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    if profile is None:
        raise HTTPException(status_code=404, detail="No stored profile for this account")
    audit_logger.log(AuditAction.DATA_EXPORT, actor_id=current_actor(request), resource_type="customer_profile",
                     resource_id=account_id, details={"action": "read"})
    return profile.model_dump()


@admin_router.delete("/customer-profiles/{account_id}")
async def delete_customer_profile(account_id: str, request: Request, session: Session = Depends(get_session)):
    from .audit import AuditAction, audit_logger
    from .customer_profiles import delete
    from .security import current_actor

    if not delete(session, account_id):
        raise HTTPException(status_code=404, detail="No stored profile for this account")
    audit_logger.log(AuditAction.DATA_EXPORT, actor_id=current_actor(request), resource_type="customer_profile",
                     resource_id=account_id, details={"action": "delete"})
    return {"deleted": account_id}


class WebhookRegistration(BaseModel):
    name: str
    url: str
    events: List[str]
    retry_count: int = 4
    timeout_seconds: int = 10


@admin_router.post("/webhooks", status_code=201)
async def register_webhook(body: WebhookRegistration, request: Request):
    """Register a signed webhook. The secret is shown in this response only: store it to verify signatures."""
    from fastapi.concurrency import run_in_threadpool

    from .audit import AuditAction, audit_logger
    from .security import current_actor
    from .webhooks import webhook_service

    try:
        created = await run_in_threadpool(webhook_service.register, body.name, body.url, body.events,
                                          getattr(request.state, "tenant_id", None), body.retry_count,
                                          body.timeout_seconds)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    audit_logger.log(AuditAction.CREATE, actor_id=current_actor(request), resource_type="webhook",
                     resource_id=str(created["id"]), details={"url": created["url"], "events": created["events"]})
    return created


@admin_router.get("/webhooks")
async def list_webhooks(session: Session = Depends(get_session)):
    from .webhooks import Webhook, WebhookDelivery

    hooks = session.exec(select(Webhook).order_by(Webhook.id)).all()
    out = []
    for hook in hooks:
        recent = session.exec(select(WebhookDelivery).where(WebhookDelivery.webhook_id == hook.id)
                              .order_by(WebhookDelivery.id.desc()).limit(20)).all()
        out.append({"id": hook.id, "name": hook.name, "url": hook.url, "events": hook.events.split(","),
                    "active": hook.is_active,
                    "recent_deliveries": [{"id": d.id, "event": d.event, "success": d.success,
                                           "status_code": d.status_code, "attempts": d.attempts,
                                           "next_attempt_at": d.next_attempt_at} for d in recent]})
    return {"webhooks": out}


@admin_router.delete("/webhooks/{webhook_id}")
async def deactivate_webhook(webhook_id: int, request: Request):
    from .audit import AuditAction, audit_logger
    from .security import current_actor
    from .webhooks import webhook_service

    if not webhook_service.deactivate(webhook_id):
        raise HTTPException(status_code=404, detail="No such webhook")
    audit_logger.log(AuditAction.DELETE, actor_id=current_actor(request), resource_type="webhook",
                     resource_id=str(webhook_id))
    return {"deactivated": webhook_id}


@admin_router.get("/recovery-holds")
async def list_recovery_holds(account_id: Optional[str] = None, status: Optional[str] = "ACTIVE",
                              session: Session = Depends(get_session)):
    from .funds_tracer import RecoveryHold

    query = select(RecoveryHold).order_by(RecoveryHold.id.desc()).limit(500)
    if account_id:
        query = query.where(RecoveryHold.account_id == account_id)
    if status and status.upper() != "ALL":
        query = query.where(RecoveryHold.status == status.upper())
    return [h.model_dump() for h in session.exec(query).all()]


@admin_router.post("/recovery-holds/{hold_id}/close")
async def close_recovery_hold(hold_id: int, request: Request, outcome: str, note: str = "",
                              session: Session = Depends(get_session)):
    """RETURNED (the money went back to the victim) or RELEASED (the holder keeps it)."""
    from .audit import AuditAction, audit_logger
    from .funds_tracer import RecoveryHold
    from .security import current_actor

    outcome = outcome.upper()
    if outcome not in ("RETURNED", "RELEASED"):
        raise HTTPException(status_code=422, detail="outcome must be RETURNED or RELEASED")
    hold = session.get(RecoveryHold, hold_id)
    if hold is None:
        raise HTTPException(status_code=404, detail="No such recovery hold")
    if hold.status != "ACTIVE":
        raise HTTPException(status_code=409, detail=f"Hold is already {hold.status}")
    actor = current_actor(request)
    hold.status, hold.closed_by, hold.note = outcome, actor, note[:1000] or None
    hold.closed_at = datetime.now(timezone.utc).isoformat()
    session.add(hold)
    session.commit()
    audit_logger.log(AuditAction.HOLD_DECIDED, actor_id=actor, resource_type="recovery_hold",
                     resource_id=str(hold_id), details={"outcome": outcome, "amount": hold.amount,
                                                        "account_id": hold.account_id})
    from .recall import hold_closed, report_status

    recall = hold_closed(session, hold)
    if recall is not None:                     # the hold answered another bank's recall: tell it
        await report_status(recall)
    return hold.model_dump()
