"""
Next-Platform Feature Routes
============================
Endpoints for: entity resolution, behavioral biometrics, payment holds,
follow-the-money tracing, explainability, feature-drift monitoring, model
governance, shadow replay, and bulk scoring. All require authentication;
destructive/admin surfaces live under /v1/admin.
"""
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlmodel import Session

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
async def list_pending_holds(limit: int = 100):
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
    analyst: str
    notes: str = ""


@router.post("/v1/holds/{hold_id}/decision")
async def decide_hold(hold_id: str, decision: HoldDecision):
    from .payment_hold import payment_hold_service, HoldDecisionError
    try:
        return payment_hold_service.decide(hold_id, decision.action, decision.analyst, decision.notes)
    except HoldDecisionError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


# ───────────────────── Explainability ─────────────────────

@router.get("/v1/explain/{txn_id}")
async def explain_decision(txn_id: str, session: Session = Depends(get_session)):
    """
    Line-by-line explanation of a stored decision: exact rule-engine trace,
    approximate ML attributions where a trained ensemble exists, and
    plain-language adverse-action notices.
    """
    from sqlmodel import select
    from .models import Transaction, RiskAssessment
    from .scorers import Scorer
    from .explainer import explainer

    assessment = session.exec(
        select(RiskAssessment).where(RiskAssessment.transaction_id == txn_id)
    ).first()
    txn = session.get(Transaction, txn_id)
    if assessment is None and txn is None:
        raise HTTPException(status_code=404, detail="Transaction not found")

    result: Dict[str, Any] = {
        "transaction_id": txn_id,
        "stored_risk_score": assessment.risk_score if assessment else None,
        "stored_flags": [f for f in assessment.flags.split(",") if f] if assessment else [],
    }

    if txn is not None:
        result["rule_explanation"] = explainer.explain_rules(Scorer(), txn)
    if assessment is not None:
        result["adverse_action_notices"] = explainer.adverse_action_notice(result["stored_flags"])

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
    transaction_id: str,
    max_hops: int = 3,
    lookback_hours: int = 72,
    auto_freeze: bool = False,
    case_reference: str = "",
):
    """
    Trace layering paths outward from a confirmed-fraud transaction.
    auto_freeze=False (default) produces the evidence pack only; freezing
    downstream accounts requires an explicit operator action per trace.
    """
    from .funds_tracer import funds_tracer, MAX_HOPS_HARD_LIMIT

    trace_result = funds_tracer.trace(
        transaction_id=transaction_id,
        max_hops=min(max(max_hops, 1), MAX_HOPS_HARD_LIMIT),
        lookback_hours=max(lookback_hours, 1),
    )
    response: Dict[str, Any] = {
        "trace": trace_result,
        "evidence_pack": funds_tracer.build_evidence_pack(trace_result, case_reference),
    }
    if auto_freeze and trace_result.get("status") == "TRACED":
        response["freeze_results"] = funds_tracer.freeze_downstream_accounts(
            trace_result, exclude=set()
        )
    elif auto_freeze:
        response["freeze_results"] = {"skipped": trace_result.get("status")}
    return response


# ───────────────────── Drift Monitoring ─────────────────────

@admin_router.get("/drift/status")
async def drift_status():
    from .drift_monitor import drift_monitor
    return drift_monitor.status()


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
    actor: str
    notes: str = ""
    status: str = ""     # for generic transitions: PENDING_APPROVAL | APPROVED | REJECTED | RETIRED


@admin_router.post("/model-artifacts/{record_id}/approve")
async def approve_model(record_id: int, action: GovernanceAction):
    from .model_governance import model_governance as model_registry, ModelStatus
    try:
        record = model_registry.transition(record_id, ModelStatus.APPROVED, action.actor)
        return {"status": "APPROVED", "model": record}
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@admin_router.post("/model-artifacts/{record_id}/reject")
async def reject_model(record_id: int, action: GovernanceAction):
    from .model_governance import model_governance as model_registry, ModelStatus
    try:
        record = model_registry.transition(record_id, ModelStatus.REJECTED, action.actor)
        return {"status": "REJECTED", "model": record}
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@admin_router.post("/model-artifacts/{record_id}/retire")
async def retire_model(record_id: int, action: GovernanceAction):
    from .model_governance import model_governance as model_registry, ModelStatus
    try:
        record = model_registry.transition(record_id, ModelStatus.RETIRED, action.actor)
        return {"status": "RETIRED", "model": record}
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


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
async def start_shadow_replay(n_samples: int = 1000):
    """Replay stored decisions against the latest challenger ensemble."""
    from .shadow_replay import shadow_replay_service
    request_id = shadow_replay_service.start_replay(n_samples=n_samples)
    return {"status": "STARTED", "request_id": request_id}


@admin_router.get("/ml/shadow-replay/{request_id}")
async def shadow_replay_status(request_id: str):
    from .shadow_replay import shadow_replay_service
    job = shadow_replay_service.get_job(request_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Replay request not found")
    return job


# ───────────────────── Bulk Scoring ─────────────────────

@admin_router.post("/bulk/score", status_code=202)
async def submit_bulk_score(payload: Dict[str, List[Dict[str, Any]]], session: Session = Depends(get_session)):
    transactions = payload.get("transactions") or []
    try:
        from .bulk_scoring import bulk_scoring_service
        return bulk_scoring_service.submit(transactions)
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
async def bulk_job_results(request_id: str, offset: int = 0, limit: int = 100):
    from .bulk_scoring import bulk_scoring_service
    page = bulk_scoring_service.get_results_page(request_id, offset=offset, limit=limit)
    if page is None:
        raise HTTPException(status_code=404, detail="Results unavailable (job unknown, still running, or expired)")
    return {"results": page, "offset": offset, "count": len(page)}
