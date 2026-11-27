from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from sqlmodel import Session, select
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from pydantic import BaseModel
from .database import get_session
from .models import InvestigationReport, Transaction, SystemRule
from .security import verify_api_key
from .core_banking_adapter import core_adapter
from .cbn_reporter import generate_cbn_f102_csv
import io
import uuid
import time
from .redis_cache import cache
from .broker import SentinelBroker
from . import analytics
from .audit import AuditAction, audit_logger
from .models import AccountProfile, AccountStatus, RiskAssessment, RiskLevel
from .decisioning import stored_reasons
from .security import current_actor
from . import chargeback as _chargeback_table  # noqa: F401  (registers the chargeback table)
from .rules_engine import (
    DEFAULT_RULES,
    default_for,
    RULE_SPECS,
    parse_value,
    rules_provider,
    serialize_value,
    validate_cross_field,
)

router = APIRouter(
    prefix="/v1/admin",
    tags=["Admin Case Management"],
    dependencies=[Depends(verify_api_key)]
)

# ──────────────────────── Rules (see rules_engine.py) ────────────────────────

RESOLVABLE_ACTIONS = {"REVERSE", "DISMISS"}
RESOLVED_STATES = {"REVERSED_BY_ANALYST", "DISMISSED_BY_ANALYST"}


def seed_default_rules(session: Session):
    """Insert any default rule that is missing (never overwrites tuned values)."""
    rules_provider.seed(session)


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    return forwarded.split(",")[0].strip() if forwarded else (request.client.host if request.client else "")


# ──────────────────────── Console Overview & Feeds ────────────────────────

@router.get("/overview")
def console_overview(hours: int = Query(24, ge=1, le=24 * 30), session: Session = Depends(get_session)):
    """KPIs, risk distribution, hourly volume and top flags for the analyst console."""
    return analytics.overview(session, hours=hours)


@router.get("/transactions")
def list_scored_transactions(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    risk_level: Optional[str] = None,
    q: Optional[str] = Query(None, max_length=128),
    session: Session = Depends(get_session),
):
    """Recently scored transactions with their assessments (newest first)."""
    if risk_level and risk_level.upper() not in {lvl.value for lvl in RiskLevel}:
        raise HTTPException(422, f"Invalid risk_level '{risk_level}'")
    return analytics.recent_transactions(session, limit=limit, offset=offset, risk_level=risk_level, search=q)


@router.get("/accounts/frozen")
def list_frozen_accounts(session: Session = Depends(get_session)):
    rows = session.exec(select(AccountProfile).where(AccountProfile.status == AccountStatus.FROZEN)).all()
    return {"accounts": [{"account_id": r.account_id, "status": r.status.value if hasattr(r.status, "value") else r.status,
                          "last_activity": r.last_activity} for r in rows]}


# ──────────────────────── Case Management ────────────────────────

def _sla_state(rep: InvestigationReport, now_iso: str) -> Optional[str]:
    if rep.status in RESOLVED_STATES:
        if rep.sla_due_at and rep.resolved_at:
            return "met" if rep.resolved_at <= rep.sla_due_at else "missed"
        return None
    if getattr(rep, "paused_at", None):
        return "paused"
    if not rep.sla_due_at:
        return None
    return "breached" if now_iso > rep.sla_due_at else "running"


@router.get("/cases")
def get_investigation_cases(
    request: Request,
    status: Optional[str] = Query(None, description="pending | reversed | dismissed"),
    assigned: Optional[str] = Query(None, description="me | unassigned | <analyst name>"),
    limit: int = Query(100, ge=1, le=500),
    session: Session = Depends(get_session),
):
    """
    Investigation reports with their original transaction details for analyst review.
    """
    statement = select(InvestigationReport).order_by(InvestigationReport.id.desc())
    if status == "pending":
        statement = statement.where(InvestigationReport.status.not_in(list(RESOLVED_STATES)))
    elif status == "reversed":
        statement = statement.where(InvestigationReport.status == "REVERSED_BY_ANALYST")
    elif status == "dismissed":
        statement = statement.where(InvestigationReport.status == "DISMISSED_BY_ANALYST")
    elif status:
        raise HTTPException(422, "status must be one of: pending, reversed, dismissed")
    if assigned == "unassigned":
        statement = statement.where(InvestigationReport.assigned_to.is_(None))
    elif assigned == "me":
        me = current_actor(request, request.query_params.get("analyst_id"))
        statement = statement.where(InvestigationReport.assigned_to == me)
    elif assigned:
        statement = statement.where(InvestigationReport.assigned_to == assigned)
    reports = session.exec(statement.limit(limit)).all()
    now_iso = datetime.now(timezone.utc).isoformat()

    tx_ids = {r.transaction_id for r in reports}
    txns = {t.transaction_id: t for t in session.exec(select(Transaction).where(Transaction.transaction_id.in_(tx_ids))).all()} if tx_ids else {}
    assessments = {}
    if tx_ids:
        for a in session.exec(select(RiskAssessment).where(RiskAssessment.transaction_id.in_(tx_ids)).order_by(RiskAssessment.id)).all():
            assessments[a.transaction_id] = a

    cases = []
    for rep in reports:
        txn = txns.get(rep.transaction_id)
        a = assessments.get(rep.transaction_id)
        cases.append({
            "investigation_id": rep.id,
            "transaction_id": rep.transaction_id,
            "status": rep.status,
            "is_resolved": rep.status in RESOLVED_STATES,
            "narrative": rep.narrative,
            "liability_assignment": rep.liability_assignment,
            "transaction_amount": txn.amount if txn else None,
            "transaction_currency": txn.currency if txn else None,
            "channel": txn.channel if txn else None,
            "location": txn.location if txn else None,
            "sender": txn.sender_id if txn else None,
            "receiver": txn.receiver_id if txn else None,
            "risk_score": a.risk_score if a else None,
            "risk_level": (a.risk_level.value if hasattr(a.risk_level, "value") else a.risk_level) if a else None,
            "flags": [f for f in (a.flags or "").split(",") if f] if a else [],
            "reason_codes": stored_reasons(a)[:8] if a else [],
            "assigned_to": rep.assigned_to,
            "created_at": rep.created_at,
            "sla_due_at": rep.sla_due_at,
            "sla_state": _sla_state(rep, now_iso),
            "resolved_at": rep.resolved_at,
            "resolved_by": rep.resolved_by,
            "resolution_notes": rep.resolution_notes,
            "paused_at": rep.paused_at,
            "paused_reason": rep.paused_reason,
            "escalated_at": rep.escalated_at,
            "audit_sample": rep.liability_assignment == "AUDIT_SAMPLE",
        })

    return {"cases": cases}

@router.post("/cases/{investigation_id}/resolve")
async def resolve_case(
    investigation_id: int,
    request: Request,
    action: str = Query(..., description="REVERSE or DISMISS"),
    resolution_notes: str = Query("", max_length=2000),
    analyst_id: Optional[str] = Query(None, max_length=128),
    session: Session = Depends(get_session),
):
    """
    Resolve an AI-flagged investigation. ``REVERSE`` triggers the core-banking
    reversal; ``DISMISS`` marks a false positive. Each case can be resolved once.
    """
    action = action.upper()
    if action not in RESOLVABLE_ACTIONS:
        raise HTTPException(422, "action must be REVERSE or DISMISS")

    report = session.get(InvestigationReport, investigation_id)
    if not report:
        raise HTTPException(status_code=404, detail="Investigation report not found")
    if report.status in RESOLVED_STATES:
        # Guard against double reversals from double-clicks or retries.
        raise HTTPException(status_code=409, detail=f"Investigation already resolved ({report.status})")

    core_response = None
    actor = current_actor(request, analyst_id)
    if action == "REVERSE":
        from .integrations import CircuitOpenError, ProviderError
        try:
            core_response = await core_adapter.reverse_transaction(
                report.transaction_id,
                reason=resolution_notes or "Analyst confirmed fraud",
            )
        except (ProviderError, CircuitOpenError) as exc:
            # The case stays open: marking it reversed when no money moved would mislead everyone downstream.
            raise HTTPException(status_code=502, detail=f"Reversal not performed: {exc}")
        report.status = "REVERSED_BY_ANALYST"
    else:
        report.status = "DISMISSED_BY_ANALYST"
    report.resolved_at = datetime.now(timezone.utc).isoformat()
    report.resolved_by = actor
    report.resolution_notes = resolution_notes or None
    if not report.assigned_to:
        report.assigned_to = actor

    session.add(report)
    session.commit()

    audit_logger.log(
        AuditAction.CASE_RESOLVE,
        actor_id=actor,
        actor_ip=_client_ip(request),
        resource_type="investigation",
        resource_id=str(investigation_id),
        details={"action": action, "notes": resolution_notes, "transaction_id": report.transaction_id},
    )

    # ── Self-Improving Feedback Loop ──
    # REVERSE = confirmed fraud (label 1), DISMISS = false positive (label 0)
    try:
        from .realtime_trainer import realtime_trainer
        from .feature_engineering import feature_extractor

        txn = session.get(Transaction, report.transaction_id)
        if txn:
            features = feature_extractor.extract_all_features(
                amount=txn.amount, currency=txn.currency, channel=txn.channel or "WEB",
                timestamp=str(txn.timestamp or "2024-01-01T12:00:00Z"),
                sender_id=txn.sender_id, receiver_id=txn.receiver_id,
            )
            is_fraud = action == "REVERSE"
            realtime_trainer.add_labeled_sample(features, is_fraud)
            feedback_status = {"fed_to_trainer": True, "label": "FRAUD" if is_fraud else "LEGIT",
                               "buffer_size": len(realtime_trainer.training_buffer)}
        else:
            feedback_status = {"fed_to_trainer": False, "reason": "Transaction not found"}
    except Exception as e:
        feedback_status = {"fed_to_trainer": False, "error": str(e)}

    return {
        "status": "success",
        "investigation_id": investigation_id,
        "new_status": report.status,
        "core_banking": core_response,
        "ml_feedback": feedback_status,
    }

@router.post("/cases/{investigation_id}/pause")
def pause_case_clock(investigation_id: int, request: Request,
                           reason: str = Query("Waiting for the customer", min_length=3, max_length=200),
                           session: Session = Depends(get_session)):
    """Stop the SLA clock while the case is waiting on someone outside the team (usually the customer)."""
    report = session.get(InvestigationReport, investigation_id)
    if not report:
        raise HTTPException(404, "Investigation report not found")
    if report.status in RESOLVED_STATES:
        raise HTTPException(409, "Resolved cases have no running clock")
    if report.paused_at:
        raise HTTPException(409, "The clock is already paused")
    report.paused_at, report.paused_reason = datetime.now(timezone.utc).isoformat(), reason
    session.add(report)
    session.commit()
    audit_logger.log(AuditAction.UPDATE, actor_id=current_actor(request, None), resource_type="investigation",
                     resource_id=str(investigation_id), details={"sla": "paused", "reason": reason})
    return {"investigation_id": investigation_id, "paused_at": report.paused_at, "reason": reason}


@router.post("/cases/{investigation_id}/resume")
def resume_case_clock(investigation_id: int, request: Request, session: Session = Depends(get_session)):
    """Restart the SLA clock. The deadline moves out by however long the case was paused."""
    report = session.get(InvestigationReport, investigation_id)
    if not report:
        raise HTTPException(404, "Investigation report not found")
    if not report.paused_at:
        raise HTTPException(409, "The clock is not paused")
    now = datetime.now(timezone.utc)
    paused_for = now - datetime.fromisoformat(report.paused_at)
    if report.sla_due_at:
        report.sla_due_at = (datetime.fromisoformat(report.sla_due_at) + paused_for).isoformat()
    report.paused_at, report.paused_reason = None, None
    session.add(report)
    session.commit()
    audit_logger.log(AuditAction.UPDATE, actor_id=current_actor(request, None), resource_type="investigation",
                     resource_id=str(investigation_id),
                     details={"sla": "resumed", "paused_seconds": int(paused_for.total_seconds())})
    return {"investigation_id": investigation_id, "sla_due_at": report.sla_due_at,
            "paused_seconds": int(paused_for.total_seconds())}


@router.post("/cases/{investigation_id}/assign")
def assign_investigation(
    investigation_id: int,
    request: Request,
    analyst: Optional[str] = Query(None, max_length=128, description="Analyst to assign; omit to claim it yourself"),
    analyst_id: Optional[str] = Query(None, max_length=128),
    session: Session = Depends(get_session),
):
    """Assign an investigation to an analyst, or claim it. Empty string unassigns."""
    report = session.get(InvestigationReport, investigation_id)
    if not report:
        raise HTTPException(404, "Investigation report not found")
    if report.status in RESOLVED_STATES:
        raise HTTPException(409, "Resolved investigations cannot be reassigned")
    actor = current_actor(request, analyst_id)
    target = actor if analyst is None else (analyst.strip() or None)
    previous = report.assigned_to
    report.assigned_to = target
    session.add(report)
    session.commit()
    audit_logger.log(AuditAction.UPDATE, actor_id=actor, actor_ip=_client_ip(request), resource_type="investigation",
                     resource_id=str(investigation_id), details={"assigned_to": target, "previous": previous})
    return {"investigation_id": investigation_id, "assigned_to": target}


class BulkResolveRequest(BaseModel):
    investigation_ids: List[int]
    action: str
    resolution_notes: str = ""
    analyst_id: Optional[str] = None


@router.post("/cases/bulk-resolve")
async def bulk_resolve(body: BulkResolveRequest, request: Request, session: Session = Depends(get_session)):
    """Dismiss (or reverse) several investigations at once. Already-resolved ones are skipped."""
    if not body.investigation_ids or len(body.investigation_ids) > 200:
        raise HTTPException(422, "Provide between 1 and 200 investigation_ids")
    results = []
    for inv_id in body.investigation_ids:
        try:
            outcome = await resolve_case(inv_id, request, action=body.action, resolution_notes=body.resolution_notes,
                                         analyst_id=body.analyst_id, session=session)
            results.append({"investigation_id": inv_id, "status": outcome["new_status"]})
        except HTTPException as exc:
            results.append({"investigation_id": inv_id, "error": exc.detail, "code": exc.status_code})
    return {"resolved": sum(1 for r in results if "status" in r), "results": results}


# ──────────────────────── Rule Configuration ────────────────────────

def _rule_payload(r: SystemRule) -> Dict[str, Any]:
    spec = RULE_SPECS.get(r.rule_key)
    kind = "text"
    if spec is not None:
        kind = "boolean" if spec.kind is bool else ("integer" if spec.kind is int else "number")
    return {
        "rule_key": r.rule_key,
        "rule_value": r.rule_value,
        "description": r.description,
        "category": r.category,
        "type": kind,
        "min": spec.minimum if spec else None,
        "max": spec.maximum if spec else None,
        "unit": (_reporting_currency() if spec.unit == "money" else spec.unit) if spec else "",
        "default": serialize_value(default_for(spec.key)) if spec else None,
    }


@router.get("/rules")
def get_system_rules(session: Session = Depends(get_session)):
    """Returns all configurable system rules for the risk engine, with type metadata."""
    seed_default_rules(session)
    rules = [r for r in session.exec(select(SystemRule)).all() if r.category != "shadow"]
    spec_order = {key: i for i, key in enumerate(RULE_SPECS)}
    rules = sorted(rules, key=lambda r: (r.category, spec_order.get(r.rule_key, len(spec_order)), r.rule_key))
    return {"rules": [_rule_payload(r) for r in rules]}


@router.put("/rules/{rule_key}")
def update_system_rule(
    rule_key: str,
    request: Request,
    new_value: Optional[str] = Query(None, max_length=256),
    body: Optional[Dict[str, Any]] = Body(None),
    analyst_id: Optional[str] = Query(None, max_length=128),
    session: Session = Depends(get_session),
):
    """Update a rule. Accepts ``?new_value=`` (legacy) or JSON ``{"value": ...}``. Takes effect within seconds."""
    seed_default_rules(session)
    raw = new_value if new_value is not None else (body or {}).get("value")
    if raw is None:
        raise HTTPException(422, "Provide new_value query parameter or JSON body {'value': ...}")
    rule = session.get(SystemRule, rule_key)
    if not rule:
        raise HTTPException(status_code=404, detail=f"Rule '{rule_key}' not found")

    try:
        parsed = parse_value(rule_key, raw)
        if rule_key in RULE_SPECS:
            proposed = rules_provider.get(session)
            proposed[rule_key] = parsed
            validate_cross_field(proposed)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    old_value = rule.rule_value
    rule.rule_value = serialize_value(parsed)
    session.add(rule)
    session.commit()
    rules_provider.invalidate()

    audit_logger.log(
        AuditAction.RULE_UPDATE,
        actor_id=analyst_id,
        actor_ip=_client_ip(request),
        resource_type="rule",
        resource_id=rule_key,
        details={"old": old_value, "new": rule.rule_value},
    )
    return {"status": "success", "rule_key": rule_key, "new_value": rule.rule_value, "previous_value": old_value}


@router.post("/rules/reset")
def reset_system_rules(request: Request, session: Session = Depends(get_session)):
    """Restore every built-in rule to its default value."""
    seed_default_rules(session)
    for default in DEFAULT_RULES:
        rule = session.get(SystemRule, default["rule_key"])
        if rule:
            rule.rule_value = default["rule_value"]
            session.add(rule)
    session.commit()
    rules_provider.invalidate()
    audit_logger.log(AuditAction.RULE_UPDATE, actor_ip=_client_ip(request), resource_type="rule",
                     resource_id="*", details={"reset": True})
    return {"status": "success"}

# ──────────────────────── CBN-F-102 Regulatory Reporting ────────────────────────

@router.get("/reports/cbn")
def generate_cbn_report(request: Request, session: Session = Depends(get_session)):
    """
    Generates a CBN-F-102 Anti-Money Laundering compliance report as a downloadable CSV.
    """
    csv_content = generate_cbn_f102_csv(session)
    audit_logger.log(AuditAction.EXPORT, actor_ip=_client_ip(request), resource_type="report", resource_id="CBN-F-102")
    return StreamingResponse(
        io.StringIO(csv_content),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=CBN-F-102-Report.csv"}
    )

# ──────────────────────── Graph Network Analysis ────────────────────────

@router.get("/graph/analyze")
def analyze_graph(days: int = Query(30, ge=1, le=365), session: Session = Depends(get_session)):
    """Fan-in/fan-out, mule chains, rings, smurfing and rapid layering across this bank's stored payments."""
    from .graph_store import detect_communities, tenant_graph

    graph, meta = tenant_graph(session, days)
    return {**graph.analyze_all_patterns(), "communities": detect_communities(graph), "source": meta}


@router.get("/graph/account/{account_id}")
def graph_account_risk(account_id: str, days: int = Query(30, ge=1, le=365), session: Session = Depends(get_session)):
    """Network risk of one account from this bank's stored payments."""
    from .graph_store import tenant_graph

    graph, meta = tenant_graph(session, days)
    return {**graph.get_account_risk_from_graph(account_id), "source": meta}


# ──────────────────────── Feature Store ────────────────────────

@router.get("/features/registry")
def get_feature_registry():
    """Returns all registered feature definitions."""
    from .feature_store import feature_store
    return {"features": feature_store.get_registry(), "count": len(feature_store.registry)}

@router.get("/features/stats")
def get_feature_store_stats():
    """Returns feature store performance metrics."""
    from .feature_store import feature_store
    return feature_store.get_stats()

@router.get("/features/{entity_type}/{entity_id}")
def get_entity_features(entity_type: str, entity_id: str):
    """Get all features for an entity."""
    from .feature_store import feature_store
    return {"entity_type": entity_type, "entity_id": entity_id,
            "features": feature_store.get_all_entity_features(entity_type, entity_id)}

# ──────────────────────── Audit Reports ────────────────────────

@router.get("/audit/summary")
def get_audit_summary(session: Session = Depends(get_session)):
    """Generate executive fraud summary report."""
    from .audit_export import audit_exporter
    statement = select(InvestigationReport).order_by(InvestigationReport.id.desc()).limit(100)
    reports = session.exec(statement).all()
    cases = [{"transaction_id": r.transaction_id, "status": r.status,
              "narrative": r.narrative, "transaction_amount": 0} for r in reports]
    return audit_exporter.generate_executive_summary(cases, {}, {})

@router.get("/audit/export/fraud-summary")
def export_fraud_csv(session: Session = Depends(get_session)):
    """Export fraud summary as CSV download."""
    from .audit_export import audit_exporter
    statement = select(InvestigationReport).order_by(InvestigationReport.id.desc()).limit(100)
    reports = session.exec(statement).all()
    cases = [{"transaction_id": r.transaction_id, "status": r.status, "narrative": r.narrative,
              "transaction_amount": 0, "transaction_currency": "NGN"} for r in reports]
    csv_content = audit_exporter.generate_fraud_summary_csv(cases)
    return StreamingResponse(io.StringIO(csv_content), media_type="text/csv",
                             headers={"Content-Disposition": "attachment; filename=fraud-summary.csv"})

# ──────────────────────── Chargeback Management ────────────────────────

class RepresentmentIn(BaseModel):
    evidence: Dict[str, Any]
    representment_amount: Optional[float] = None


def _chargeback_call(fn, *args, **kwargs):
    from .chargeback import ChargebackError

    try:
        return fn(*args, **kwargs)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ChargebackError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.post("/chargebacks", status_code=201)
def file_chargeback(transaction_id: str = Query(..., max_length=128), card_scheme: str = Query(..., max_length=16),
                    reason_code: str = Query(..., max_length=16), amount: float = Query(..., gt=0, le=1e12),
                    currency: str = Query("NGN", min_length=3, max_length=3),
                    session: Session = Depends(get_session)):
    """File a chargeback (card_scheme: mastercard, visa or verve)."""
    from . import chargeback

    return _chargeback_call(chargeback.file_chargeback, session, transaction_id, card_scheme, reason_code, amount,
                            currency=currency)


@router.get("/chargebacks")
def list_chargebacks(status: Optional[str] = Query(None, max_length=24), limit: int = Query(50, ge=1, le=1000),
                     session: Session = Depends(get_session)):
    """The bank's chargebacks, most recently updated first, with totals."""
    from . import chargeback

    return {"chargebacks": chargeback.list_chargebacks(session, status, limit), "stats": chargeback.get_stats(session)}


@router.get("/chargebacks/{chargeback_id}")
def get_chargeback(chargeback_id: str, session: Session = Depends(get_session)):
    from . import chargeback

    return _chargeback_call(chargeback.get_chargeback, session, chargeback_id)


@router.post("/chargebacks/{chargeback_id}/representment")
def submit_representment(chargeback_id: str, body: RepresentmentIn, session: Session = Depends(get_session)):
    """The acquirer's answer to a first chargeback, with its evidence."""
    from . import chargeback

    return _chargeback_call(chargeback.submit_representment, session, chargeback_id, body.evidence,
                            body.representment_amount)


@router.post("/chargebacks/{chargeback_id}/resolve")
def resolve_chargeback(chargeback_id: str, winner: str = Query(..., max_length=16),
                       resolution_amount: Optional[float] = Query(None, ge=0, le=1e12),
                       notes: str = Query("", max_length=1000), session: Session = Depends(get_session)):
    """Resolve an open chargeback. winner: ISSUER (customer refunded), ACQUIRER, or ACCEPTED (merchant accepts)."""
    from . import chargeback

    return _chargeback_call(chargeback.resolve_chargeback, session, chargeback_id, winner, resolution_amount, notes)


# ──────────────────────── Voice Biometrics ────────────────────────

@router.post("/biometrics/voice/verify")
async def verify_voice_biometric(account_id: str, voice_sample_hash: str = ""):
    """Verify voice biometric for phone/IVR banking authentication."""
    from .biometric_adapter import biometric_service
    result = await biometric_service.verify_voice(account_id, voice_sample_hash)
    return result.to_dict() if hasattr(result, 'to_dict') else {
        "account_id": account_id, "biometric_type": "VOICE",
        "verified": result.verified,        "confidence": result.confidence,
        "risk_adjustment": result.risk_adjustment,

    }

@router.post("/biometrics/fingerprint/verify")
async def verify_fingerprint(account_id: str, fingerprint_hash: str = ""):
    """Verify fingerprint biometric."""
    from .biometric_adapter import biometric_service
    result = await biometric_service.verify_fingerprint(account_id, fingerprint_hash)
    return result.to_dict() if hasattr(result, 'to_dict') else {
        "account_id": account_id, "biometric_type": "FINGERPRINT",
        "verified": result.verified,        "confidence": result.confidence,

    }

@router.post("/biometrics/face/verify")
async def verify_face(account_id: str, face_hash: str = ""):
    """Verify face ID biometric."""
    from .biometric_adapter import biometric_service
    result = await biometric_service.verify_face(account_id, face_hash)
    return result.to_dict() if hasattr(result, 'to_dict') else {
        "account_id": account_id, "biometric_type": "FACE",
        "verified": result.verified,        "confidence": result.confidence,

    }

# ──────────────────────── Redis Cache ────────────────────────

@router.get("/cache/stats")
def cache_stats():
    """Get Redis/in-memory cache statistics."""
    from .redis_cache import cache
    return cache.get_stats()

@router.post("/cache/flush-scores")
def cache_flush_scores():
    """Flush all cached ML risk scores (call after model retrain)."""
    from .redis_cache import cache
    count = cache.flush_scores()
    return {"status": "flushed", "keys_removed": count}

@router.post("/cache/invalidate/{account_id}")
def cache_invalidate_account(account_id: str):
    """Invalidate all cached data for an account (scores, graph, KYC, federation)."""
    from .redis_cache import cache
    count = cache.invalidate_account(account_id)
    return {"status": "invalidated", "account_id": account_id, "keys_removed": count}

@router.post("/cache/reconnect")
def cache_reconnect():
    """Attempt to reconnect to Redis (if previously failed over to in-memory)."""
    from .redis_cache import cache
    success = cache.reconnect()
    return {"status": "connected" if success else "fallback", "backend": "redis" if success else "in-memory"}


def _reporting_currency() -> str:
    from .fx import reporting_currency

    return reporting_currency()
