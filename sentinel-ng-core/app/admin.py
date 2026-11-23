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
async def console_overview(hours: int = Query(24, ge=1, le=24 * 30), session: Session = Depends(get_session)):
    """KPIs, risk distribution, hourly volume and top flags for the analyst console."""
    return analytics.overview(session, hours=hours)


@router.get("/transactions")
async def list_scored_transactions(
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
async def list_frozen_accounts(session: Session = Depends(get_session)):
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
async def get_investigation_cases(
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
async def pause_case_clock(investigation_id: int, request: Request,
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
async def resume_case_clock(investigation_id: int, request: Request, session: Session = Depends(get_session)):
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
async def assign_investigation(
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
async def get_system_rules(session: Session = Depends(get_session)):
    """Returns all configurable system rules for the risk engine, with type metadata."""
    seed_default_rules(session)
    rules = [r for r in session.exec(select(SystemRule)).all() if r.category != "shadow"]
    spec_order = {key: i for i, key in enumerate(RULE_SPECS)}
    rules = sorted(rules, key=lambda r: (r.category, spec_order.get(r.rule_key, len(spec_order)), r.rule_key))
    return {"rules": [_rule_payload(r) for r in rules]}


@router.put("/rules/{rule_key}")
async def update_system_rule(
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
async def reset_system_rules(request: Request, session: Session = Depends(get_session)):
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
async def generate_cbn_report(request: Request, session: Session = Depends(get_session)):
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

# ──────────────────────── ML Model Management ────────────────────────

@router.post("/ml/train")
async def train_ml_model(n_samples: int = Query(50000, ge=1000, le=2_000_000)):
    """
    Triggers ML model training with synthetic data.
    In production: train on real historical transaction data from Kafka.
    """
    from .ml_pipeline import train_initial_model
    metrics = train_initial_model(n_samples=n_samples)
    return {"status": "success", "metrics": metrics}

@router.post("/ml/score")
async def ml_score_transaction(
    amount: float = Query(..., ge=0, le=1e12),
    currency: str = "NGN",
    channel: str = "WEB",
    timestamp: str = None,
    sender_id: str = "UNKNOWN",
    receiver_id: str = "UNKNOWN",
):
    """
    Scores a transaction using the ML dynamic scoring engine.
    Returns probability-based risk assessment.
    """
    from datetime import datetime, timezone
    from .ml_scorer import ml_scorer

    if not ml_scorer.provenance()["ml_available"]:
        raise HTTPException(status_code=503, detail="ML_MODEL_UNAVAILABLE")

    result = ml_scorer.score_transaction(
        amount=amount,
        currency=currency,
        channel=channel,
        timestamp=timestamp or datetime.now(timezone.utc).isoformat(),
        sender_id=sender_id,
        receiver_id=receiver_id,
    )
    return result

@router.get("/ml/status")
async def ml_model_status():
    """Returns the current ML model status, provenance, and metadata."""
    from .ml_pipeline import METADATA_PATH
    from .ml_scorer import ml_scorer
    import json

    provenance = ml_scorer.provenance()
    if METADATA_PATH.exists():
        with open(METADATA_PATH) as f:
            metadata = json.load(f)
        return {"status": "loaded" if provenance["ml_available"] else "unavailable", "provenance": provenance, "metadata": metadata}
    else:
        return {
            "status": "no_model",
            "provenance": provenance,
            "message": "No model trained yet. Call POST /v1/admin/ml/train",
        }

# ──────────────────────── Ensemble Scoring ────────────────────────

@router.post("/ml/ensemble/train")
async def train_ensemble(n_samples: int = Query(50000, ge=1000, le=2_000_000)):
    """Train the 4-model ensemble (XGBoost + RF + NN + Logistic)."""
    from .ml_pipeline import SyntheticDataGenerator
    from .ensemble_scorer import ensemble_scorer
    gen = SyntheticDataGenerator(n_samples=n_samples)
    X, y = gen.generate_dataset()
    metrics = ensemble_scorer.train(X, y)
    return {"status": "success", "metrics": metrics}

@router.post("/ml/ensemble/score")
async def ensemble_score(amount: float = Query(..., ge=0, le=1e12), channel: str = Query("WEB", max_length=20),
                         currency: str = Query("NGN", max_length=5)):
    """Score a transaction with the ensemble model and get per-model breakdown."""
    from .feature_engineering import feature_extractor
    from .ensemble_scorer import ensemble_scorer
    from .ml_pipeline import FEATURE_NAMES
    from datetime import datetime, timezone
    features = feature_extractor.extract_all_features(
        amount=amount, currency=currency, channel=channel,
        timestamp=datetime.now(timezone.utc).isoformat(), sender_id="TEST", receiver_id="TEST"
    )
    vector = [features.get(f, 0.0) for f in FEATURE_NAMES]
    return ensemble_scorer.predict_with_breakdown(vector)

# ──────────────────────── Graph Network Analysis ────────────────────────

@router.get("/graph/analyze")
async def analyze_graph():
    """Run full graph pattern analysis on the in-memory transaction network."""
    from .graph_network import fraud_graph
    return fraud_graph.analyze_all_patterns()

@router.get("/graph/account/{account_id}")
async def graph_account_risk(account_id: str):
    """Get graph-based risk assessment for a specific account."""
    from .graph_network import fraud_graph
    return fraud_graph.get_account_risk_from_graph(account_id)

@router.post("/graph/ingest")
async def ingest_to_graph(sender: str, receiver: str, amount: float, transaction_id: str, channel: str = "WEB"):
    """Add a transaction to the in-memory graph for network analysis."""
    from .graph_network import fraud_graph
    from datetime import datetime, timezone
    fraud_graph.add_transaction(sender, receiver, amount, datetime.now(timezone.utc).isoformat(), transaction_id, channel)
    return {"status": "ingested", "total_nodes": len(fraud_graph.nodes), "total_edges": len(fraud_graph.edges)}

# ──────────────────────── Real-Time Retraining ────────────────────────

@router.post("/ml/retrain")
async def trigger_retrain():
    """Manually trigger model retraining with buffered samples."""
    from .realtime_trainer import realtime_trainer
    return realtime_trainer.retrain(force=True)

@router.get("/ml/retrain/status")
async def retrain_status():
    """Get the real-time retraining service status."""
    from .realtime_trainer import realtime_trainer
    return realtime_trainer.get_status()

# ──────────────────────── API Gateway Metrics ────────────────────────

@router.get("/gateway/metrics")
async def gateway_metrics():
    """Returns API gateway performance stats."""
    from .api_gateway import gateway
    return gateway.get_metrics()

@router.post("/gateway/token")
async def create_jwt_token(bank_code: str, role: str = "analyst", tier: str = "STANDARD"):
    """Generate a JWT token for API access."""
    from .api_gateway import jwt_manager
    token = jwt_manager.create_token(bank_id=0, bank_code=bank_code, role=role, tier=tier)
    return {"token": token, "bank_code": bank_code, "role": role, "tier": tier}

# ──────────────────────── LSTM Sequence Analysis ────────────────────────

@router.post("/ml/lstm/score")
async def lstm_score_sequence(account_id: str, session: Session = Depends(get_session)):
    """
    Score a transaction sequence using the LSTM model.
    Builds the sequence from the account's real transaction history; refuses
    to score accounts with fewer than two recorded transactions.
    """
    from .lstm_model import sequence_detector

    statement = (
        select(Transaction)
        .where(Transaction.sender_id == account_id)
        .order_by(Transaction.timestamp.desc())
        .limit(10)
    )
    txns = list(session.exec(statement).all())

    if len(txns) < 2:
        raise HTTPException(
            status_code=422,
            detail={
                "error": "INSUFFICIENT_TRANSACTION_HISTORY",
                "detail": f"Account {account_id} has {len(txns)} recorded transactions; at least 2 required",
            },
        )

    # Oldest → newest so deltas read forward in time.
    from datetime import datetime, timezone

    txns = list(reversed(txns))
    known_receivers: set = set()
    sequence = []
    previous_ts: datetime | None = None
    for txn in txns:
        try:
            txn_ts = datetime.fromisoformat(txn.timestamp.replace("Z", "+00:00")) if txn.timestamp else None
        except (ValueError, AttributeError):
            txn_ts = None
        delta_hours = 24.0
        if previous_ts is not None and txn_ts is not None:
            delta_hours = max((txn_ts - previous_ts).total_seconds() / 3600.0, 0.0)
        sequence.append({
            "amount": float(txn.amount),
            "hour": txn_ts.hour if txn_ts is not None else 12,
            "channel": (txn.channel or "WEB").upper(),
            "time_delta_hours": min(delta_hours, 168.0),
            "is_new_recipient": bool(txn.receiver_id and txn.receiver_id not in known_receivers),
        })
        if txn.receiver_id:
            known_receivers.add(txn.receiver_id)
        previous_ts = txn_ts

    result = sequence_detector.predict_sequence_risk(sequence)
    result["account_id"] = account_id
    result["sequence_size"] = len(sequence)
    return result

# ──────────────────────── Feature Store ────────────────────────

@router.get("/features/registry")
async def get_feature_registry():
    """Returns all registered feature definitions."""
    from .feature_store import feature_store
    return {"features": feature_store.get_registry(), "count": len(feature_store.registry)}

@router.get("/features/stats")
async def get_feature_store_stats():
    """Returns feature store performance metrics."""
    from .feature_store import feature_store
    return feature_store.get_stats()

@router.get("/features/{entity_type}/{entity_id}")
async def get_entity_features(entity_type: str, entity_id: str):
    """Get all features for an entity."""
    from .feature_store import feature_store
    return {"entity_type": entity_type, "entity_id": entity_id,
            "features": feature_store.get_all_entity_features(entity_type, entity_id)}

# ──────────────────────── A/B Testing ────────────────────────

@router.post("/ab/create")
async def create_ab_experiment(experiment_id: str, challenger_traffic_pct: float = 10.0):
    """Create a new A/B test experiment for model canary deployment."""
    from .ab_testing import ab_testing
    return ab_testing.create_experiment(experiment_id, challenger_traffic_pct=challenger_traffic_pct)

@router.get("/ab/{experiment_id}")
async def get_ab_experiment(experiment_id: str):
    """Get experiment status and metrics."""
    from .ab_testing import ab_testing
    return ab_testing.get_experiment_status(experiment_id)

@router.post("/ab/{experiment_id}/conclude")
async def conclude_ab_experiment(experiment_id: str):
    """Conclude experiment and determine winner with statistical significance."""
    from .ab_testing import ab_testing
    return ab_testing.conclude_experiment(experiment_id)

@router.get("/ab")
async def list_ab_experiments():
    """List all A/B test experiments."""
    from .ab_testing import ab_testing
    return {"experiments": ab_testing.list_experiments()}

# ──────────────────────── PaySim Training ────────────────────────

@router.post("/ml/paysim/train")
async def train_on_paysim_data(n_samples: int = Query(50000, ge=1000, le=2_000_000)):
    """
    Trigger ML training on PaySim data in the background.
    Returns a request_id for status tracking.
    """
    request_id = str(uuid.uuid4())
    
    # Initialize status in Redis
    cache.set_json(f"ml_train:{request_id}", {
        "status": "PENDING",
        "n_samples": n_samples,
        "started_at": time.time()
    }, ttl=86400)

    # Publish to NATS
    broker = SentinelBroker()
    await broker.publish_event("sentinel.ml.train", {
        "request_id": request_id,
        "n_samples": n_samples
    })

    return {
        "status": "accepted",
        "request_id": request_id,
        "message": "Training started in background. Use the status endpoint to track progress."
    }

@router.get("/ml/train/status/{request_id}")
async def get_training_status(request_id: str):
    """Check the status of a background ML training request."""
    status_data = cache.get_json(f"ml_train:{request_id}")
    if not status_data:
        raise HTTPException(status_code=404, detail="Training request not found or expired.")
    return status_data

# ──────────────────────── H2O AutoML ────────────────────────

@router.post("/ml/h2o/train")
async def train_h2o_automl(n_samples: int = Query(50000, ge=1000, le=2_000_000),
                           max_runtime_secs: int = Query(300, ge=30, le=3600)):
    """Train H2O AutoML for automatic best-model selection."""
    from .h2o_adapter import h2o_adapter
    from .paysim_loader import paysim_loader
    from .ml_pipeline import FEATURE_NAMES
    X, y = paysim_loader.load_and_transform(max_samples=n_samples)
    return h2o_adapter.train(X, y, FEATURE_NAMES, max_runtime_secs=max_runtime_secs)

@router.get("/ml/h2o/leaderboard")
async def h2o_leaderboard():
    """Get H2O AutoML model leaderboard."""
    from .h2o_adapter import h2o_adapter
    return {"leaderboard": h2o_adapter.get_leaderboard(), "metrics": h2o_adapter.metrics}

@router.get("/ml/h2o/importance")
async def h2o_feature_importance():
    """Get feature importance from the best H2O model."""
    from .h2o_adapter import h2o_adapter
    return h2o_adapter.get_variable_importance()

# ──────────────────────── Audit Reports ────────────────────────

@router.get("/audit/summary")
async def get_audit_summary(session: Session = Depends(get_session)):
    """Generate executive fraud summary report."""
    from .audit_export import audit_exporter
    statement = select(InvestigationReport).order_by(InvestigationReport.id.desc()).limit(100)
    reports = session.exec(statement).all()
    cases = [{"transaction_id": r.transaction_id, "status": r.status,
              "narrative": r.narrative, "transaction_amount": 0} for r in reports]
    return audit_exporter.generate_executive_summary(cases, {}, {})

@router.get("/audit/export/fraud-summary")
async def export_fraud_csv(session: Session = Depends(get_session)):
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

@router.post("/chargebacks")
async def file_chargeback(transaction_id: str, card_scheme: str, reason_code: str,
                           amount: float, currency: str = "NGN"):
    """File a new chargeback."""
    from .chargeback import chargeback_manager
    return chargeback_manager.file_chargeback(transaction_id, card_scheme, reason_code, amount, currency=currency)

@router.get("/chargebacks")
async def list_chargebacks(status: str = None, limit: int = Query(50, ge=1, le=1000)):
    """List chargebacks, optionally filtered by status."""
    from .chargeback import chargeback_manager
    return {"chargebacks": chargeback_manager.list_chargebacks(status, limit), "stats": chargeback_manager.get_stats()}

@router.post("/chargebacks/{chargeback_id}/resolve")
async def resolve_chargeback(chargeback_id: str, winner: str, notes: str = ""):
    """Resolve a chargeback (winner: ISSUER or ACQUIRER)."""
    from .chargeback import chargeback_manager
    return chargeback_manager.resolve_chargeback(chargeback_id, winner, notes=notes)

# ──────────────────────── Mobile SDK ────────────────────────

@router.get("/mobile/config")
async def mobile_sdk_config():
    """Returns SDK configuration for mobile app initialization."""
    from .mobile_sdk import mobile_sdk
    return mobile_sdk.get_sdk_config()

@router.post("/mobile/register")
async def register_mobile_device(account_id: str, device_id: str,
                                   push_token: str = None, os_type: str = ""):
    """Register a mobile device for push notifications and session management."""
    from .mobile_sdk import mobile_sdk
    return mobile_sdk.register_device(account_id, device_id, push_token, os_type=os_type)

@router.get("/mobile/stats")
async def mobile_stats():
    """Get mobile SDK service statistics."""
    from .mobile_sdk import mobile_sdk
    return mobile_sdk.get_stats()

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
async def cache_stats():
    """Get Redis/in-memory cache statistics."""
    from .redis_cache import cache
    return cache.get_stats()

@router.post("/cache/flush-scores")
async def cache_flush_scores():
    """Flush all cached ML risk scores (call after model retrain)."""
    from .redis_cache import cache
    count = cache.flush_scores()
    return {"status": "flushed", "keys_removed": count}

@router.post("/cache/invalidate/{account_id}")
async def cache_invalidate_account(account_id: str):
    """Invalidate all cached data for an account (scores, graph, KYC, federation)."""
    from .redis_cache import cache
    count = cache.invalidate_account(account_id)
    return {"status": "invalidated", "account_id": account_id, "keys_removed": count}

@router.post("/cache/reconnect")
async def cache_reconnect():
    """Attempt to reconnect to Redis (if previously failed over to in-memory)."""
    from .redis_cache import cache
    success = cache.reconnect()
    return {"status": "connected" if success else "fallback", "backend": "redis" if success else "in-memory"}


def _reporting_currency() -> str:
    from .fx import reporting_currency

    return reporting_currency()
