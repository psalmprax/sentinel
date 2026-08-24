from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from sqlmodel import Session, select
from typing import List, Dict, Any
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

router = APIRouter(
    prefix="/v1/admin",
    tags=["Admin Case Management"],
    dependencies=[Depends(verify_api_key)]
)

# ──────────────────────── Default Rules ────────────────────────
DEFAULT_RULES = [
    {"rule_key": "high_amount_threshold", "rule_value": "500000", "description": "Transaction amount (NGN) above which the risk score gets a major boost", "category": "scoring"},
    {"rule_key": "medium_amount_threshold", "rule_value": "100000", "description": "Transaction amount (NGN) above which the risk score gets a minor boost", "category": "scoring"},
    {"rule_key": "velocity_window_hours", "rule_value": "24", "description": "Time window (hours) for tracking transaction velocity per account", "category": "velocity"},
    {"rule_key": "max_transactions_per_window", "rule_value": "10", "description": "Max transactions per velocity window before flagging", "category": "velocity"},
    {"rule_key": "auto_freeze_score", "rule_value": "95", "description": "Risk score above which the account is automatically frozen", "category": "scoring"},
    {"rule_key": "mfa_threshold_score", "rule_value": "60", "description": "Risk score above which MFA is required", "category": "scoring"},
    {"rule_key": "kyc_watchlist_enabled", "rule_value": "true", "description": "Enable KYC/AML watchlist screening on all transactions", "category": "kyc"},
    {"rule_key": "notification_sms_enabled", "rule_value": "true", "description": "Enable SMS notifications for high-risk events", "category": "notification"},
    {"rule_key": "notification_email_enabled", "rule_value": "true", "description": "Enable Email notifications for high-risk events", "category": "notification"},
]

def seed_default_rules(session: Session):
    """Seeds default rules if the table is empty."""
    existing = session.exec(select(SystemRule)).all()
    if not existing:
        for rule_data in DEFAULT_RULES:
            session.add(SystemRule(**rule_data))
        session.commit()

# ──────────────────────── Case Management ────────────────────────

@router.get("/cases")
async def get_investigation_cases(session: Session = Depends(get_session)):
    """
    Fetches all investigation reports along with their original transaction details 
    for the human analysts to review.
    """
    statement = select(InvestigationReport).order_by(InvestigationReport.id.desc()).limit(50)
    reports = session.exec(statement).all()

    # Single batched fetch instead of one session.get per report (N+1).
    txn_ids = {rep.transaction_id for rep in reports if rep.transaction_id}
    txns_by_id = {}
    if txn_ids:
        txns = session.exec(
            select(Transaction).where(Transaction.transaction_id.in_(txn_ids))
        ).all()
        txns_by_id = {txn.transaction_id: txn for txn in txns}

    cases = []
    for rep in reports:
        txn = txns_by_id.get(rep.transaction_id)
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

    # ── Self-Improving Feedback Loop ──
    # Feed the analyst's decision back into the ML retraining buffer.
    # REVERSE = confirmed fraud (label 1), DISMISS = false positive (label 0)
    try:
        from .realtime_trainer import realtime_trainer
        from .feature_engineering import feature_extractor
        from .ml_pipeline import FEATURE_NAMES

        txn = session.get(Transaction, report.transaction_id)
        if txn:
            features = feature_extractor.extract_all_features(
                amount=txn.amount, currency=txn.currency, channel=getattr(txn, 'channel', 'WEB'),
                timestamp=str(txn.timestamp) if hasattr(txn, 'timestamp') else "2024-01-01T12:00:00Z",
                sender_id=txn.sender_id, receiver_id=txn.receiver_id,
            )
            is_fraud = action.upper() == "REVERSE"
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

# ──────────────────────── Rule Configuration ────────────────────────

@router.get("/rules")
async def get_system_rules(session: Session = Depends(get_session)):
    """Returns all configurable system rules for the risk engine."""
    seed_default_rules(session)
    rules = session.exec(select(SystemRule)).all()
    return {"rules": [{"rule_key": r.rule_key, "rule_value": r.rule_value, "description": r.description, "category": r.category} for r in rules]}

@router.put("/rules/{rule_key}")
async def update_system_rule(rule_key: str, new_value: str, session: Session = Depends(get_session)):
    """Updates a specific rule's value. Used by the Admin UI to tune risk thresholds."""
    rule = session.get(SystemRule, rule_key)
    if not rule:
        raise HTTPException(status_code=404, detail=f"Rule '{rule_key}' not found")
    
    rule.rule_value = new_value
    session.add(rule)
    session.commit()
    
    return {"status": "success", "rule_key": rule_key, "new_value": new_value}

# ──────────────────────── CBN-F-102 Regulatory Reporting ────────────────────────

@router.get("/reports/cbn")
async def generate_cbn_report(session: Session = Depends(get_session)):
    """
    Generates a CBN-F-102 Anti-Money Laundering compliance report as a downloadable CSV.
    """
    csv_content = generate_cbn_f102_csv(session)
    
    return StreamingResponse(
        io.StringIO(csv_content),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=CBN-F-102-Report.csv"}
    )

# ──────────────────────── ML Model Management ────────────────────────

@router.post("/ml/train")
async def train_ml_model(n_samples: int = 50000):
    """
    Triggers ML model training with synthetic data.
    In production: train on real historical transaction data from Kafka.
    """
    from .ml_pipeline import train_initial_model
    metrics = train_initial_model(n_samples=n_samples)
    return {"status": "success", "metrics": metrics}

@router.post("/ml/score")
async def ml_score_transaction(
    amount: float,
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
async def train_ensemble(n_samples: int = 50000):
    """Train the 4-model ensemble (XGBoost + RF + NN + Logistic)."""
    from .ml_pipeline import SyntheticDataGenerator
    from .ensemble_scorer import ensemble_scorer
    gen = SyntheticDataGenerator(n_samples=n_samples)
    X, y = gen.generate_dataset()
    metrics = ensemble_scorer.train(X, y)
    return {"status": "success", "metrics": metrics}

@router.post("/ml/ensemble/score")
async def ensemble_score(amount: float, channel: str = "WEB", currency: str = "NGN"):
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
async def train_on_paysim_data(n_samples: int = 50000):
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
async def train_h2o_automl(n_samples: int = 50000, max_runtime_secs: int = 300):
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
async def list_chargebacks(status: str = None, limit: int = 50):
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
