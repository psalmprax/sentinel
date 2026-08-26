from fastapi import FastAPI, HTTPException, Depends, Security, Request, WebSocket
from contextlib import asynccontextmanager
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyHeader
from fastapi import Form
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from sqlmodel import Session, select
from typing import List, Optional, Dict, Any
import time
import os
import secrets
from dotenv import load_dotenv

# Load configuration before importing modules that read environment variables.
load_dotenv()

from app.models import (
    Transaction, RiskAssessment, InvestigationReport,
    MeshQueryResponse, StaffRiskReport, AuthResponse, AccountProfile, AccountStatus, RiskLevel, Action
)
from .scorers import Scorer
from .investigator import SentinelInvestigator, SentinelFederation
from .security import SentinelInsider, SentinelAuth, verify_api_key, get_sentinel_api_key
from .config import assert_production_startup, ConfigurationError, APP_VERSION
# Importing oauth2 registers its SQLModel tables so init_db creates them.
from .oauth2 import oauth2_service
from .database import init_db, get_session, engine
from .websockets import notifier
from .broker import SentinelBroker
from .admin import router as admin_router
# Platform feature modules — imported for SQLModel table registration and routes.
from .graph_store import graph_store as _graph_store
from .payment_hold import payment_hold_service as _payment_hold_service
from .entity_resolution import entity_resolution as _entity_resolution
from .behavioral_biometrics import BehaviorProfile as _BehaviorProfile  # noqa: F401
from .model_registry import ModelRecord as _ModelRecord  # noqa: F401
from .bulk_scoring import BulkJob as _BulkJob  # noqa: F401
from .platform_routes import router as platform_router, admin_router as platform_admin_router
from .claims import router as claims_router
from .tenant_api import router as tenant_router
from .api_key_routes import router as api_key_router
from .metrics_routes import router as metrics_router
from .case_routes import router as cases_router
from .audit_routes import router as audit_router
from .nibss_adapter import bvn_verifier, fraud_db, nip_adapter, BVNVerificationResult, FraudCheckResult
from .identity_scorer import identity_scorer
from .liveness_service import liveness_service, LivenessChallenge
from .models import RegistrationRequest, OnboardingResponse

from prometheus_fastapi_instrumentator import Instrumentator
import logging
import json

# Initialize logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("sentinel.audit")

from .ussd_adapter import ussd_adapter
from .voice_biometrics import voice_scorer
from .cross_border_adapter import cross_border_adapter
from .crypto_monitor import crypto_scorer
from .ato_scorer import ato_scorer
from .merchant_risk_scorer import merchant_risk_scorer
from .sar_generator import sar_generator
from .deepfake_video_detector import video_detector
from .chaos_mesh_defender import chaos_defender

import bleach

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: fail before serving traffic when production configuration is unsafe.
    try:
        assert_production_startup()
    except ConfigurationError as exc:
        logger.critical("Production configuration rejected: %s", exc)
        raise

    init_db()
    from .migrations import run_migrations
    run_migrations()
    # Restore the transaction graph from persisted edges so network analysis
    # survives restarts.
    try:
        _graph_store.restore_into(_get_fraud_graph())
    except Exception as exc:
        logger.warning("Graph restore skipped: %s", exc)
    # Start payment-hold expiry sweeper (review timeouts).
    hold_sweeper_task = asyncio.create_task(_payment_hold_service.run_sweeper_forever())
    # Start NATS connector in background (non-blocking)
    asyncio.create_task(broker.start_background_connector())
    
    # Log active provider from env directly to avoid heavy imports
    provider = os.getenv("SENTINEL_LLM_PROVIDER", "none")
    print(f"[BOOT] SentinelNG Multi-Agent Backend: Active Provider={provider}")
    
    # Optionally: Start MCP server foundation
    if os.getenv("SENTINEL_START_MCP", "false").lower() == "true":
        from .mcp_server import mcp
        import threading
        print("[BOOT] Starting SentinelNG MCP Server foundation for Goose Agent...")
        threading.Thread(target=mcp.run, daemon=True).start()

    print("[BOOT] SentinelNG Core lifespan active")
    yield
    # Shutdown
    hold_sweeper_task.cancel()
    await broker.disconnect()

# Initialize FastAPI with Rate Limiting and Doc Security
limiter = Limiter(
    key_func=get_remote_address,
    storage_uri=os.getenv("RATE_LIMIT_STORAGE_URL", "memory://"),
)
logger.info(
    "Rate limiting storage: %s",
    "shared Redis" if os.getenv("RATE_LIMIT_STORAGE_URL", "").startswith(("redis", "rediss")) else "per-process memory",
)
app = FastAPI(
    title="SentinelNG Core Engine",
    version=APP_VERSION,
    docs_url=None if os.getenv("ENV", "development").lower() == "production" else "/docs",
    redoc_url=None if os.getenv("ENV", "development").lower() == "production" else "/redoc",
    lifespan=lifespan
)

# Add IP Allowlist Middleware (optional - enable via IP_ALLOWLIST env var)
from app.ip_allowlist import ip_allowlist_middleware
app.middleware("http")(ip_allowlist_middleware)

print(f"[BOOT] SentinelNG Core v{APP_VERSION} starting...")

# Global Exception Handler
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    error_id = time.time()
    logger.error(f"Error ID {error_id}: {str(exc)}", exc_info=True)
    return JSONResponse(
        status_code=500,
        content={
            "error": "Internal Server Error",
            "error_id": error_id,
            "detail": "An unexpected error occurred. Please contact system admin."
        }
    )

# Audit Logging Middleware
@app.middleware("http")
async def audit_log_middleware(request: Request, call_next):
    start_time = time.time()
    response = await call_next(request)
    duration = time.time() - start_time

    # Log sensitive paths
    if request.url.path.startswith("/v1/"):
        audit_entry = {
            "method": request.method,
            "path": request.url.path,
            "status_code": response.status_code,
            "duration": duration,
            "client_ip": request.client.host,
            "timestamp": start_time
        }
        logger.info(f"AUDIT: {json.dumps(audit_entry)}")

    return response

# Initialize Metrics
Instrumentator().instrument(app).expose(app)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# CORS Configuration
allowed_origins = os.getenv("CORS_ALLOWED_ORIGINS", "http://localhost:7400").split(",")
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Sentinel-Key", "X-Bank-Code", "X-Request-ID"],
    allow_credentials=False,
)

async def get_api_key(api_key: str = Depends(verify_api_key)):
    return api_key

# Initialize components
scorer = Scorer()
investigator = SentinelInvestigator()
federation = SentinelFederation()
insider = SentinelInsider()
auth = SentinelAuth()
broker = SentinelBroker()

# Lifespan managed instead of on_event

@app.get("/v1/ready")
async def readiness_check():
    """Return ready only when required local dependencies are reachable."""
    checks = {"database": False, "nats": broker.is_connected(), "redis": False}
    try:
        with engine.connect() as connection:
            connection.exec_driver_sql("SELECT 1")
        checks["database"] = True
    except Exception as exc:
        logger.warning("Readiness database check failed: %s", exc)

    try:
        from .redis_cache import cache
        checks["redis"] = cache.use_redis and bool(cache.redis_client.ping())
    except Exception as exc:
        logger.warning("Readiness Redis check failed: %s", exc)

    ready = all(checks.values())
    if not ready:
        return JSONResponse(status_code=503, content={"status": "not_ready", "checks": checks})
    return {"status": "ready", "checks": checks}

@app.get("/")
async def root():
    return {"status": "online", "system": "SentinelNG Core", "version": APP_VERSION}

@app.get("/health")
async def health():
    return {"status": "ok"}

@app.get("/v1/health")
async def health_check():
    """Liveness endpoint with a non-authoritative database connectivity signal."""
    database_status = "healthy"
    try:
        with engine.connect() as connection:
            connection.exec_driver_sql("SELECT 1")
    except Exception:
        database_status = "unavailable"

    return {
        "status": "healthy",
        "timestamp": time.time(),
        "service": "sentinel-ng-core",
        "database": database_status,
    }

# Register Routers
app.include_router(admin_router)
app.include_router(claims_router)
app.include_router(tenant_router)
app.include_router(api_key_router)
app.include_router(metrics_router)
app.include_router(cases_router)
app.include_router(audit_router)
app.include_router(platform_router)
app.include_router(platform_admin_router)


def _get_fraud_graph():
    """Lazy import to avoid circulars at module load."""
    from .graph_network import fraud_graph
    return fraud_graph

# Jurisdiction-neutral rails surface (identity, fraud intel, name inquiry, regulatory export)
from .jurisdiction_routes import router as jurisdiction_router
from .jurisdictions import get_jurisdiction
app.include_router(jurisdiction_router)

@app.websocket("/ws/alerts/{account_id}")
async def websocket_endpoint(websocket: WebSocket, account_id: str):
    """Authenticated real-time alert pushes for a user or dashboard session."""
    expected_key = get_sentinel_api_key()
    provided_key = websocket.headers.get("X-Sentinel-Key") or websocket.query_params.get("api_key")
    if not expected_key or not provided_key or not secrets.compare_digest(provided_key, expected_key):
        await websocket.close(code=1008, reason="Authentication required")
        return
    await notifier.connect(account_id, websocket)
    try:
        while True:
            # Keep connection alive
            await websocket.receive_text()
    except Exception as e:
        logger.warning(f"WebSocket closed: {e}")
    finally:
        notifier.disconnect(account_id, websocket)

@app.post("/v1/account/{account_id}/freeze", dependencies=[Depends(get_api_key)], tags=["Security"])
async def freeze_account(account_id: str, reason: str = "Suspected Compromise", session: Session = Depends(get_session)):
    """
    Instantly locks an account profile to prevent any further transactions at the edge.
    """
    profile = session.get(AccountProfile, account_id)
    if not profile:
        # Create a frozen profile if it doesn't exist to block future attempts
        profile = AccountProfile(account_id=account_id, status=AccountStatus.FROZEN)
        session.add(profile)
    else:
        profile.status = AccountStatus.FROZEN

    session.commit()
    session.refresh(profile)

    return {"status": "FROZEN", "account_id": account_id, "state": "FROZEN", "reason": reason}

@app.post("/v1/account/{account_id}/unfreeze", dependencies=[Depends(get_api_key)], tags=["Security"])
async def unfreeze_account(account_id: str, session: Session = Depends(get_session)):
    """
    Restores an account profile to active status after an investigation is cleared.
    """
    profile = session.get(AccountProfile, account_id)
    if not profile:
        raise HTTPException(status_code=404, detail="Account profile not found")

    profile.status = AccountStatus.ACTIVE
    session.commit()
    session.refresh(profile)

    return {"status": "ACTIVE", "account_id": account_id, "state": "ACTIVE"}

# Scoring Rate Limit
SCORING_RATE_LIMIT = os.getenv("SCORING_RATE_LIMIT", "100/minute")

@app.post("/v1/score", response_model=RiskAssessment, dependencies=[Depends(get_api_key)])
@limiter.limit(SCORING_RATE_LIMIT)
async def score_transaction(request: Request, txn: Transaction, session: Session = Depends(get_session)):
    existing_profile = session.get(AccountProfile, txn.sender_id)
    if existing_profile and existing_profile.status == AccountStatus.FROZEN:
        raise HTTPException(status_code=403, detail="Account is frozen")

    # Basic input sanitization
    if txn.receiver_id:
        txn.receiver_id = bleach.clean(txn.receiver_id)
    if txn.sender_id:
        txn.sender_id = bleach.clean(txn.sender_id)
    if txn.location:
        txn.location = bleach.clean(txn.location)
    
    # Make retries idempotent by returning the existing assessment for a known transaction ID.
    existing_txn = session.get(Transaction, txn.transaction_id)
    if existing_txn:
        existing_assessment = session.exec(
            select(RiskAssessment).where(RiskAssessment.transaction_id == txn.transaction_id)
        ).first()
        if existing_assessment:
            return existing_assessment
        raise HTTPException(status_code=409, detail="Transaction already exists without an assessment")

    # Persist the transaction first
    session.add(txn)
    session.commit()
    session.refresh(txn)

    # Best-effort enrichment: identifier linking (entity clusters) and
    # persistent graph edge. Never blocks or fails scoring.
    try:
        _entity_resolution.link_from_transaction(txn)
        _graph_store.persist_edge(
            sender=txn.sender_id,
            receiver=txn.receiver_id,
            amount=float(txn.amount),
            timestamp=txn.timestamp or "",
            transaction_id=txn.transaction_id,
            channel=txn.channel or "",
        )
        _get_fraud_graph().add_transaction(
            sender=txn.sender_id, receiver=txn.receiver_id, amount=float(txn.amount),
            timestamp=txn.timestamp or "", transaction_id=txn.transaction_id,
            channel=txn.channel or "",
        )
    except Exception as exc:
        logger.warning("Enrichment hooks skipped for %s: %s", txn.transaction_id, exc)

    score, flags = scorer.calculate_risk(txn)
    level, action = scorer.get_recommendation(score)
    analysis = scorer.analyze_behavior(txn, score, flags)
    
    assessment = RiskAssessment(
        transaction_id=txn.transaction_id,
        risk_score=score,
        risk_level=level,
        recommended_action=action,
        flags=",".join(flags),
        analysis=analysis
    )
    
    session.add(assessment)
    session.commit()
    session.refresh(assessment)
    
    # Publish risk event if score is high
    if score > 20:
        await broker.publish_event("sentinel.risk.alert", assessment.model_dump())
    
    # 🚨 REGULATORY KILL-SWITCH: Auto-report critical risk to the jurisdiction's
    # fraud-intelligence provider. When the active pack has no fraud-intel
    # capability, reporting is disabled exactly like the legacy NIBSS gate.
    pack = get_jurisdiction()
    intel_enabled = os.getenv("NIBSS_ENABLED", "false").lower() == "true" if pack.code == "ng" else True
    if score >= 90 and pack.fraud_intel is not None and intel_enabled:
        logger.warning(f"CRITICAL RISK DETECTED ({score}%). Auto-reporting {txn.transaction_id} to {pack.name} fraud intelligence.")
        reported = await pack.fraud_intel.report_suspicious_activity(
            transaction_id=txn.transaction_id,
            amount=txn.amount,
            parties={"sender": txn.sender_id, "receiver": txn.receiver_id},
            suspicion_reason=f"Automated SentinelNG Critical Alert: {assessment.analysis}"
        )
        if not reported:
            raise HTTPException(status_code=503, detail="Critical-risk regulatory report could not be submitted")

    return assessment

@app.get("/v1/investigate/{txn_id}", response_model=InvestigationReport, dependencies=[Depends(get_api_key)])
async def investigate_transaction(txn_id: str, score: float = 0, flags: str = "", session: Session = Depends(get_session)):
    """
    Generate an investigation narrative for a transaction.

    When the transaction has a stored risk assessment, that assessment is the
    single source of truth — caller-supplied score/flags parameters are
    ignored. Only transactions with no stored record at all fall back to the
    request parameters, and such ad-hoc narratives are returned without being
    persisted so unverified context never enters the case queue.
    """
    assessment = session.exec(
        select(RiskAssessment).where(RiskAssessment.transaction_id == txn_id)
    ).first()

    if assessment is not None:
        # Authoritative path: server-derived values only.
        effective_score = assessment.risk_score
        flag_list = [f for f in assessment.flags.split(",") if f]
    else:
        if session.get(Transaction, txn_id) is not None:
            raise HTTPException(
                status_code=409,
                detail="TRANSACTION_NOT_SCORED: run POST /v1/score before investigating",
            )
        # Ad-hoc narrative for an unknown transaction: respond, but do not
        # persist caller-supplied context as an investigation record.
        effective_score = score
        flag_list = flags.split(",") if flags else []
        narrative = await investigator.generate_narrative(txn_id, effective_score, flag_list)
        return InvestigationReport(
            transaction_id=txn_id,
            narrative=narrative,
            liability_assignment="DETERMINED_BY_AI",
            status="COMPLETED"
        )

    narrative = await investigator.generate_narrative(txn_id, effective_score, flag_list)
    
    report = InvestigationReport(
        transaction_id=txn_id,
        narrative=narrative,
        liability_assignment="DETERMINED_BY_AI",
        status="COMPLETED"
    )
    
    session.add(report)
    session.commit()
    session.refresh(report)
    
    # Publish investigation completion event
    await broker.publish_event("sentinel.investigation.completed", report.model_dump())
    
    return report

@app.get("/v1/mesh-query/{receiver_id}", response_model=MeshQueryResponse, dependencies=[Depends(get_api_key)])
async def query_federated_mesh(receiver_id: str):
    res = federation.query_mesh(receiver_id)
    return MeshQueryResponse(receiver_id=receiver_id, **res)

@app.get("/v1/insider-score/{staff_id}", response_model=StaffRiskReport, dependencies=[Depends(get_api_key)])
async def get_staff_risk(
    staff_id: str,
    branch_id: str = "HQ",
    access_time: int = None,
    bulk_export: bool = False,
):
    res = insider.score_staff(
        staff_id,
        branch_id=branch_id,
        access_time=access_time,
        bulk_export=bulk_export,
    )
    return StaffRiskReport(**res)

@app.get("/v1/authorize/{user_id}", response_model=AuthResponse, dependencies=[Depends(get_api_key)])
async def authorize_user(user_id: str):
    res = auth.authorize(user_id)
    return AuthResponse(user_id=user_id, **res)

@app.post("/v1/identity/onboard", response_model=OnboardingResponse, dependencies=[Depends(get_api_key)])
async def onboard_identity(reg: RegistrationRequest):
    """
    Score a new registration attempt for synthetic identity risk.
    """
    score, flags, bvn_verified = await identity_scorer.score_onboarding(
        bvn=reg.bvn,
        email=reg.email,
        phone=reg.phone,
        device_id=reg.device_id,
        ip_address=reg.ip_address
    )
    
    recommendation = identity_scorer.get_recommendation(score)
    
    return OnboardingResponse(
        score=score,
        flags=flags,
        recommendation=recommendation,
        bvn_verified=bvn_verified,
    )

@app.post("/v1/identity/liveness/challenge", response_model=LivenessChallenge, dependencies=[Depends(get_api_key)])
async def create_liveness_challenge(account_id: str):
    """
    Generate a cryptographic liveness challenge for the mobile app.
    """
    return liveness_service.create_challenge(account_id)

@app.post("/v1/identity/liveness/verify", dependencies=[Depends(get_api_key)])
async def verify_liveness(challenge_id: str, payload: str, signature: str):
    """
    Verify the hardware-backed liveness attestation.
    """
    success, message = liveness_service.verify_attestation(challenge_id, payload, signature)
    if not success:
        raise HTTPException(status_code=403, detail=message)
    return {"status": "success", "message": message}

@app.post("/v1/biometrics/voice/enroll", dependencies=[Depends(get_api_key)], tags=["Security"])
async def enroll_voiceprint(account_id: str, voiceprint_hash: str):
    """
    Store an account's voiceprint hash (from the mobile SDK's enrollment flow)
    to enable speaker-verification checks on voice-authenticated transactions.
    Re-enrolling replaces the active voiceprint.
    """
    if not voice_scorer.enroll_voiceprint(account_id, voiceprint_hash):
        raise HTTPException(status_code=503, detail="VOICE_ENROLLMENT_FAILED")
    return {"status": "ENROLLED", "account_id": account_id}

@app.post("/v1/ussd/verify", dependencies=[Depends(get_api_key)])
async def verify_ussd(session_data: Dict[str, Any]):
    """
    Ingest a USSD session for real-time fraud analysis.
    Used by USSD Gateways to verify *737# etc. sessions.
    """
    result = ussd_adapter.verify_ussd_session(session_data)
    return result

@app.post("/v1/voice/analyze", dependencies=[Depends(get_api_key)])
async def analyze_voice(account_id: str, audio_metadata: Dict[str, Any]):
    """
    Vishing and Deepfake detection for phone banking.
    """
    result = voice_scorer.analyze_voice_sample(account_id, audio_metadata)
    return result

@app.post("/v1/cross-border/score", dependencies=[Depends(get_api_key)])
async def score_cross_border(wire_data: Dict[str, Any]):
    """
    ISO-20022/SWIFT wire transfer risk scoring.
    """
    return cross_border_adapter.score_wire_transfer(wire_data)

@app.post("/v1/crypto/verify", dependencies=[Depends(get_api_key)])
async def verify_crypto(crypto_data: Dict[str, Any]):
    """
    VASP and wallet risk scoring.
    """
    return crypto_scorer.score_crypto_request(crypto_data)

@app.post("/v1/auth/session-check", dependencies=[Depends(get_api_key)])
async def check_ato_risk(account_id: str, session_info: Dict[str, Any], session: Session = Depends(get_session)):
    """
    Analyze session for Account Takeover (ATO) markers.
    """
    profile = session.get(AccountProfile, account_id)
    historical = {
        "last_known_device_id": profile.last_known_device_id if profile else None,
        "last_known_ip": profile.last_known_ip if profile else None
    }
    return ato_scorer.analyze_ato_risk(account_id, session_info, historical)

@app.post("/v1/admin/merchant/verify", dependencies=[Depends(get_api_key)])
async def verify_merchant(merchant_id: str, terminal_data: Dict[str, Any]):
    """
    Advanced merchant risk and bust-out scoring.
    """
    return merchant_risk_scorer.calculate_merchant_score(merchant_id, terminal_data)

@app.post("/v1/admin/investigation/{investigation_id}/sar", dependencies=[Depends(get_api_key)])
async def generate_sar(investigation_id: str, case_data: Dict[str, Any]):
    """
    Generate regulatory SAR XML for filing.
    """
    xml_output = sar_generator.generate_sar_xml(investigation_id, case_data)
    return {"status": "GENERATED", "submission_required": True, "xml": xml_output}

@app.post("/v1/identity/video/analyze", dependencies=[Depends(get_api_key)])
async def analyze_video_onboarding(session_id: str, video_metadata: Dict[str, Any]):
    """
    Advanced Deepfake Video detection for onboarding.
    """
    return video_detector.analyze_video_stream(session_id, video_metadata)

@app.post("/v1/admin/chaos/inject", dependencies=[Depends(get_api_key)])
async def inject_chaos(failure_type: str):
    """
    Simulate infrastructure failure for resilience testing.
    """
    chaos_defender.simulate_failure(failure_type)
    return {"status": "CHAOS_INJECTED", "failure": failure_type}

@app.post("/v1/admin/chaos/clear", dependencies=[Depends(get_api_key)])
async def clear_chaos():
    """
    Clear all simulated failures.
    """
    chaos_defender.clear_failures()
    return {"status": "ALL_CLEAR"}

# ============== OAuth2 Client-Credential Surface ==============
# Issues the bearer tokens accepted by verify_api_key alongside X-Sentinel-Key.

@app.post("/v1/oauth/clients", dependencies=[Depends(get_api_key)], tags=["Auth"])
async def register_oauth_client(
    name: str,
    redirect_uris: List[str] = None,
    scopes: List[str] = None,
    grant_types: List[str] = None,
    tenant_id: str = None,
):
    """Register an OAuth2 client for bank integrations (requires an authenticated caller)."""
    return oauth2_service.create_client(
        name=name,
        redirect_uris=redirect_uris or [],
        scopes=scopes,
        grant_types=grant_types,
        tenant_id=tenant_id,
    )

@app.post("/v1/oauth/token", tags=["Auth"])
async def issue_oauth_token(
    grant_type: str = Form(...),
    client_id: str = Form(...),
    client_secret: str = Form(...),
    code: str = Form(None),
    refresh_token: str = Form(None),
    redirect_uri: str = Form(None),
):
    """
    OAuth2 token endpoint (application/x-www-form-urlencoded).
    Supports client_credentials, authorization_code and refresh_token grants.
    The resulting bearer token authenticates API calls via the
    Authorization header without any client-supplied trust.
    """
    result = oauth2_service.token(
        grant_type=grant_type,
        code=code,
        refresh_token=refresh_token,
        client_id=client_id,
        client_secret=client_secret,
        redirect_uri=redirect_uri,
    )
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return result

# ============== NIBSS Integration Endpoints ==============

@app.post("/v1/nibss/bvn/verify", response_model=BVNVerificationResult, dependencies=[Depends(get_api_key)])
async def verify_bvn(
    bvn: str,
    fingerprint: str = None,
    face: str = None,
    phone: str = None
):
    """Verify BVN with NIBSS and optional biometrics."""
    result = await bvn_verifier.verify(bvn, fingerprint, face, phone)
    if result.error and not result.is_verified:
        raise HTTPException(status_code=503, detail=result.error)
    return result


@app.get("/v1/nibss/bvn/{bvn}", dependencies=[Depends(get_api_key)])
async def get_bvn_details(bvn: str):
    """Get BVN details from NIBSS."""
    if not bvn_verifier.api_key or not bvn_verifier.api_url:
        raise HTTPException(status_code=503, detail="NIBSS BVN provider unavailable")
    details = await bvn_verifier.get_details(bvn)
    if not details:
        raise HTTPException(status_code=404, detail="BVN not found")
    return details


@app.post("/v1/nibss/fraud/lookup", response_model=FraudCheckResult, dependencies=[Depends(get_api_key)])
async def check_fraud_database(account: str, include_history: bool = False):
    """Check account against NIBSS fraud database."""
    result = await fraud_db.lookup(account, include_history)
    if not result.available:
        raise HTTPException(status_code=503, detail=result.error or "NIBSS fraud provider unavailable")
    return result


@app.post("/v1/nibss/report", dependencies=[Depends(get_api_key)])
async def report_to_nibss(
    transaction_id: str,
    amount: float,
    sender_id: str,
    receiver_id: str,
    reason: str
):
    """Report suspicious activity to NIBSS."""
    success = await fraud_db.report_suspicious_activity(
        transaction_id=transaction_id,
        amount=amount,
        parties={"sender": sender_id, "receiver": receiver_id},
        suspicion_reason=reason
    )
    if not success:
        raise HTTPException(status_code=503, detail="NIBSS reporting provider unavailable or rejected the report")
    return {"reported": True}


@app.get("/v1/nibss/nip/name-inquiry/{account_number}", dependencies=[Depends(get_api_key)])
async def nip_name_inquiry(account_number: str, bank_code: str = None):
    """NIP name inquiry - confirm account name."""
    result = await nip_adapter.query_account(account_number, bank_code)
    if result.get("status") == "NOT_CONFIGURED":
        raise HTTPException(status_code=503, detail="NIBSS NIP provider unavailable")
    return result


@app.get("/v1/nibss/nip/status/{rrn}", dependencies=[Depends(get_api_key)])
async def nip_transaction_status(rrn: str):
    """Get NIP transaction status."""
    result = await nip_adapter.get_transaction_status(rrn)
    if result.get("status") == "UNAVAILABLE":
        raise HTTPException(status_code=503, detail="NIBSS NIP provider unavailable")
    return result


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
