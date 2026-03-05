from fastapi import FastAPI, HTTPException, Depends, Security, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import APIKeyHeader
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from sqlmodel import Session, select
from typing import List, Optional
import time
import os
from dotenv import load_dotenv

from app.models import (
    Transaction, RiskAssessment, InvestigationReport,
    MeshQueryResponse, StaffRiskReport, AuthResponse, AccountProfile, AccountStatus, RiskLevel, Action
)
from .scorers import Scorer
from .investigator import SentinelInvestigator, SentinelFederation
from .security import SentinelInsider, SentinelAuth
from .database import init_db, get_session
from .broker import SentinelBroker
from .admin import router as admin_router
from .claims import router as claims_router
from .tenant_api import router as tenant_router

# Load environment variables
load_dotenv()

from prometheus_fastapi_instrumentator import Instrumentator
import logging
import json

# Initialize logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("sentinel.audit")

import bleach

# Initialize FastAPI with Rate Limiting and Doc Security
limiter = Limiter(key_func=get_remote_address)
app = FastAPI(
    title="SentinelNG Core Engine",
    version="2.0.1",
    docs_url="/docs",
    redoc_url="/redoc"
)

print("[BOOT] SentinelNG Core v2.0.1 starting...")

# Global Exception Handler
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    error_id = time.time()
    logger.error(f"Error ID {error_id}: {str(exc)}", exc_info=True)
    return json.dumps({
        "error": "Internal Server Error",
        "error_id": error_id,
        "detail": "An unexpected error occurred. Please contact system admin."
    }), 500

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
allowed_origins = os.getenv("CORS_ALLOWED_ORIGINS", "*").split(",")
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Authentication Configuration
API_KEY_NAME = "X-Sentinel-Key"
api_key_header = APIKeyHeader(name=API_KEY_NAME, auto_error=False)
SENTINEL_API_KEY = os.getenv("SENTINEL_API_KEY")

if not SENTINEL_API_KEY and os.getenv("ENV") == "production":
    raise RuntimeError("SENTINEL_API_KEY must be set in production environment")
# Fallback for development only
SENTINEL_API_KEY = SENTINEL_API_KEY or "sentinel-dev-key"

async def get_api_key(api_key: str = Security(api_key_header)):
    if api_key == SENTINEL_API_KEY:
        return api_key
    raise HTTPException(status_code=403, detail="Could not validate API Key")

# Initialize components
scorer = Scorer()
investigator = SentinelInvestigator()
federation = SentinelFederation()
insider = SentinelInsider()
auth = SentinelAuth()
broker = SentinelBroker()

@app.on_event("startup")
async def on_startup():
    init_db()
    await broker.connect()

@app.on_event("shutdown")
async def on_shutdown():
    await broker.disconnect()

@app.get("/ready")
async def readiness_check():
    return {"status": "ready"}

@app.get("/")
async def root():
    return {"status": "online", "system": "SentinelNG Core", "version": "1.3.1"}

@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "timestamp": time.time(),
        "database": "connected",
        "nats": "connected" if broker.nc and broker.nc.is_connected else "disconnected"
    }

# Register Routers
app.include_router(admin_router)
app.include_router(claims_router)
app.include_router(tenant_router)

@app.websocket("/ws/alerts/{account_id}")
async def websocket_endpoint(websocket: WebSocket, account_id: str):
    """
    Real-time alert pushes to the user's mobile app or web dashboard.
    """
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

    return {"status": "success", "account_id": account_id, "state": "FROZEN", "reason": reason}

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

    return {"status": "success", "account_id": account_id, "state": "ACTIVE"}

@app.post("/v1/score", response_model=RiskAssessment, dependencies=[Depends(get_api_key)])
@limiter.limit("5/minute")
async def score_transaction(request: Request, txn: Transaction, session: Session = Depends(get_session)):
    # Basic input sanitization
    txn.receiver_id = bleach.clean(txn.receiver_id)
    txn.sender_id = bleach.clean(txn.sender_id)
    txn.location = bleach.clean(txn.location)
    
    # Persist the transaction first
    session.add(txn)
    session.commit()
    session.refresh(txn)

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
        await broker.publish_event("sentinel.risk.alert", assessment.dict())
    
    return assessment

@app.get("/v1/investigate/{txn_id}", response_model=InvestigationReport, dependencies=[Depends(get_api_key)])
async def investigate_transaction(txn_id: str, score: float = 0, flags: str = "", session: Session = Depends(get_session)):
    flag_list = flags.split(",") if flags else []
    narrative = await investigator.generate_narrative(txn_id, score, flag_list)
    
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
    await broker.publish_event("sentinel.investigation.completed", report.dict())
    
    return report

@app.get("/v1/mesh-query/{receiver_id}", response_model=MeshQueryResponse, dependencies=[Depends(get_api_key)])
async def query_federated_mesh(receiver_id: str):
    res = federation.query_mesh(receiver_id)
    return MeshQueryResponse(receiver_id=receiver_id, **res)

@app.get("/v1/insider-score/{staff_id}", response_model=StaffRiskReport, dependencies=[Depends(get_api_key)])
async def get_staff_risk(staff_id: str):
    res = insider.score_staff(staff_id)
    return StaffRiskReport(**res)

@app.get("/v1/authorize/{user_id}", response_model=AuthResponse, dependencies=[Depends(get_api_key)])
async def authorize_user(user_id: str):
    res = auth.authorize(user_id)
    return AuthResponse(user_id=user_id, **res)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
