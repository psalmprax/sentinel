import asyncio
from starlette.concurrency import run_in_threadpool
import json
import logging
import os
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import re
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from prometheus_fastapi_instrumentator import Instrumentator
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session

# Load environment variables before importing modules that read them at import time.
load_dotenv()

from app.models import (  # noqa: E402
    AccountProfile,
    AccountStatus,
    Action,
    AuthResponse,
    InvestigationReport,
    MeshQueryResponse,
    OnboardingResponse,
    RegistrationRequest,
    RiskAssessment,
    RiskLevel,
    StaffRiskReport,
    Transaction,
    TransactionIn,
)

from .admin import router as admin_router  # noqa: E402
from .api_key_routes import router as api_key_router  # noqa: E402
from .ato_scorer import ato_scorer  # noqa: E402
from .audit import AuditAction, audit_logger  # noqa: E402
from .audit_routes import router as audit_router  # noqa: E402
from .broker import SentinelBroker  # noqa: E402
from .case_routes import router as cases_router  # noqa: E402
from .chaos_mesh_defender import chaos_defender  # noqa: E402
from .claims import router as claims_router  # noqa: E402
from .cross_border_adapter import cross_border_adapter  # noqa: E402
from .crypto_monitor import crypto_scorer  # noqa: E402
from .database import check_db, engine, get_session, init_db  # noqa: E402
from .deepfake_video_detector import video_detector  # noqa: E402
from .identity_scorer import identity_scorer  # noqa: E402
from .investigator import SentinelFederation, SentinelInvestigator  # noqa: E402
from .ip_allowlist import ip_allowlist_middleware  # noqa: E402
from .liveness_service import LivenessChallenge, liveness_service  # noqa: E402
from .merchant_risk_scorer import merchant_risk_scorer  # noqa: E402
from .metrics import metrics_service  # noqa: E402
from .metrics_routes import router as metrics_router  # noqa: E402
from .nibss_adapter import BVNVerificationResult, FraudCheckResult, bvn_verifier, fraud_db, nip_adapter  # noqa: E402
from .decisioning import decision_engine  # noqa: E402
from .rules_engine import get_shadow_overrides, rules_provider  # noqa: E402
from .sar_generator import sar_generator  # noqa: E402
from .scorers import Scorer  # noqa: E402
from .insights import router as insights_router  # noqa: E402
from .lists_routes import router as lists_router  # noqa: E402
from .intel_routes import (  # noqa: E402
    channel_router, compliance_router, consortium_router, integrations_router, session_router,
)
from .model_routes import router as model_router  # noqa: E402
# Register every table with the metadata before init_db() runs create_all.
from . import compliance, consortium, model_registry, payment_controls, session_intel  # noqa: E402,F401
from . import tenancy  # noqa: E402

tenancy.install()
from .security import (  # noqa: E402
    SentinelAuth,
    SentinelInsider,
    authenticate,
    current_actor,
    has_scope,
    oidc,
    verify_api_key,
)
from .tenant_api import router as tenant_router  # noqa: E402
from .ussd_adapter import ussd_adapter  # noqa: E402
from .voice_biometrics import voice_scorer  # noqa: E402
from .websockets import DASHBOARD_CHANNEL, notifier  # noqa: E402

APP_VERSION = "2.5.0"
SERVICE_SOURCE = "sentinel-ng-core"

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
logger = logging.getLogger("sentinel.api")

# Components
scorer = Scorer()
investigator = SentinelInvestigator()
federation = SentinelFederation()
insider = SentinelInsider()
auth = SentinelAuth()
broker = SentinelBroker()


async def _relay_bus_alert(msg) -> None:
    """Forward risk events produced by *other* services (Go edge) to console sockets."""
    try:
        data = json.loads(msg.data.decode())
        if data.get("metadata", {}).get("source") == SERVICE_SOURCE:
            return  # Already pushed in-process when scored here
        payload = data.get("payload", {})
        await notifier.broadcast_to_account(DASHBOARD_CHANNEL, {"type": "RISK_ALERT", **payload})
    except Exception as exc:  # pragma: no cover - defensive
        logger.debug("Relay of bus alert failed: %s", exc)


async def _relay_customer_alert(msg) -> None:
    """Deliver worker-generated customer alerts to that account's open sockets."""
    try:
        payload = json.loads(msg.data.decode()).get("payload", {})
        account_id = payload.get("account_id")
        if account_id:
            await notifier.broadcast_to_account(account_id, payload)
            await notifier.broadcast_to_account(DASHBOARD_CHANNEL, payload)
    except Exception as exc:  # pragma: no cover - defensive
        logger.debug("Relay of customer alert failed: %s", exc)


async def _subscribe_when_connected() -> None:
    for _ in range(720):  # ~1h of retries, then give up quietly
        if broker.is_connected():
            await broker.subscribe("sentinel.risk.alert", _relay_bus_alert)
            await broker.subscribe("sentinel.customer.alert", _relay_customer_alert)
            return
        await asyncio.sleep(5)


@asynccontextmanager
async def lifespan(app: FastAPI):
    from .compliance import install_log_redaction
    from .experimental import experimental_enabled
    from .security import master_key_enabled

    install_log_redaction()
    if os.getenv("ENV") == "production":
        if master_key_enabled():
            logger.warning("The deployment master key is enabled. Create managed keys (python -m app.bootstrap) "
                           "and set SENTINEL_MASTER_KEY_ENABLED=false.")
        if experimental_enabled():
            logger.warning("SENTINEL_EXPERIMENTAL is on in production: simulated modules can affect scores.")
    # Schema: "auto" (create tables + additive migrations, good for dev) or
    # "alembic" (production: run `alembic upgrade head` as a deploy step).
    from .database import schema_lock

    # Several workers or pods start at once; only one may create the schema or seed rules at a time.
    with schema_lock():
        if os.getenv("SENTINEL_SCHEMA_MANAGEMENT", "auto").lower() != "alembic":
            init_db()
            from .migrations import run_migrations

            run_migrations()
        with Session(engine) as session:
            rules_provider.seed(session)

    if OTEL_ENABLED:
        from .telemetry import init_telemetry

        init_telemetry()
        logger.info("OpenTelemetry tracing enabled -> %s", os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT"))

    background = [
        asyncio.create_task(broker.start_background_connector()),
        asyncio.create_task(_subscribe_when_connected()),
    ]
    if os.getenv("SLA_MONITOR_ENABLED", "true").lower() == "true":
        from . import sla

        background.append(asyncio.create_task(sla.run_loop(int(os.getenv("SLA_MONITOR_SECONDS", "60")))))
    member = consortium.consortium
    if member.configured and member.peers():
        background.append(asyncio.create_task(member.run_sync_loop()))
        logger.info("Consortium member %s syncing with %d peer(s)", member.member_id, len(member.peers()))

    logger.info("SentinelNG Core %s ready (LLM provider=%s)", APP_VERSION, os.getenv("SENTINEL_LLM_PROVIDER", "google"))

    if os.getenv("SENTINEL_START_MCP", "false").lower() == "true":
        import threading

        from .mcp_server import mcp

        logger.info("Starting SentinelNG MCP server")
        threading.Thread(target=mcp.run, daemon=True).start()

    yield

    for task in background:
        task.cancel()
    await broker.disconnect()


def _rate_limit_key(request: Request) -> str:
    """Limit per credential, not per IP: behind the gateway every caller shares the gateway's IP."""
    principal = getattr(request.state, "principal", None) or {}
    ident = principal.get("key_id") or principal.get("sub") or principal.get("name")
    return f"cred:{ident}" if ident else f"ip:{get_remote_address(request)}"


from .shared_state import rate_limit_storage_uri  # noqa: E402

try:
    # If Redis drops out, fall back to in-process counting instead of failing requests.
    limiter = Limiter(key_func=_rate_limit_key, storage_uri=rate_limit_storage_uri(),
                      in_memory_fallback_enabled=True, swallow_errors=True)
except Exception as _exc:  # Redis URL unusable at import: fall back rather than refuse to start
    logger.warning("Rate-limit storage unavailable (%s); using in-process limits", _exc)
    limiter = Limiter(key_func=_rate_limit_key)
app = FastAPI(
    title="SentinelNG Core Engine",
    version=APP_VERSION,
    description="Real-time fraud scoring, investigation and case management API.",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

# Optional IP allow/deny list (IP_ALLOWLIST / IP_DENYLIST env vars)
app.middleware("http")(ip_allowlist_middleware)


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    error_id = uuid.uuid4().hex[:12]
    logger.error("Error %s on %s %s: %s", error_id, request.method, request.url.path, exc, exc_info=True)
    return JSONResponse(
        status_code=500,
        content={
            "error": "Internal Server Error",
            "error_id": error_id,
            "detail": "An unexpected error occurred. Quote the error_id when contacting support.",
        },
    )


OTEL_ENABLED = bool(os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT")) and os.getenv("OTEL_ENABLED", "true").lower() == "true"


@app.middleware("http")
async def tracing_middleware(request: Request, call_next):
    """One OpenTelemetry span per API request when an OTLP endpoint is configured."""
    if not OTEL_ENABLED or not request.url.path.startswith(("/v1/", "/ws/")):
        return await call_next(request)
    from opentelemetry import trace

    tracer = trace.get_tracer("sentinel-ng-core")
    route = request.url.path
    with tracer.start_as_current_span(f"{request.method} {route}") as span:
        span.set_attribute("http.method", request.method)
        span.set_attribute("http.target", route)
        response = await call_next(request)
        span.set_attribute("http.status_code", response.status_code)
        return response


@app.middleware("http")
async def audit_log_middleware(request: Request, call_next):
    start_time = time.perf_counter()
    request_id = request.headers.get("x-request-id") or uuid.uuid4().hex
    response = await call_next(request)
    duration_ms = (time.perf_counter() - start_time) * 1000
    response.headers["X-Request-ID"] = request_id
    response.headers.setdefault("X-Content-Type-Options", "nosniff")

    if request.url.path.startswith("/v1/"):
        logger.info(
            "AUDIT %s",
            json.dumps({
                "request_id": request_id,
                "method": request.method,
                "path": request.url.path,
                "status_code": response.status_code,
                "duration_ms": round(duration_ms, 2),
                "client_ip": request.client.host if request.client else None,
            }),
        )
    return response


Instrumentator().instrument(app).expose(app, include_in_schema=False)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

allowed_origins = [o.strip() for o in os.getenv("CORS_ALLOWED_ORIGINS", "*").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "X-Sentinel-Key", "X-Request-ID", "Authorization"],
    expose_headers=["X-Request-ID"],
)


async def get_api_key(api_key: str = Depends(verify_api_key)):
    return api_key


# ─────────────────────────────── Health ───────────────────────────────

@app.get("/", tags=["Health"])
async def root():
    return {"status": "online", "system": "SentinelNG Core", "version": APP_VERSION}


@app.get("/health", tags=["Health"])
async def health():
    return {"status": "ok"}


@app.get("/v1/ready", tags=["Health"])
async def readiness_check():
    if not check_db():
        raise HTTPException(status_code=503, detail="Database unavailable")
    return {"status": "ready"}


@app.get("/v1/health", tags=["Health"])
async def health_check():
    db_ok = check_db()
    return {
        "status": "healthy" if db_ok else "degraded",
        "version": APP_VERSION,
        "timestamp": time.time(),
        "database": "connected" if db_ok else "unavailable",
        "nats": "connected" if broker.is_connected() else "disconnected",
        "websocket_clients": notifier.connection_count(),
    }


# ─────────────────────────────── Routers ───────────────────────────────

# Insights first: its static paths (/rules/shadow, /rules/simulate) must win over /rules/{rule_key}.
app.include_router(insights_router)
app.include_router(admin_router)
app.include_router(claims_router)
app.include_router(tenant_router)
app.include_router(api_key_router)
app.include_router(metrics_router)
app.include_router(cases_router)
app.include_router(audit_router)
app.include_router(lists_router)
app.include_router(session_router)
app.include_router(consortium_router)
app.include_router(model_router)
app.include_router(integrations_router)
app.include_router(channel_router)
app.include_router(compliance_router)


@app.get("/v1/auth/config", tags=["Auth"])
async def auth_config():
    """Public sign-in configuration for the console (SSO on/off and the IdP endpoints)."""
    return {"sso": oidc.public_config(), "api_keys": True}


@app.get("/v1/auth/whoami", dependencies=[Depends(get_api_key)], tags=["Auth"])
async def whoami(request: Request):
    """The authenticated principal and its effective permissions."""
    principal = getattr(request.state, "principal", {}) or {}
    return {"name": principal.get("name"), "kind": principal.get("kind"), "scopes": principal.get("scopes", []),
            "tenant_id": principal.get("tenant_id"), "email": principal.get("email")}


# ─────────────────────────────── WebSockets ───────────────────────────────

async def _authorize_socket(websocket: WebSocket, key: Optional[str], token: Optional[str] = None) -> bool:
    supplied = key or websocket.headers.get("x-sentinel-key")
    principal = authenticate(supplied, token)
    if principal and (has_scope(principal, "read") or has_scope(principal, "score")):
        return True
    await websocket.close(code=4401, reason="Unauthorized")
    return False


async def _hold_socket(channel: str, websocket: WebSocket) -> None:
    await notifier.connect(channel, websocket)
    try:
        while True:
            message = await websocket.receive_text()
            if message == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        pass
    except Exception as exc:
        logger.warning("WebSocket closed: %s", exc)
    finally:
        notifier.disconnect(channel, websocket)


@app.websocket("/ws/alerts/{account_id}")
async def websocket_endpoint(websocket: WebSocket, account_id: str, key: Optional[str] = None,
                             token: Optional[str] = None):
    """Real-time alerts for one account (mobile app / customer channel). Auth: ?key=, ?token= or X-Sentinel-Key."""
    if await _authorize_socket(websocket, key, token):
        await _hold_socket(account_id, websocket)


@app.websocket("/ws/dashboard")
async def dashboard_socket(websocket: WebSocket, key: Optional[str] = None, token: Optional[str] = None):
    """Live risk feed for the analyst console."""
    if await _authorize_socket(websocket, key, token):
        await _hold_socket(DASHBOARD_CHANNEL, websocket)


# ─────────────────────────────── Accounts ───────────────────────────────

def _set_account_status(session: Session, account_id: str, status: AccountStatus) -> AccountProfile:
    profile = session.get(AccountProfile, account_id)
    if not profile:
        profile = AccountProfile(account_id=account_id, status=status)
    else:
        profile.status = status
    session.add(profile)
    session.commit()
    session.refresh(profile)
    return profile


async def _core_restriction(account_id: str, reason: str, lift: bool) -> Dict[str, Any]:
    """Mirror a freeze in core banking (Post-No-Debit). A core outage never blocks the SentinelNG freeze."""
    from .integrations import CircuitOpenError, ProviderError, core_banking

    try:
        if lift:
            return await core_banking.lift_restriction(account_id)
        return await core_banking.restrict(account_id, reason)
    except (ProviderError, CircuitOpenError) as exc:
        logger.error("Core banking restriction for %s failed: %s", account_id, exc)
        return {"status": "failed", "error": str(exc)}


@app.post("/v1/account/{account_id}/freeze", dependencies=[Depends(get_api_key)], tags=["Security"])
async def freeze_account(
    account_id: str,
    request: Request,
    reason: str = Query("Suspected Compromise", max_length=500),
    session: Session = Depends(get_session),
):
    """Lock an account so every further transaction is blocked at the edge and the core."""
    _set_account_status(session, account_id, AccountStatus.FROZEN)
    core = await _core_restriction(account_id, reason, lift=False)
    audit_logger.log(AuditAction.FREEZE_ACCOUNT, actor_id=current_actor(request, None),
                     actor_ip=request.client.host if request.client else None,
                     resource_type="account", resource_id=account_id, details={"reason": reason, "core_banking": core})
    await notifier.broadcast_to_account(
        DASHBOARD_CHANNEL, {"type": "ACCOUNT_FROZEN", "account_id": account_id, "reason": reason}
    )
    return {"status": "success", "account_id": account_id, "state": "FROZEN", "reason": reason, "core_banking": core}


@app.post("/v1/account/{account_id}/unfreeze", dependencies=[Depends(get_api_key)], tags=["Security"])
async def unfreeze_account(account_id: str, request: Request, session: Session = Depends(get_session)):
    """Restore an account to active status after an investigation is cleared."""
    if not session.get(AccountProfile, account_id):
        raise HTTPException(status_code=404, detail="Account profile not found")
    _set_account_status(session, account_id, AccountStatus.ACTIVE)
    core = await _core_restriction(account_id, "Investigation cleared", lift=True)
    audit_logger.log(AuditAction.UNFREEZE_ACCOUNT, actor_id=current_actor(request, None),
                     actor_ip=request.client.host if request.client else None,
                     resource_type="account", resource_id=account_id, details={"core_banking": core})
    return {"status": "success", "account_id": account_id, "state": "ACTIVE", "core_banking": core}


# ─────────────────────────────── Scoring ───────────────────────────────

SCORING_RATE_LIMIT = os.getenv("SCORING_RATE_LIMIT", "100/minute")


_TAG_RE = re.compile(r"<[^>]*>")


def _sanitize(value: Optional[str]) -> Optional[str]:
    """Strip markup from free-text identifiers. Output encoding is the UI's job."""
    return _TAG_RE.sub("", value).strip() if value else value


class ScoreResponse(BaseModel):
    """Assessment plus explainability and workflow context."""
    id: Optional[int] = None
    transaction_id: str
    risk_score: float
    risk_level: RiskLevel
    recommended_action: Action
    flags: str
    analysis: str
    created_at: Optional[str] = None
    ml_score: Optional[float] = None
    reason_codes: List[Dict[str, Any]] = []
    investigation_id: Optional[int] = None
    shadow: Optional[Dict[str, Any]] = None
    # Scam warning for the bank's app to show before releasing the payment
    customer_warning: Optional[Dict[str, Any]] = None
    # CBN instant-payment controls the payment breaches (device cap, opt-out, limits); refuse when non-empty
    policy_blocks: List[Dict[str, Any]] = []


def _audit_sampled(transaction_id: str, rate: float) -> bool:
    """Deterministic per transaction, so a retried request makes the same choice."""
    if rate <= 0:
        return False
    import hashlib

    bucket = int(hashlib.sha256(transaction_id.encode()).hexdigest()[:8], 16) / 0xFFFFFFFF
    return bucket < rate


def _open_investigation(session: Session, txn: Transaction, assessment: Dict[str, Any],
                        reasons: List[Dict[str, Any]], rules: Dict[str, Any],
                        audit_sample: bool = False) -> InvestigationReport:
    """Create (or return) the queue item for a transaction, with its response SLA."""
    from sqlmodel import select

    existing = session.exec(
        select(InvestigationReport).where(InvestigationReport.transaction_id == txn.transaction_id)
    ).first()
    if existing:
        return existing
    now = datetime.now(timezone.utc)
    if audit_sample:
        narrative = (f"Random quality-control sample (score {assessment['risk_score']:.0f}). The rules did not flag "
                     "this payment. Confirm whether it was genuine so detection can learn what the rules miss.")
        due = now + timedelta(days=7)
    else:
        narrative = investigator.rule_based_narrative(
            txn.transaction_id, assessment["risk_score"], [r["code"] for r in reasons if r["points"] > 0])
        due = now + timedelta(minutes=int(rules["investigation_sla_minutes"]))
    report = InvestigationReport(
        transaction_id=txn.transaction_id,
        narrative=narrative,
        liability_assignment="AUDIT_SAMPLE" if audit_sample else "PENDING_ANALYST_REVIEW",
        status="OPEN",
        created_at=now.isoformat(),
        sla_due_at=due.isoformat(),
    )
    session.add(report)
    session.commit()
    session.refresh(report)
    report_id = report.id
    session.expunge(report)
    report.id = report_id
    return report


@app.post("/v1/score", response_model=ScoreResponse, dependencies=[Depends(get_api_key)], tags=["Scoring"])
@limiter.limit(SCORING_RATE_LIMIT)
async def score_transaction(request: Request, payload: TransactionIn, session: Session = Depends(get_session)):
    """Score a transaction in real time.

    Returns the decision with reason codes (each signal's contribution), opens an
    investigation with an SLA when the score crosses ``auto_alert_score``, and
    evaluates the shadow rule set if one is running.
    """
    txn = Transaction(**payload.model_dump())
    for field in ("sender_id", "receiver_id", "location", "description"):
        setattr(txn, field, _sanitize(getattr(txn, field)))
    if not txn.sender_id or not txn.receiver_id:
        raise HTTPException(status_code=422, detail="sender_id and receiver_id must contain visible characters")

    def _decide_and_store():
        """All database work for one score. Runs in a worker thread so the event loop keeps serving
        other requests while this one waits on PostgreSQL."""
        rules = rules_provider.get(session)
        overrides = get_shadow_overrides(session)
        shadow_rules = {**rules, **overrides} if overrides else None

        if session.get(Transaction, txn.transaction_id):
            raise HTTPException(status_code=409, detail=f"Transaction '{txn.transaction_id}' has already been scored")

        # Decide on history *before* this transaction is written.
        decision = decision_engine.decide(session, txn, rules, shadow_rules)

        # Snapshot before commit: committing expires ORM attributes (and refresh costs a round trip).
        txn_data = txn.model_dump()
        txn_id, sender_id, receiver_id, txn_amount = txn.transaction_id, txn.sender_id, txn.receiver_id, txn.amount

        flags = decision.flags
        assessment = RiskAssessment(
            transaction_id=txn.transaction_id,
            risk_score=decision.score,
            risk_level=decision.level,
            recommended_action=decision.action,
            flags=",".join(flags + [f"POLICY:{b['code']}" for b in decision.policy_blocks]),
            analysis=scorer.analyze_behavior(txn, decision.score, flags),
            reasons=json.dumps(decision.reasons),
            ml_score=decision.ml_score,
            shadow_score=decision.shadow["score"] if decision.shadow else None,
            shadow_level=decision.shadow["level"] if decision.shadow else None,
            customer_warning=decision.customer_warning["code"] if decision.customer_warning else None,
        )
        # The transaction and its assessment are written in one database transaction. The
        # transaction row is flushed first so the assessment's foreign key is satisfied.
        session.add(txn)
        try:
            session.flush()
            session.add(assessment)
            session.flush()
        except IntegrityError:
            session.rollback()
            raise HTTPException(status_code=409, detail=f"Transaction '{txn_id}' has already been scored")
        # Snapshot now (the id is assigned by the flush): later commits expire ORM attributes.
        assessment_data = assessment.model_dump()
        session.commit()

        if decision.action == Action.FREEZE and rules["auto_freeze_enabled"] and "ACCOUNT_LOCKED" not in flags:
            _set_account_status(session, txn.sender_id, AccountStatus.FROZEN)
            froze.append(txn_id)
            audit_logger.log(AuditAction.FREEZE_ACCOUNT, actor_id="risk-engine", resource_type="account",
                             resource_id=txn.sender_id, details={"transaction_id": txn.transaction_id, "score": decision.score})

        investigation_id = None
        if decision.score >= rules["auto_alert_score"]:
            investigation_id = _open_investigation(session, txn, assessment_data, decision.reasons, rules).id
        elif _audit_sampled(txn_id, float(rules.get("audit_sample_rate", 0) or 0)):
            # Random quality-control sample: labels for payments the rules did NOT flag, so models and
            # calibration see the fraud the rules miss, not only the rules' own alerts.
            investigation_id = _open_investigation(session, txn, assessment_data, decision.reasons, rules,
                                                   audit_sample=True).id

        metrics_service.record_transaction(decision.score, decision.action.value)
        return decision, rules, txn_data, assessment_data, investigation_id

    froze: List[str] = []
    decision, rules, txn_data, assessment_data, investigation_id = await run_in_threadpool(_decide_and_store)
    txn_id, sender_id, receiver_id, txn_amount = (txn_data["transaction_id"], txn_data["sender_id"],
                                                  txn_data["receiver_id"], txn_data["amount"])
    if froze:
        asyncio.create_task(_core_restriction(sender_id, f"SentinelNG auto-freeze on {txn_id}", lift=False))

    event = {
        **{k: v for k, v in assessment_data.items() if k not in ("reasons", "warning_response")},
        "reason_codes": decision.reasons[:5],
        "sender_id": sender_id,
        "receiver_id": receiver_id,
        "amount": txn_amount,
        "currency": txn_data["currency"],
        "channel": txn_data["channel"],
        "location": txn_data["location"],
        "investigation_id": investigation_id,
    }
    if decision.score > rules["alert_publish_score"]:
        await broker.publish_event("sentinel.risk.alert", event)
    await notifier.broadcast_to_account(DASHBOARD_CHANNEL, {"type": "TRANSACTION_SCORED", **event})

    # Regulatory kill-switch: auto-report critical cases to NIBSS.
    if decision.score >= 90:
        logger.warning("CRITICAL RISK (%s) - auto-reporting %s to NIBSS", decision.score, txn_id)
        try:
            await fraud_db.report_suspicious_activity(
                transaction_id=txn_id,
                amount=txn_amount,
                parties={"sender": sender_id, "receiver": receiver_id},
                suspicion_reason=f"Automated SentinelNG Critical Alert: {assessment_data['analysis']}",
            )
        except Exception as exc:  # A reporting outage must not fail the scoring call
            logger.error("NIBSS auto-report failed for %s: %s", txn_id, exc)

    return ScoreResponse(
        **{k: v for k, v in assessment_data.items()
           if k not in ("reasons", "shadow_score", "shadow_level", "customer_warning", "warning_response")},
        reason_codes=decision.reasons,
        investigation_id=investigation_id,
        shadow=decision.shadow,
        customer_warning=decision.customer_warning,
        policy_blocks=decision.policy_blocks,
    )


@app.get("/v1/investigate/{txn_id}", response_model=InvestigationReport, dependencies=[Depends(get_api_key)],
         tags=["Investigation"])
async def investigate_transaction(
    txn_id: str,
    score: Optional[float] = Query(None, ge=0, le=100),
    flags: Optional[str] = None,
    session: Session = Depends(get_session),
):
    """Generate (or refresh) the AI investigation narrative for a transaction.

    Uses the stored assessment when score/flags are omitted. If the transaction
    already has a queue item, its narrative is updated instead of creating a duplicate.
    """
    from sqlmodel import select

    stored = session.exec(
        select(RiskAssessment).where(RiskAssessment.transaction_id == txn_id).order_by(RiskAssessment.id.desc())
    ).first()
    if score is None:
        score = stored.risk_score if stored else 0.0
    if flags is None:
        flags = stored.flags if stored else ""
    flag_list = [f for f in flags.split(",") if f]

    narrative = await investigator.generate_narrative(txn_id, score, flag_list)

    if not session.get(Transaction, txn_id):
        # Unknown transaction: return the narrative without persisting (FK integrity).
        return InvestigationReport(transaction_id=txn_id, narrative=narrative,
                                   liability_assignment="DETERMINED_BY_AI", status="COMPLETED")

    report = session.exec(select(InvestigationReport).where(InvestigationReport.transaction_id == txn_id)).first()
    if report:
        report.narrative = narrative
        if report.liability_assignment == "PENDING_ANALYST_REVIEW":
            report.liability_assignment = "DETERMINED_BY_AI"
    else:
        now = datetime.now(timezone.utc)
        rules = rules_provider.get(session)
        report = InvestigationReport(
            transaction_id=txn_id, narrative=narrative, liability_assignment="DETERMINED_BY_AI", status="COMPLETED",
            created_at=now.isoformat(),
            sla_due_at=(now + timedelta(minutes=int(rules["investigation_sla_minutes"]))).isoformat(),
        )
    session.add(report)
    session.commit()
    session.refresh(report)
    await broker.publish_event("sentinel.investigation.completed", report.model_dump())
    await notifier.broadcast_to_account(
        DASHBOARD_CHANNEL, {"type": "INVESTIGATION_COMPLETED", "transaction_id": txn_id, "investigation_id": report.id}
    )
    return report


@app.get("/v1/mesh-query/{receiver_id}", response_model=MeshQueryResponse, dependencies=[Depends(get_api_key)],
         tags=["Federation"])
async def query_federated_mesh(receiver_id: str):
    res = federation.query_mesh(receiver_id)
    return MeshQueryResponse(receiver_id=receiver_id, **res)


@app.get("/v1/insider-score/{staff_id}", response_model=StaffRiskReport, dependencies=[Depends(get_api_key)],
         tags=["Security"])
async def get_staff_risk(staff_id: str, branch_id: str = "HQ", access_time: Optional[int] = Query(None, ge=0, le=23)):
    res = insider.score_staff(staff_id, branch_id=branch_id, access_time=access_time)
    return StaffRiskReport(**res)


@app.get("/v1/authorize/{user_id}", response_model=AuthResponse, dependencies=[Depends(get_api_key)],
         tags=["Security"])
async def authorize_user(user_id: str):
    res = auth.authorize(user_id)
    return AuthResponse(user_id=user_id, **res)


# ─────────────────────────────── Identity ───────────────────────────────

@app.post("/v1/identity/onboard", response_model=OnboardingResponse, dependencies=[Depends(get_api_key)],
          tags=["Identity"])
async def onboard_identity(reg: RegistrationRequest):
    """Score a new registration attempt for synthetic identity risk."""
    score, flags = await identity_scorer.score_onboarding(
        bvn=reg.bvn,
        email=reg.email,
        phone=reg.phone,
        device_id=reg.device_id,
        ip_address=reg.ip_address,
    )
    return OnboardingResponse(
        score=score,
        flags=flags,
        recommendation=identity_scorer.get_recommendation(score),
        bvn_verified=True,  # The scoring call only returns when BVN lookup succeeded
    )


@app.post("/v1/identity/liveness/challenge", response_model=LivenessChallenge, dependencies=[Depends(get_api_key)],
          tags=["Identity"])
async def create_liveness_challenge(account_id: str):
    """Generate a cryptographic liveness challenge for the mobile app."""
    return liveness_service.create_challenge(account_id)


@app.post("/v1/identity/liveness/verify", dependencies=[Depends(get_api_key)], tags=["Identity"])
async def verify_liveness(challenge_id: str, payload: str, signature: str):
    """Verify the hardware-backed liveness attestation."""
    success, message = liveness_service.verify_attestation(challenge_id, payload, signature)
    if not success:
        raise HTTPException(status_code=403, detail=message)
    return {"status": "success", "message": message}


@app.post("/v1/identity/video/analyze", dependencies=[Depends(get_api_key)], tags=["Identity"])
async def analyze_video_onboarding(session_id: str, video_metadata: Dict[str, Any]):
    """Deepfake video detection for onboarding."""
    return video_detector.analyze_video_stream(session_id, video_metadata)


# ─────────────────────────────── Channel scorers ───────────────────────────────

@app.post("/v1/ussd/verify", dependencies=[Depends(get_api_key)], tags=["Channels"])
async def verify_ussd(session_data: Dict[str, Any]):
    """Real-time fraud analysis of a USSD session (*737# etc.)."""
    return ussd_adapter.verify_ussd_session(session_data)


@app.post("/v1/voice/analyze", dependencies=[Depends(get_api_key)], tags=["Channels"])
async def analyze_voice(account_id: str, audio_metadata: Dict[str, Any]):
    """Vishing and deepfake voice detection for phone banking."""
    return voice_scorer.analyze_voice_sample(account_id, audio_metadata)


@app.post("/v1/cross-border/score", dependencies=[Depends(get_api_key)], tags=["Channels"])
async def score_cross_border(wire_data: Dict[str, Any]):
    """ISO-20022/SWIFT wire transfer risk scoring."""
    return cross_border_adapter.score_wire_transfer(wire_data)


@app.post("/v1/crypto/verify", dependencies=[Depends(get_api_key)], tags=["Channels"])
async def verify_crypto(crypto_data: Dict[str, Any]):
    """VASP and wallet risk scoring."""
    return crypto_scorer.score_crypto_request(crypto_data)


@app.post("/v1/auth/session-check", dependencies=[Depends(get_api_key)], tags=["Security"])
async def check_ato_risk(account_id: str, session_info: Dict[str, Any], session: Session = Depends(get_session)):
    """Analyze a login session for account-takeover markers."""
    profile = session.get(AccountProfile, account_id)
    historical = {
        "last_known_device_id": profile.last_known_device_id if profile else None,
        "last_known_ip": profile.last_known_ip if profile else None,
    }
    return ato_scorer.analyze_ato_risk(account_id, session_info, historical)


@app.post("/v1/admin/merchant/verify", dependencies=[Depends(get_api_key)], tags=["Admin"])
async def verify_merchant(merchant_id: str, terminal_data: Dict[str, Any]):
    """Merchant risk and bust-out scoring."""
    return merchant_risk_scorer.calculate_merchant_score(merchant_id, terminal_data)


@app.post("/v1/admin/investigation/{investigation_id}/sar", dependencies=[Depends(get_api_key)], tags=["Admin"])
async def generate_sar(investigation_id: str, case_data: Dict[str, Any]):
    """Generate regulatory SAR XML for filing."""
    return {"status": "SUCCESS", "xml": sar_generator.generate_sar_xml(investigation_id, case_data)}


@app.post("/v1/admin/chaos/inject", dependencies=[Depends(get_api_key)], tags=["Admin"])
async def inject_chaos(failure_type: str):
    """Simulate infrastructure failure for resilience testing (disabled in production)."""
    if os.getenv("ENV") == "production" and os.getenv("ALLOW_CHAOS", "false").lower() != "true":
        raise HTTPException(status_code=403, detail="Chaos injection is disabled in production")
    chaos_defender.simulate_failure(failure_type)
    return {"status": "CHAOS_INJECTED", "failure": failure_type}


@app.post("/v1/admin/chaos/clear", dependencies=[Depends(get_api_key)], tags=["Admin"])
async def clear_chaos():
    chaos_defender.clear_failures()
    return {"status": "ALL_CLEAR"}


# ─────────────────────────────── NIBSS ───────────────────────────────

@app.post("/v1/nibss/bvn/verify", response_model=BVNVerificationResult, dependencies=[Depends(get_api_key)],
          tags=["NIBSS"])
async def verify_bvn(bvn: str, fingerprint: Optional[str] = None, face: Optional[str] = None,
                     phone: Optional[str] = None):
    """Verify BVN with NIBSS and optional biometrics."""
    return await bvn_verifier.verify(bvn, fingerprint, face, phone)


@app.get("/v1/nibss/bvn/{bvn}", dependencies=[Depends(get_api_key)], tags=["NIBSS"])
async def get_bvn_details(bvn: str):
    details = await bvn_verifier.get_details(bvn)
    if not details:
        raise HTTPException(status_code=404, detail="BVN not found")
    return details


@app.post("/v1/nibss/fraud/lookup", response_model=FraudCheckResult, dependencies=[Depends(get_api_key)],
          tags=["NIBSS"])
async def check_fraud_database(account: str, include_history: bool = False):
    return await fraud_db.lookup(account, include_history)


@app.post("/v1/nibss/report", dependencies=[Depends(get_api_key)], tags=["NIBSS"])
async def report_to_nibss(transaction_id: str, amount: float, sender_id: str, receiver_id: str, reason: str):
    success = await fraud_db.report_suspicious_activity(
        transaction_id=transaction_id,
        amount=amount,
        parties={"sender": sender_id, "receiver": receiver_id},
        suspicion_reason=reason,
    )
    return {"reported": success}


@app.get("/v1/nibss/nip/name-inquiry/{account_number}", dependencies=[Depends(get_api_key)], tags=["NIBSS"])
async def nip_name_inquiry(account_number: str, bank_code: Optional[str] = None):
    return await nip_adapter.query_account(account_number, bank_code)


@app.get("/v1/nibss/nip/status/{rrn}", dependencies=[Depends(get_api_key)], tags=["NIBSS"])
async def nip_transaction_status(rrn: str):
    return await nip_adapter.get_transaction_status(rrn)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host=os.getenv("HOST", "0.0.0.0"),
        port=int(os.getenv("PORT", "8000")),
        proxy_headers=True,
        forwarded_allow_ips=os.getenv("FORWARDED_ALLOW_IPS", "*"),
    )
