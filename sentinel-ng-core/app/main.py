import asyncio
from starlette.concurrency import run_in_threadpool
import json
import logging
import os
import time
import uuid
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import re
from dotenv import load_dotenv
from fastapi import (Depends, FastAPI, File, Form, HTTPException, Query, Request, Response, UploadFile, WebSocket,
                     WebSocketDisconnect)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from prometheus_fastapi_instrumentator import Instrumentator
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select

# Load environment variables before importing modules that read them at import time.
load_dotenv()

from app.models import (  # noqa: E402
    AccountProfile,
    AccountStatus,
    Action,
    InvestigationReport,
    MeshQueryResponse,
    OnboardingResponse,
    RegistrationRequest,
    RiskAssessment,
    RiskLevel,
    Transaction,
    TransactionIn,
)

from .admin import router as admin_router  # noqa: E402
from .api_key_routes import router as api_key_router  # noqa: E402
from .audit import AuditAction, audit_logger  # noqa: E402
from .audit_routes import router as audit_router  # noqa: E402
from .broker import SentinelBroker  # noqa: E402
from .case_routes import router as cases_router  # noqa: E402
from . import access_risk, insider_risk  # noqa: E402
from .claims import router as claims_router  # noqa: E402
from .cross_border_adapter import cross_border_adapter  # noqa: E402
from .crypto_monitor import crypto_scorer  # noqa: E402
from .database import check_db, engine, get_session, init_db  # noqa: E402
from .deepfake_video_detector import video_detector  # noqa: E402
from .identity_scorer import identity_scorer  # noqa: E402
from . import onboarding_intel  # noqa: E402,F401  (registers its table)
from .investigator import SentinelFederation, SentinelInvestigator  # noqa: E402
from .ip_allowlist import ip_allowlist_middleware  # noqa: E402
from .liveness_service import LivenessChallenge, liveness_service  # noqa: E402
from .merchant_risk_scorer import merchant_risk_scorer  # noqa: E402
from .metrics import metrics_service  # noqa: E402
from .metrics_routes import router as metrics_router  # noqa: E402
from .nibss_adapter import BVNVerificationResult, FraudCheckResult, bvn_verifier, fraud_db, nip_adapter  # noqa: E402
from .decisioning import decision_engine  # noqa: E402
from .rules_engine import get_shadow_overrides, rules_provider  # noqa: E402
from .scorers import Scorer  # noqa: E402
from .insights import router as insights_router  # noqa: E402
from .lists_routes import router as lists_router  # noqa: E402
from .intel_routes import (  # noqa: E402
    channel_router, compliance_router, consortium_router, integrations_router, session_router,
)
from .model_routes import router as model_router  # noqa: E402
from .config import APP_VERSION, ConfigurationError, assert_production_startup  # noqa: E402
# Register every table with the metadata before init_db() runs create_all.
from . import compliance, consortium, model_registry, payment_controls, session_intel, strategic_intelligence  # noqa: E402,F401
from . import geo_intelligence, merchant_analytics  # noqa: E402,F401  (tables used by the base rules)
from . import shadow_replay  # noqa: E402,F401
from . import customer_profiles, funds_tracer, fx, sanctions, webhooks  # noqa: E402,F401  (filing profiles, recovery holds, rates, sanctions lists, webhooks)
from .oauth2 import oauth2_service  # noqa: E402
from .graph_store import graph_store as _graph_store  # noqa: E402
from .payment_hold import payment_hold_service as _payment_hold_service  # noqa: E402
from .entity_resolution import entity_resolution as _entity_resolution  # noqa: E402
from .behavioral_biometrics import BehaviorProfile as _BehaviorProfile  # noqa: E402,F401
from .bulk_scoring import BulkJob as _BulkJob  # noqa: E402,F401
from .platform_routes import router as platform_router, admin_router as platform_admin_router  # noqa: E402
from .jurisdiction_routes import router as jurisdiction_router  # noqa: E402
from .jurisdictions import get_jurisdiction  # noqa: E402
from . import tenancy  # noqa: E402

tenancy.install()
from .security import (  # noqa: E402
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
from .tenancy import by_account, current_tenant  # noqa: E402

SERVICE_SOURCE = "sentinel-ng-core"

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
logger = logging.getLogger("sentinel.api")


class _RedactCredentials(logging.Filter):
    """Access logs record the request path with its query string; a WebSocket client authenticating with
    ?key= or ?token= would otherwise write its credential into the logs."""

    _pattern = re.compile(r"([?&](?:key|token|api_key|access_token)=)[^&\s]+", re.IGNORECASE)

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple):
            record.args = tuple(self._pattern.sub(r"\1[redacted]", a) if isinstance(a, str) else a
                                for a in record.args)
        elif isinstance(record.msg, str):
            record.msg = self._pattern.sub(r"\1[redacted]", record.msg)
        return True


logging.getLogger("uvicorn.access").addFilter(_RedactCredentials())

# Components
scorer = Scorer()
investigator = SentinelInvestigator()
federation = SentinelFederation()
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
    # Fail before serving traffic when production configuration is unsafe.
    try:
        assert_production_startup()
    except ConfigurationError as exc:
        logger.critical("Production configuration rejected: %s", exc)
        raise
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

    try:
        from .bulk_scoring import bulk_scoring_service

        if (n := bulk_scoring_service.fail_interrupted_jobs()):
            logger.warning("Marked %d bulk job(s) interrupted by the restart as FAILED", n)
    except Exception as exc:
        logger.warning("Bulk job recovery skipped: %s", exc)


    background = [
        asyncio.create_task(broker.start_background_connector()),
        asyncio.create_task(_subscribe_when_connected()),
        # Settlement holds that nobody reviewed in time are released or refused per policy.
        asyncio.create_task(_payment_hold_service.run_sweeper_forever()),
    ]
    if os.getenv("SLA_MONITOR_ENABLED", "true").lower() == "true":
        from . import sla

        background.append(asyncio.create_task(sla.run_loop(int(os.getenv("SLA_MONITOR_SECONDS", "60")))))
    from .webhooks import webhook_service

    background.append(asyncio.create_task(webhook_service.run_retry_loop()))
    from .kafka_adapter import kafka_adapter

    if kafka_adapter.enabled:
        # Durable event stream (audit replay, analytics, model training); scoring never waits on it.
        background.append(asyncio.create_task(kafka_adapter.run_connector()))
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
    if kafka_adapter.enabled:
        await kafka_adapter.disconnect()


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
    # Interactive docs are a reconnaissance aid; production serves only the API.
    docs_url=None if os.getenv("ENV", "development").lower() == "production" else "/docs",
    redoc_url=None if os.getenv("ENV", "development").lower() == "production" else "/redoc",
    lifespan=lifespan,
)

# Optional IP allow/deny list (IP_ALLOWLIST / IP_DENYLIST env vars)
app.middleware("http")(ip_allowlist_middleware)


from sqlalchemy.exc import DataError  # noqa: E402


@app.exception_handler(OverflowError)
async def number_out_of_range_handler(request: Request, exc: OverflowError):
    """An ID or offset too large for the database's integer type is the caller's error, not a server fault."""
    return JSONResponse(status_code=422, content={"detail": "A number in the request is out of range"})


def _out_of_range(exc: Exception) -> bool:
    """PostgreSQL's 'integer out of range' / 'value out of range' (SQLSTATE 22003) for a bound parameter."""
    orig = getattr(exc, "orig", None)
    return getattr(orig, "pgcode", None) == "22003" or "out of range" in str(orig or "").lower()


@app.exception_handler(ValueError)
async def nul_character_handler(request: Request, exc: ValueError):
    """PostgreSQL cannot store NUL (0x00) in text; psycopg2 refuses it. That is the caller's input, not a fault."""
    if "NUL (0x00)" in str(exc):
        return JSONResponse(status_code=422, content={"detail": "Text fields must not contain NUL (0x00) characters"})
    raise exc


@app.exception_handler(DataError)
async def database_value_handler(request: Request, exc: DataError):
    if _out_of_range(exc):
        return JSONResponse(status_code=422, content={"detail": "A number in the request is out of range"})
    return await global_exception_handler(request, exc)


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
from .ops_metrics import register as _register_ops_metrics  # noqa: E402

_register_ops_metrics()

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

allowed_origins = [o.strip() for o in os.getenv("CORS_ALLOWED_ORIGINS", "http://localhost:7400").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "X-Sentinel-Key", "X-Request-ID", "Authorization", "X-Bank-Code"],
    allow_credentials=False,
    expose_headers=["X-Request-ID"],
)


async def get_api_key(api_key: str = Depends(verify_api_key)):
    return api_key


# ─────────────────────────────── Health ───────────────────────────────

@app.get("/", tags=["Health"])
def root():
    return {"status": "online", "system": "SentinelNG Core", "version": APP_VERSION}


@app.get("/health", tags=["Health"])
def health():
    return {"status": "ok"}


@app.get("/v1/ready", tags=["Health"])
def readiness_check():
    """Ready when the database answers. NATS and Redis are reported: events wait in the outbox and
    shared counters fall back to in-process ones, so their outage degrades rather than stops scoring."""
    checks = {"database": check_db(), "nats": broker.is_connected(), "redis": False}
    try:
        from .redis_cache import cache

        checks["redis"] = bool(cache.use_redis and cache.redis_client.ping())
    except Exception:
        pass
    body = {"checks": checks, "outbox_backlog": broker.outbox_backlog()}
    from .high_risk_jurisdictions import status as fatf_status

    fatf = fatf_status()
    if fatf["stale"]:
        body["warnings"] = [f"FATF lists dated {fatf['as_of']} have missed a plenary: "
                            "update them (PUT /v1/admin/jurisdictions/fatf)"]
    if not checks["database"]:
        return JSONResponse(status_code=503, content={"status": "not_ready", **body})
    return {"status": "ready" if all(checks.values()) else "degraded", **body}


@app.get("/v1/health", tags=["Health"])
def health_check():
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
from .pilot import router as pilot_router  # noqa: E402

app.include_router(pilot_router)
from .warning_lab import router as warning_lab_router  # noqa: E402

app.include_router(warning_lab_router)
from .recall import admin_router as recall_admin_router, peer_router as recall_peer_router  # noqa: E402

app.include_router(recall_peer_router)
app.include_router(recall_admin_router)
app.include_router(insights_router)
from .threeds_rba import router as threeds_router  # noqa: E402
app.include_router(threeds_router)
from .federation_psi import check_router as federation_check_router, router as federation_psi_router  # noqa: E402
app.include_router(federation_psi_router)      # peer-to-peer: authenticated by peer signatures, not API keys
app.include_router(federation_check_router)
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
app.include_router(platform_router)
app.include_router(platform_admin_router)
# Jurisdiction-neutral rails (identity, fraud intelligence, name inquiry, regulatory export)
app.include_router(jurisdiction_router)
from .global_routes import router as global_router  # noqa: E402
app.include_router(global_router)


@app.get("/v1/auth/config", tags=["Auth"])
def auth_config():
    """Public sign-in configuration for the console (SSO on/off and the IdP endpoints)."""
    return {"sso": oidc.public_config(), "api_keys": True}


@app.get("/v1/auth/whoami", dependencies=[Depends(get_api_key)], tags=["Auth"])
def whoami(request: Request):
    """The authenticated principal and its effective permissions."""
    principal = getattr(request.state, "principal", {}) or {}
    return {"name": principal.get("name"), "kind": principal.get("kind"), "scopes": principal.get("scopes", []),
            "tenant_id": principal.get("tenant_id"), "email": principal.get("email")}


# ─────────────────────────────── WebSockets ───────────────────────────────

SOCKET_PROTOCOL = "sentinel.v1"


def _socket_credentials(websocket: WebSocket, key: Optional[str], token: Optional[str]):
    """Browsers cannot set headers on a WebSocket, so the console offers its credential as a subprotocol:
    ["sentinel.v1", "key.<base64url key>"] (or "token.<...>"). Unlike ?key=, that is not in the URL, so it is
    not written to access logs. ?key= and X-Sentinel-Key still work for other clients."""
    import base64

    offered = list(websocket.scope.get("subprotocols") or [])
    for item in offered:
        kind, _, value = item.partition(".")
        if kind in ("key", "token") and value:
            try:
                decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)).decode()
            except Exception:
                continue
            if kind == "key":
                key = decoded
            else:
                token = decoded
    return key or websocket.headers.get("x-sentinel-key"), token, (SOCKET_PROTOCOL if SOCKET_PROTOCOL in offered else None)


async def _authorize_socket(websocket: WebSocket, key: Optional[str], token: Optional[str] = None):
    """The principal, or None after closing the socket."""
    supplied, token, _ = _socket_credentials(websocket, key, token)
    principal = authenticate(supplied, token)
    if principal and (has_scope(principal, "read") or has_scope(principal, "score")):
        return principal
    await websocket.close(code=4401, reason="Unauthorized")
    return None


async def _hold_socket(channel: str, websocket: WebSocket, principal: Dict[str, Any]) -> None:
    _, _, subprotocol = _socket_credentials(websocket, None, None)
    await notifier.connect(channel, websocket, tenant=principal.get("tenant_id"), subprotocol=subprotocol)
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
    """Real-time alerts for one account (mobile app / customer channel). Auth: the sentinel.v1 subprotocol with
    key.<base64url> / token.<base64url>, X-Sentinel-Key, or ?key= / ?token= (logged by proxies: avoid)."""
    principal = await _authorize_socket(websocket, key, token)
    if principal:
        await _hold_socket(account_id, websocket, principal)


@app.websocket("/ws/dashboard")
async def dashboard_socket(websocket: WebSocket, key: Optional[str] = None, token: Optional[str] = None):
    """Live risk feed for the analyst console (each bank sees its own payments; platform credentials see all)."""
    principal = await _authorize_socket(websocket, key, token)
    if principal:
        await _hold_socket(DASHBOARD_CHANNEL, websocket, principal)


# ─────────────────────────────── Accounts ───────────────────────────────

# Inbound signals that make a receiving account look like a mule (inbound_restrict_enabled acts on these)
MULE_SIGNALS = {"NEW_ACCOUNT_COLLECTING", "RISKY_OPENING_RECEIVING", "RAPID_PASS_THROUGH", "CONSORTIUM_REPORTED",
                "INBOUND_FAN_IN"}


def _set_account_status(session: Session, account_id: str, status: AccountStatus) -> AccountProfile:
    profile = by_account(session, AccountProfile, account_id)
    if not profile:
        profile = AccountProfile(account_id=account_id, status=status)
    else:
        profile.status = status
    session.add(profile)
    session.commit()
    session.refresh(profile)
    return profile


async def _core_restriction(account_id: str, reason: str, lift: bool) -> Dict[str, Any]:
    """Mirror a freeze in core banking (a debit restriction, Post-No-Debit in Nigeria). A core outage never blocks the SentinelNG freeze."""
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
        DASHBOARD_CHANNEL, {"type": "ACCOUNT_FROZEN", "account_id": account_id, "reason": reason,
                            "tenant_id": current_tenant()}
    )
    return {"status": "success", "account_id": account_id, "state": "FROZEN", "reason": reason, "core_banking": core}


@app.post("/v1/account/{account_id}/unfreeze", dependencies=[Depends(get_api_key)], tags=["Security"])
async def unfreeze_account(account_id: str, request: Request, session: Session = Depends(get_session)):
    """Restore an account to active status after an investigation is cleared."""
    if not by_account(session, AccountProfile, account_id):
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
    # Present when the payment must not settle until reviewed: hold_id, expires_at and the
    # expiry policy. The outcome is published on sentinel.hold.decided.
    hold: Optional[Dict[str, Any]] = None
    # The scam or fraud typologies the signals point to, most likely first (app.typologies)
    typologies: List[Dict[str, Any]] = []


def _typologies(reasons) -> List[Dict[str, Any]]:
    try:
        from .typologies import infer

        return infer(reasons, get_jurisdiction().code.upper())
    except Exception as exc:  # explanation only: never fail a decision over it
        logger.warning("Typology inference skipped: %s", exc)
        return []


def _replay(session: Session, stored: Transaction, incoming: Transaction) -> "ScoreResponse":
    """The stored decision for a retried transaction, or 409 if the ID now names a different payment."""
    if (stored.sender_id, stored.receiver_id, float(stored.amount)) != (
            incoming.sender_id, incoming.receiver_id, float(incoming.amount)):
        raise HTTPException(status_code=409, detail=f"Transaction '{incoming.transaction_id}' has already been "
                                                    "scored with different details")
    assessment = session.exec(select(RiskAssessment).where(RiskAssessment.transaction_id == stored.transaction_id)
                              .order_by(RiskAssessment.id)).first()
    if assessment is None:
        raise HTTPException(status_code=409, detail=f"Transaction '{incoming.transaction_id}' has already been "
                                                    "scored but has no stored assessment")
    report = session.exec(select(InvestigationReport)
                          .where(InvestigationReport.transaction_id == stored.transaction_id)).first()
    data = assessment.model_dump()
    try:
        reasons = json.loads(assessment.reasons or "[]")
    except ValueError:
        reasons = []
    return ScoreResponse(
        **{k: v for k, v in data.items()
           if k not in ("reasons", "shadow_score", "shadow_level", "customer_warning", "warning_response", "tenant_id")},
        reason_codes=reasons,
        typologies=_typologies(reasons),
        investigation_id=report.id if report else None,
        customer_warning={"code": assessment.customer_warning} if assessment.customer_warning else None,
        hold=_payment_hold_service.hold_for_transaction(session, stored.transaction_id),
    )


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
async def score_transaction(request: Request, response: Response, payload: TransactionIn,
                            session: Session = Depends(get_session)):
    """Score a transaction in real time.

    Returns the decision with reason codes (each signal's contribution), opens an
    investigation with an SLA when the score crosses ``auto_alert_score``, and
    evaluates the shadow rule set if one is running.

    Retries are safe: the same transaction sent again (same ID, parties and amount) returns the
    original decision with ``Idempotent-Replayed: true``. Reusing an ID for a different payment is 409.
    """
    started = time.perf_counter()
    txn = Transaction(**payload.model_dump())
    for field in ("sender_id", "receiver_id", "location", "description", "sender_name", "receiver_name"):
        setattr(txn, field, _sanitize(getattr(txn, field)))
    if not txn.sender_id or not txn.receiver_id:
        raise HTTPException(status_code=422, detail="sender_id and receiver_id must contain visible characters")
    if request.headers.get("X-Replay-Clock") == "transaction":
        # Benchmarks replaying history measure windows from each payment's own time (app.clock);
        # ignored unless SENTINEL_BENCHMARK_MODE=true outside production.
        from .clock import set_replay_time

        set_replay_time(txn.timestamp)

    def _decide_and_store():
        """All database work for one score. Runs in a worker thread so the event loop keeps serving
        other requests while this one waits on PostgreSQL."""
        rules = rules_provider.get(session)
        overrides = get_shadow_overrides(session)
        shadow_rules = {**rules, **overrides} if overrides else None

        existing = session.get(Transaction, txn.transaction_id)
        if existing:
            return _replay(session, existing, txn)

        # Decide on history *before* this transaction is written.
        from .kyc_screening import ScreeningUnavailableError

        try:
            decision = decision_engine.decide(session, txn, rules, shadow_rules)
        except ScreeningUnavailableError as exc:
            # KYC_FAIL_CLOSED_RUNTIME: refuse rather than wave an unscreened payment through.
            raise HTTPException(status_code=503, detail=f"SCREENING_UNAVAILABLE: {exc}")
        if request.headers.get("X-Sentinel-Edge-Rescore", "").lower() == "true":
            # The Go edge already decided this payment with its rules while the core was unavailable:
            # this decision comes after the fact, so holds and warnings can no longer stop the payment.
            decision.reasons.append({"code": "DECIDED_AT_EDGE_FIRST", "points": 0.0, "related": [],
                                     "description": "Decided by the edge's rules while the core was unavailable; "
                                                    "scored here afterwards"})
            decision.flags = [*decision.flags, "DECIDED_AT_EDGE_FIRST"]

        # Snapshot before commit: committing expires ORM attributes (and refresh costs a round trip).
        txn_data = txn.model_dump()
        txn_id = txn.transaction_id

        flags = decision.flags
        from .clock import now_iso

        txn.scored_at = now_iso()
        assessment = RiskAssessment(
            latency_ms=round((time.perf_counter() - started) * 1000, 2),
            created_at=txn.scored_at,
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
            warning_variant=(decision.customer_warning or {}).get("variant"),
        )
        # The transaction and its assessment are written in one database transaction. The
        # transaction row is flushed first so the assessment's foreign key is satisfied.
        session.add(txn)
        try:
            session.flush()
            session.add(assessment)
            hold = None
            if _payment_hold_service.should_hold_decision(decision.action):
                # Committed with the decision: the bank holds the funds until it is decided or expires.
                hold = _payment_hold_service.add_hold(session, txn, decision.score,
                                                      reason=",".join(r["code"] for r in decision.reasons[:5]))
            session.flush()
            # Preserve structured detector evidence independently of the mutable
            # assessment summary. These rows commit atomically with the decision.
            from .strategic_intelligence import StrategicEvidenceRecord
            evidence_rows = []
            for reason_index, reason in enumerate(decision.reasons):
                evidence = reason.get("evidence")
                if not isinstance(evidence, dict) or not evidence:
                    continue
                evidence_rows.append(StrategicEvidenceRecord(
                    assessment_id=assessment.id,
                    transaction_id=txn_id,
                    reason_index=reason_index,
                    reason_code=str(reason.get("code") or "UNKNOWN")[:64],
                    points=float(reason.get("points") or 0.0),
                    detector_version=str(evidence.get("detector") or "unknown")[:64],
                    evidence_json=json.dumps(evidence, sort_keys=True, ensure_ascii=False),
                    recorded_at=txn.scored_at,
                ))
            if evidence_rows:
                session.add_all(evidence_rows)
                session.flush()
            hold_data = _payment_hold_service._to_dict(hold) if hold else None
        except IntegrityError:
            session.rollback()
            raise HTTPException(status_code=409, detail=f"Transaction '{txn_id}' has already been scored")
        # Snapshot now (the id is assigned by the flush): later commits expire ORM attributes.
        assessment_data = assessment.model_dump()
        session.commit()
        # Counted once stored: shadow-rule replays and bulk what-ifs also decide, but are not live payments
        from .ops_metrics import count_decision

        count_decision(getattr(decision.level, "value", str(decision.level)))

        codes = {r["code"] for r in decision.reasons}
        if (rules.get("inbound_restrict_enabled") and txn.direction == "inflow"
                and decision.score >= float(rules.get("inbound_restrict_score", 60))
                and codes & MULE_SIGNALS):
            # Receiving bank: keep the money where it can be returned. Credit arrives, debits are blocked.
            _set_account_status(session, txn.receiver_id, AccountStatus.FROZEN)
            restricted.append(txn.receiver_id)
            audit_logger.log(AuditAction.FREEZE_ACCOUNT, actor_id="risk-engine", resource_type="account",
                             resource_id=txn.receiver_id, details={
                                 "transaction_id": txn.transaction_id, "score": decision.score,
                                 "reason": "inbound mule signals", "signals": sorted(codes & MULE_SIGNALS)})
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
        return decision, rules, txn_data, assessment_data, investigation_id, hold_data

    froze: List[str] = []
    restricted: List[str] = []
    result = await run_in_threadpool(_decide_and_store)
    if isinstance(result, ScoreResponse):  # idempotent replay
        response.headers["Idempotent-Replayed"] = "true"
        return result
    decision, rules, txn_data, assessment_data, investigation_id, hold_data = result
    txn_id, sender_id, receiver_id, txn_amount = (txn_data["transaction_id"], txn_data["sender_id"],
                                                  txn_data["receiver_id"], txn_data["amount"])
    base_amount = txn_data.get("base_amount")
    base_amount = float(txn_amount if base_amount is None else base_amount)
    if froze:
        asyncio.create_task(_core_restriction(sender_id, f"SentinelNG auto-freeze on {txn_id}", lift=False))
    for account in restricted:
        asyncio.create_task(_core_restriction(account, f"SentinelNG: suspected mule receiving {txn_id}", lift=False))

    event = {
        **{k: v for k, v in assessment_data.items() if k not in ("reasons", "warning_response")},
        "reason_codes": decision.reasons[:5],
        "sender_id": sender_id,
        "receiver_id": receiver_id,
        "amount": txn_amount,
        "currency": txn_data["currency"],
        "base_amount": base_amount,
        "base_currency": txn_data.get("base_currency"),
        "channel": txn_data["channel"],
        "location": txn_data["location"],
        "investigation_id": investigation_id,
        "hold": hold_data,
        "tenant_id": current_tenant(),   # the worker investigates in this bank's context
    }
    if decision.score > rules["alert_publish_score"]:
        await broker.publish_event("sentinel.risk.alert", event)
    from .kafka_adapter import kafka_adapter

    await kafka_adapter.publish_scored({"transaction_id": txn_id, **event},
                                       alert=decision.score > rules["alert_publish_score"])
    await notifier.broadcast_to_account(DASHBOARD_CHANNEL, {"type": "TRANSACTION_SCORED", **event})

    # Best-effort enrichment: identifier links (entity clusters) and the persistent graph edge.
    # Never fails scoring, and runs in a worker thread: it is database work, and on the event loop it
    # would stall every other request this worker is handling.
    def _enrich() -> None:
        try:
            observed = Transaction(**txn_data)  # detached copy
            _entity_resolution.link_from_transaction(observed)
            scorer.record_observations(observed)
            edge = dict(sender=sender_id, receiver=receiver_id, amount=base_amount,
                        timestamp=txn_data.get("timestamp") or "", transaction_id=txn_id,
                        channel=txn_data.get("channel") or "")
            _graph_store.persist_edge(**edge)  # graph analytics and the funds tracer read persisted edges
        except Exception as exc:
            logger.warning("Enrichment hooks skipped for %s: %s", txn_id, exc)

    await run_in_threadpool(_enrich)

    # Regulatory kill-switch: critical cases go to the active jurisdiction's fraud-intelligence
    # service (NIBSS for Nigeria, behind NIBSS_ENABLED). A reporting outage must not fail the
    # scoring call - the decision is already committed - so a failed report is audited for follow-up.
    pack = get_jurisdiction()
    intel_enabled = os.getenv("NIBSS_ENABLED", "false").lower() == "true" if pack.code == "ng" else True
    if decision.score >= 90 and pack.fraud_intel is not None and intel_enabled:
        logger.warning("CRITICAL RISK (%s) - auto-reporting %s to %s fraud intelligence", decision.score, txn_id, pack.name)
        try:
            reported = await pack.fraud_intel.report_suspicious_activity(
                transaction_id=txn_id,
                amount=txn_amount,
                parties={"sender": sender_id, "receiver": receiver_id},
                reason=f"Automated SentinelNG Critical Alert: {assessment_data['analysis']}",
            )
        except Exception as exc:
            logger.error("Fraud-intelligence auto-report failed for %s: %s", txn_id, exc)
            reported = False
        if not reported:
            audit_logger.log(AuditAction.REGULATORY_REPORT_FAILED, actor_id="risk-engine", resource_type="transaction",
                             resource_id=txn_id, details={"jurisdiction": pack.code, "score": decision.score})

    return ScoreResponse(
        **{k: v for k, v in assessment_data.items()
           if k not in ("reasons", "shadow_score", "shadow_level", "customer_warning", "warning_response")},
        reason_codes=decision.reasons,
        typologies=_typologies(decision.reasons),
        investigation_id=investigation_id,
        shadow=decision.shadow,
        customer_warning=decision.customer_warning,
        policy_blocks=decision.policy_blocks,
        hold=hold_data,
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

    A stored assessment is the single source of truth: caller-supplied score/flags are ignored
    when one exists, so a caller cannot inflate or soften a case. A known transaction without an
    assessment is 409. Only unknown transactions use the parameters, and those ad-hoc narratives
    are never persisted. An existing queue item has its narrative updated, never duplicated.
    """
    stored = session.exec(
        select(RiskAssessment).where(RiskAssessment.transaction_id == txn_id).order_by(RiskAssessment.id.desc())
    ).first()
    if stored is not None:
        score, flags = stored.risk_score, stored.flags or ""
    else:
        if session.get(Transaction, txn_id) is not None:
            raise HTTPException(status_code=409, detail="TRANSACTION_NOT_SCORED: run POST /v1/score before investigating")
        if score is None and not flags:
            # Nothing stored that this caller may see, and nothing supplied: there is no evidence to describe,
            # so say so rather than write a verdict ("fits the baseline") about a payment we know nothing about
            raise HTTPException(status_code=404, detail="TRANSACTION_NOT_FOUND: no scored payment with this ID is "
                                "visible to this key; pass score and flags for an ad-hoc narrative")
        score, flags = score or 0.0, flags or ""
    flag_list = [f for f in flags.split(",") if f]

    narrative = await investigator.generate_narrative(txn_id, score, flag_list)

    if not session.get(Transaction, txn_id):
        # Unknown transaction: return the narrative without persisting (FK integrity), saying what it rests on.
        narrative = ("No stored record of this payment: this narrative is based only on the score and flags "
                     "supplied with the request. " + narrative)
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
    from .kafka_adapter import kafka_adapter

    await kafka_adapter.publish_investigation(str(report.id or report.transaction_id), report.model_dump())
    await notifier.broadcast_to_account(
        DASHBOARD_CHANNEL, {"type": "INVESTIGATION_COMPLETED", "transaction_id": txn_id, "investigation_id": report.id,
                            "tenant_id": report.tenant_id}
    )
    return report


@app.get("/v1/mesh-query/{receiver_id}", response_model=MeshQueryResponse, dependencies=[Depends(get_api_key)],
         tags=["Federation"])
def query_federated_mesh(receiver_id: str):
    """Consortium alerts other banks shared about this account (InterBankAlert): hits, contributing banks
    and a threat level. Never synthetic: no data answers NO_FEDERATION_DATA."""
    res = federation.query_mesh(receiver_id)
    return MeshQueryResponse(receiver_id=receiver_id, **res)


@app.post("/v1/auth/session-check", dependencies=[Depends(get_api_key)], tags=["Security"])
def check_ato_risk(payload: access_risk.SessionCheckIn, session: Session = Depends(get_session)):
    """Account-takeover risk of a login or session: new device or network for this account, failed-login
    velocity, session SDK signals (remote control, screen sharing, a call), SIM swap and consortium reports.
    Report outcomes with ``event`` (login_failure, login_success, step_up_passed) so the history builds."""
    return access_risk.session_check(session, payload)


@app.post("/v1/authorize", dependencies=[Depends(get_api_key)], tags=["Security"])
def authorize_user(payload: access_risk.AuthorizeIn, session: Session = Depends(get_session)):
    """Risk-based authentication for an action (login, add_beneficiary, change_phone, change_email,
    reset_credentials, enrol_device, high_value_payment): ALLOW, STEP_UP with the methods that are still safe,
    or DENY. SMS OTP is never offered after a SIM swap or during a call, remote control or screen sharing."""
    return access_risk.authorize(session, payload)


@app.post("/v1/staff-activity", dependencies=[Depends(get_api_key)], tags=["Security"])
def ingest_staff_activity(batch: insider_risk.StaffActivityBatch, session: Session = Depends(get_session)):
    """Staff audit events from core banking and back-office systems (lookups, contact changes, overrides,
    exports, logins), up to 5,000 per call."""
    return {"accepted": insider_risk.ingest(session, batch)}


@app.put("/v1/staff/{staff_id}/profile", dependencies=[Depends(get_api_key)], tags=["Security"])
def put_staff_profile(staff_id: str, body: insider_risk.StaffProfileIn, session: Session = Depends(get_session)):
    """Accounts linked to a staff member (their own, relatives') and whether they are on the watch list."""
    profile = insider_risk.upsert_profile(session, staff_id, body)
    return {"staff_id": profile.staff_id, "linked_accounts": len((profile.linked_accounts or "").split(",")) if
            profile.linked_accounts else 0, "watchlisted": profile.watchlisted}


@contextmanager
def _staff_bank(session: Session, staff_id: str, tenant_id: Optional[str]):
    """Run in the staff member's bank. A bank key is already scoped. A platform key (no bank) is scoped to
    the one bank with this staff id, or to ``tenant_id`` when several banks have one: staff ids are unique
    only within a bank, and scoring them together would merge different people."""
    from .tenancy import NO_BANK, NO_BANK_SCOPE, current_tenant, reset_current_tenant, set_current_tenant

    if current_tenant() is not None:
        if tenant_id and tenant_id != current_tenant():
            raise HTTPException(status_code=403, detail="This key belongs to another bank")
        yield
        return
    banks = [b or NO_BANK for b in insider_risk.banks_of_staff(session, staff_id)]
    if tenant_id:
        bank = tenant_id
    elif len(banks) > 1:
        raise HTTPException(status_code=409, detail={
            "message": f"Several banks have a staff member with this id: pass tenant_id ({NO_BANK} for the one "
                       "with no bank)", "banks": banks})
    else:
        # Scoped even for a bankless staff member: peers and victims come only from rows with no bank
        bank = banks[0] if banks else NO_BANK
    token = set_current_tenant(NO_BANK_SCOPE if bank == NO_BANK else bank)
    try:
        yield
    finally:
        reset_current_tenant(token)


@app.post("/v1/insider-score/{staff_id}/case", dependencies=[Depends(get_api_key)], tags=["Security"])
def open_insider_case(staff_id: str, request: Request, days: int = Query(30, ge=1, le=365),
                      tenant_id: Optional[str] = Query(None, max_length=64, description="Platform keys: the bank"),
                      session: Session = Depends(get_session)):
    """Open an investigation case from a staff member's findings (or return the one already open)."""
    actor = (getattr(request.state, "principal", None) or {}).get("name")
    with _staff_bank(session, staff_id, tenant_id):
        try:
            return insider_risk.open_case(session, staff_id, days, actor)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc))


@app.get("/v1/insider-leads", dependencies=[Depends(get_api_key)], tags=["Security"])
def get_insider_leads(days: int = Query(30, ge=1, le=365), limit: int = Query(100, ge=1, le=500),
                      session: Session = Depends(get_session)):
    """Staff members with insider-risk findings in the window, highest score first."""
    return insider_risk.leads(session, days, limit)


@app.get("/v1/access-events", dependencies=[Depends(get_api_key)], tags=["Security"])
def list_access_events(days: int = Query(7, ge=1, le=90), decision: Optional[str] = Query(None, pattern="^(ALLOW|STEP_UP|DENY|allow|step_up|deny)$"),
                       account_id: Optional[str] = Query(None, max_length=128), limit: int = Query(200, ge=1, le=1000),
                       session: Session = Depends(get_session)):
    """Recent login and action checks with their decision and the reasons, newest first."""
    return {"events": access_risk.recent(session, days, decision, account_id, limit)}


@app.get("/v1/insider-score/{staff_id}", dependencies=[Depends(get_api_key)], tags=["Security"])
def get_staff_risk(staff_id: str, days: int = Query(30, ge=1, le=365),
                   tenant_id: Optional[str] = Query(None, max_length=64, description="Platform keys: the bank"),
                   session: Session = Depends(get_session)):
    """Insider-risk leads for a staff member from their audit events, compared with their peers in the same
    bank. Each finding carries its evidence; it is a lead for an investigator, never an automatic action."""
    with _staff_bank(session, staff_id, tenant_id):
        return insider_risk.score_staff(session, staff_id, days)


# ─────────────────────────────── Identity ───────────────────────────────

@app.post("/v1/identity/onboard", response_model=OnboardingResponse, dependencies=[Depends(get_api_key)],
          tags=["Identity"])
async def onboard_identity(reg: RegistrationRequest, session: Session = Depends(get_session)):
    """Score a new registration: synthetic identity (national ID, e-mail, IP) and mule-farm patterns (the same ID,
    device or phone behind several openings; devices and phones other banks reported). Pass account_id once
    the account exists, so its opening risk counts when money starts arriving."""
    from . import national_ids, onboarding_intel

    id_type = (reg.id_type or ("NG_BVN" if reg.bvn else "")).upper()
    id_number = reg.id_number or reg.bvn or ""
    if not id_type or not id_number:
        raise HTTPException(422, "Send id_type and id_number (or bvn for a Nigerian BVN)")
    try:
        _, id_number, id_country = national_ids.validate(id_type, id_number, reg.id_country)
    except ValueError as exc:
        raise HTTPException(422, str(exc))

    score, flags, verified = await identity_scorer.score_onboarding(
        bvn=id_number,
        email=reg.email,
        phone=reg.phone,
        device_id=reg.device_id,
        ip_address=reg.ip_address,
        id_type=id_type,
        id_country=id_country,
    )

    def reuse():
        points, reuse_flags = onboarding_intel.assess(session, id_type, id_number, reg.phone, reg.device_id)
        total = min(100.0, score + points)
        onboarding_intel.record(session, id_type, id_number, reg.phone, reg.device_id, reg.ip_address, total,
                                flags + reuse_flags, reg.account_id)
        return total, flags + reuse_flags

    score, flags = await run_in_threadpool(reuse)
    return OnboardingResponse(
        score=score,
        flags=flags,
        recommendation=identity_scorer.get_recommendation(score),
        bvn_verified=verified,
        identity_verified=verified,
        id_type=id_type,
    )


@app.get("/v1/identity/id-types", dependencies=[Depends(get_api_key)], tags=["Identity"])
def identity_id_types():
    """The identity numbers onboarding accepts, by country, and what is checked for each (format, check
    digits, embedded birth date). Passing these checks means well formed; the registry check is separate."""
    from . import national_ids

    return {"id_types": national_ids.catalogue()}


@app.post("/v1/identity/liveness/challenge", response_model=LivenessChallenge, dependencies=[Depends(get_api_key)],
          tags=["Identity"])
async def create_liveness_challenge(account_id: str):
    """Generate a liveness challenge for the mobile app, bound to this account."""
    try:
        return await run_in_threadpool(liveness_service.create_challenge, account_id)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


# The provider completed the check and judged the face not live (Rekognition below LIVENESS_MIN_CONFIDENCE).
# Rekognition's FAILED status is a session that did not complete, not a verdict.
liveness_negative_verdicts = frozenset({"LIVENESS_CONFIDENCE_TOO_LOW"})


@app.post("/v1/identity/liveness/verify", dependencies=[Depends(get_api_key)], tags=["Identity"])
async def verify_liveness(challenge_id: str, payload: str = "", signature: str = "",
                          session: Session = Depends(get_session)):
    """Verify a liveness attestation signed by the liveness vendor's backend. The response names the account
    the challenge was issued for: check it is the account you are authenticating. The verdict is recorded,
    so a failed check counts against the account's payments for the next 30 minutes."""
    from . import media_verification

    account_id = liveness_service.account_for(challenge_id)
    result = await run_in_threadpool(liveness_service.verify, challenge_id, payload, signature)
    # Only a verdict counts in scoring: a pass, or the provider saying the face was not live. A malformed or
    # unsigned attestation, an expired challenge or a provider outage says nothing about the customer.
    if account_id and (result["ok"] or result["message"] in liveness_negative_verdicts):
        await run_in_threadpool(media_verification.record, session, "liveness", bool(result["ok"]),
                                account_id=account_id, provider=liveness_service.provider)
    if not result["ok"]:
        raise HTTPException(status_code=403, detail=result["message"])
    return {"status": "success", "message": result["message"], "account_id": account_id,
            "confidence": result["confidence"], "provider": liveness_service.provider}


@app.post("/v1/biometrics/voice/enroll", dependencies=[Depends(get_api_key)], tags=["Security"])
def enroll_voiceprint(account_id: str, voiceprint_hash: str):
    """Store an account's voiceprint hash (from the mobile SDK's enrolment flow) for speaker verification.
    Re-enrolling replaces the active voiceprint."""
    if not voice_scorer.enroll_voiceprint(account_id, voiceprint_hash):
        raise HTTPException(status_code=503, detail="VOICE_ENROLLMENT_FAILED")
    return {"status": "ENROLLED", "account_id": account_id}


@app.post("/v1/identity/video/analyze", dependencies=[Depends(get_api_key)], tags=["Identity"])
async def analyze_video_onboarding(session_id: str, video_metadata: Dict[str, Any]):
    """Deepfake video detection for onboarding, from signals your capture SDK measured."""
    return await run_in_threadpool(video_detector.analyze_video_stream, session_id, video_metadata)


async def _deepfake_upload(media: UploadFile, kind: str, session: Session, account_id: Optional[str] = None,
                           session_id: Optional[str] = None) -> Dict[str, Any]:
    from . import resemble_detect

    if not resemble_detect.configured():
        raise HTTPException(status_code=503, detail="No deepfake detection provider is configured (RESEMBLE_API_KEY)")
    content = await media.read(resemble_detect.MAX_BYTES[kind] + 1)
    if len(content) > resemble_detect.MAX_BYTES[kind]:
        raise HTTPException(status_code=413, detail="Media file too large")
    expected = "audio/" if kind == "audio" else "video/"
    if media.content_type and not media.content_type.startswith(expected) and media.content_type != "application/octet-stream":
        raise HTTPException(status_code=415, detail=f"Expected {expected}* media")
    try:
        verdict = await resemble_detect.detect(content, media.filename or f"upload.{kind}", kind)
    except resemble_detect.DetectUnavailable as exc:
        return {"available": False, "recommendation": "MANUAL_REVIEW", "error": str(exc), "provider": "resemble"}
    risk = round(verdict["probability_fake"] * 100, 1)
    from . import media_verification

    await run_in_threadpool(media_verification.record, session,
                            "voice_deepfake" if kind == "audio" else "video_deepfake", not verdict["is_deepfake"],
                            account_id=account_id, session_id=session_id, provider="resemble", risk=risk)
    return {"available": True, **verdict, "risk_score": risk,
            "recommendation": "BLOCK" if verdict["is_deepfake"] else "ALLOW"}


@app.post("/v1/identity/video/deepfake-check", dependencies=[Depends(get_api_key)], tags=["Identity"])
async def video_deepfake_check(video: UploadFile = File(...), account_id: Optional[str] = Query(None, max_length=128),
                               session_id: Optional[str] = Query(None, max_length=128),
                               session: Session = Depends(get_session)):
    """Onboarding video (up to 100 MB) checked for face deepfakes by the configured provider (Resemble Detect).
    An unavailable provider returns available=false and MANUAL_REVIEW, never a pass. With account_id or
    session_id the verdict is recorded and a detected deepfake counts against that account's payments."""
    return await _deepfake_upload(video, "video", session, account_id, session_id)


# ─────────────────────────────── Channel scorers ───────────────────────────────

@app.post("/v1/ussd/verify", dependencies=[Depends(get_api_key)], tags=["Channels"])
def verify_ussd(session_data: Dict[str, Any]):
    """Real-time fraud analysis of a USSD session (*737# etc.)."""
    return ussd_adapter.verify_ussd_session(session_data)


@app.post("/v1/voice/analyze", dependencies=[Depends(get_api_key)], tags=["Channels"])
async def analyze_voice(account_id: str, audio_metadata: Dict[str, Any]):
    """Vishing and deepfake voice detection for phone banking, from signals your telephony platform measured."""
    return await run_in_threadpool(voice_scorer.analyze_voice_sample, account_id, audio_metadata)


@app.post("/v1/voice/deepfake-check", dependencies=[Depends(get_api_key)], tags=["Channels"])
async def voice_deepfake_check(audio: UploadFile = File(...), account_id: Optional[str] = Query(None, max_length=128),
                               session_id: Optional[str] = Query(None, max_length=128),
                               session: Session = Depends(get_session)):
    """A call recording (up to 20 MB) checked for a synthetic or cloned voice by the configured provider
    (Resemble Detect). An unavailable provider returns available=false and MANUAL_REVIEW, never a pass. With
    account_id or session_id the verdict is recorded and counts against that account's payments."""
    return await _deepfake_upload(audio, "audio", session, account_id, session_id)


class FatfListsIn(BaseModel):
    call_for_action: List[str] = Field(..., max_length=60)
    increased_monitoring: List[str] = Field(..., max_length=120)
    as_of: str = Field(..., description="Date of the FATF plenary statement, YYYY-MM-DD")


@app.get("/v1/admin/jurisdictions/fatf", dependencies=[Depends(get_api_key)], tags=["Admin"])
def get_fatf_lists():
    """The FATF lists wire scoring uses, their date, source, and whether they have missed a plenary."""
    from .high_risk_jurisdictions import status

    return status()


@app.put("/v1/admin/jurisdictions/fatf", dependencies=[Depends(get_api_key)], tags=["Admin"])
def put_fatf_lists(body: FatfListsIn, request: Request, session: Session = Depends(get_session)):
    """Replace the FATF lists after a plenary (platform admins); every worker uses them within a minute."""
    from .high_risk_jurisdictions import update

    actor = (getattr(request.state, "principal", None) or {}).get("name")
    try:
        return update(session, body.call_for_action, body.increased_monitoring, body.as_of, actor)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


class WireIn(BaseModel):
    transaction_id: Optional[str] = Field(None, max_length=128)
    direction: str = "outflow"
    sender_country: Optional[str] = Field(None, max_length=2)
    receiver_country: Optional[str] = Field(None, max_length=2)
    intermediary_bics: Optional[List[str]] = Field(None, max_length=20)
    correspondent_bic: Optional[str] = Field(None, max_length=11)
    wire_message_type: Optional[str] = Field(None, max_length=24)
    uetr: Optional[str] = Field(None, max_length=36)


@app.post("/v1/cross-border/score", dependencies=[Depends(get_api_key)], tags=["Channels"])
def score_cross_border(wire: WireIn):
    """Wire risk before release (MT103/MT202 COV, pacs.008/pacs.009): FATF-listed counterparties,
    correspondents in call-for-action jurisdictions or on the watch list, long chains, missing UETR.
    /v1/score applies the same checks to wires sent there."""
    return cross_border_adapter.score_wire_transfer(wire.model_dump())


class CryptoIn(BaseModel):
    wallet_address: Optional[str] = Field(None, max_length=128)
    asset: Optional[str] = Field(None, max_length=16)
    vasp_name: Optional[str] = Field(None, max_length=128)
    vasp_jurisdiction: Optional[str] = Field(None, max_length=8)


@app.post("/v1/crypto/verify", dependencies=[Depends(get_api_key)], tags=["Channels"])
def verify_crypto(body: CryptoIn):
    """VASP and wallet risk: sanctioned or high-risk wallets (with a chain-analysis provider configured),
    privacy assets, high-risk VASP jurisdictions and the operator's VASP reputation list."""
    return crypto_scorer.score_crypto_request(body.model_dump(exclude_none=True))


@app.post("/v1/admin/merchant/verify", dependencies=[Depends(get_api_key)], tags=["Admin"])
def verify_merchant(terminal_id: str, tenure_days: Optional[int] = Query(None, ge=0, le=36500),
                    mcc: Optional[str] = Query(None, max_length=8),
                    session: Session = Depends(get_session)):
    """A terminal's current risk from its stored activity: bust-out volume, high-risk category, cloning,
    chargebacks and card testing."""
    from .merchant_analytics import MerchantProfile, merchant_service

    bust = merchant_risk_scorer.calculate_merchant_score(terminal_id, tenure_days=tenure_days, mcc=mcc,
                                                         session=session)
    profile = session.get(MerchantProfile, terminal_id)
    history = merchant_service.analyze_terminal(terminal_id, 0.0, profile.location if profile else "", profile)
    score = min(bust["risk_score"] + history["risk_boost"], 100)
    return {"terminal_id": terminal_id, "risk_score": score, "flags": bust["flags"] + history["flags"],
            "details": bust["details"], "merchant_status": history["merchant_status"],
            "decision": "BLOCK" if score >= 75 else "REVIEW" if score >= 30 else "ALLOW"}


@app.post("/v1/admin/investigation/{investigation_id}/sar", dependencies=[Depends(get_api_key)], tags=["Admin"])
def generate_sar(investigation_id: int, session: Session = Depends(get_session)):
    """The investigation's suspicious transaction report in goAML, with what is missing for a complete
    filing. An MLRO reviews and submits it; nothing is filed automatically."""
    from .sar_generator import SARNotConfigured, SARNotFound, sar_for_investigation

    try:
        return sar_for_investigation(session, investigation_id)
    except SARNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except SARNotConfigured as exc:
        raise HTTPException(status_code=409, detail={"message": "goAML is not configured", "missing": exc.errors})


@app.get("/v1/admin/degraded", dependencies=[Depends(get_api_key)], tags=["Admin"])
def degraded_status():
    """Which dependencies are down (probed, or in a drill) and the policy applied while they are."""
    from . import degraded_mode

    return {**degraded_mode.status(force=True), "policy": degraded_mode.policy(),
            "review_amount": degraded_mode.review_amount()}


class DrillIn(BaseModel):
    dependency: str
    minutes: int = Field(10, ge=1, le=60)


@app.post("/v1/admin/degraded/drills", dependencies=[Depends(get_api_key)], tags=["Admin"])
def start_degraded_drill(body: DrillIn):
    """Treat a dependency as down on every worker for a few minutes, to rehearse the degraded-mode policy."""
    from . import degraded_mode

    try:
        return degraded_mode.start_drill(body.dependency, body.minutes)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@app.delete("/v1/admin/degraded/drills", dependencies=[Depends(get_api_key)], tags=["Admin"])
def stop_degraded_drills():
    from . import degraded_mode

    return {"stopped": degraded_mode.stop_drills()}


# ─────────────────────────────── NIBSS ───────────────────────────────

@app.post("/v1/nibss/bvn/verify", response_model=BVNVerificationResult, dependencies=[Depends(get_api_key)],
          tags=["NIBSS"])
async def verify_bvn(bvn: str, fingerprint: Optional[str] = None, face: Optional[str] = None,
                     phone: Optional[str] = None):
    """Verify BVN with NIBSS and optional biometrics. 503 when the provider can't answer."""
    result = await bvn_verifier.verify(bvn, fingerprint, face, phone)
    if not result.available:
        raise HTTPException(status_code=503, detail=result.error)
    return result


@app.get("/v1/nibss/bvn/{bvn}", dependencies=[Depends(get_api_key)], tags=["NIBSS"])
async def get_bvn_details(bvn: str):
    if not bvn_verifier.api_key or not bvn_verifier.api_url:
        raise HTTPException(status_code=503, detail="NIBSS BVN provider unavailable")
    details = await bvn_verifier.get_details(bvn)
    if not details:
        raise HTTPException(status_code=404, detail="BVN not found")
    return details


@app.post("/v1/nibss/fraud/lookup", response_model=FraudCheckResult, dependencies=[Depends(get_api_key)],
          tags=["NIBSS"])
async def check_fraud_database(account: str, include_history: bool = False):
    result = await fraud_db.lookup(account, include_history)
    if not result.available:
        raise HTTPException(status_code=503, detail=result.error or "NIBSS fraud provider unavailable")
    return result


@app.post("/v1/nibss/report", dependencies=[Depends(get_api_key)], tags=["NIBSS"])
async def report_to_nibss(transaction_id: str, amount: float, sender_id: str, receiver_id: str, reason: str):
    success = await fraud_db.report_suspicious_activity(
        transaction_id=transaction_id,
        amount=amount,
        parties={"sender": sender_id, "receiver": receiver_id},
        suspicion_reason=reason,
    )
    if not success:
        raise HTTPException(status_code=503, detail="NIBSS reporting provider unavailable or rejected the report")
    return {"reported": True}


@app.get("/v1/nibss/nip/name-inquiry/{account_number}", dependencies=[Depends(get_api_key)], tags=["NIBSS"])
async def nip_name_inquiry(account_number: str, bank_code: Optional[str] = None):
    result = await nip_adapter.query_account(account_number, bank_code)
    if result.get("status") in ("NOT_CONFIGURED", "UNAVAILABLE"):
        raise HTTPException(status_code=503, detail="NIBSS NIP provider unavailable")
    return result


@app.get("/v1/nibss/nip/status/{rrn}", dependencies=[Depends(get_api_key)], tags=["NIBSS"])
async def nip_transaction_status(rrn: str):
    result = await nip_adapter.get_transaction_status(rrn)
    if result.get("status") == "UNAVAILABLE":
        raise HTTPException(status_code=503, detail="NIBSS NIP provider unavailable")
    return result


# ─────────────────────────────── OAuth2 client credentials ───────────────────────────────

@app.post("/v1/oauth/clients", dependencies=[Depends(get_api_key)], tags=["Auth"])
def register_oauth_client(request: Request, name: str, redirect_uris: List[str] = Query(None),
                                scopes: List[str] = Query(None), grant_types: List[str] = Query(None),
                                tenant_id: Optional[str] = None):
    """Register an OAuth2 client for a bank integration (admin). Tenant administrators can only
    register clients for their own tenant."""
    caller_tenant = (getattr(request.state, "principal", None) or {}).get("tenant_id")
    if caller_tenant:
        if tenant_id and tenant_id != caller_tenant:
            raise HTTPException(403, "Tenant administrators can only register clients for their own tenant")
        tenant_id = caller_tenant
    from .security import has_scope

    caller = getattr(request.state, "principal", None) or {}
    # A client can never hold a permission its creator lacks.
    if any(not has_scope(caller, scope) for scope in (scopes or ["read"])):
        raise HTTPException(403, "You cannot grant permissions you do not have")
    try:
        client_info = oauth2_service.create_client(name=name, redirect_uris=redirect_uris or [], scopes=scopes,
                                                   grant_types=grant_types, tenant_id=tenant_id)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    audit_logger.log(AuditAction.OAUTH_CLIENT_CREATE, actor_id=current_actor(request), resource_type="oauth_client",
                     resource_id=str(client_info.get("client_id")), details={"name": name, "scopes": scopes})
    return client_info


@app.post("/v1/oauth/token", tags=["Auth"])
@limiter.limit(os.getenv("OAUTH_TOKEN_RATE_LIMIT", "30/minute"))
async def issue_oauth_token(request: Request, grant_type: str = Form(...), client_id: str = Form(...),
                            client_secret: str = Form(...), code: Optional[str] = Form(None),
                            refresh_token: Optional[str] = Form(None), redirect_uri: Optional[str] = Form(None),
                            scope: Optional[str] = Form(None)):
    """OAuth2 token endpoint (application/x-www-form-urlencoded): client_credentials,
    authorization_code and refresh_token grants. The bearer token it returns authenticates API calls."""
    result = await run_in_threadpool(oauth2_service.token, grant_type, code, refresh_token, client_id,
                                     client_secret, redirect_uri, scope)
    if "error" in result:
        # RFC 6749 §5.2: a failed client authentication is 401, every other error 400.
        return JSONResponse(status_code=401 if result["error"] == "invalid_client" else 400,
                            content={"error": result["error"]},
                            headers={"Cache-Control": "no-store", "Pragma": "no-cache"})
    return JSONResponse(content=result, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})


@app.post("/v1/oauth/revoke", tags=["Auth"])
@limiter.limit(os.getenv("OAUTH_TOKEN_RATE_LIMIT", "30/minute"))
async def revoke_oauth_token(request: Request, token: str = Form(...), client_id: str = Form(...),
                             client_secret: str = Form(...)):
    """RFC 7009 token revocation. Always 200, so it can't be used to probe which tokens exist."""
    await run_in_threadpool(oauth2_service.revoke_token, token, client_id, client_secret)
    return {}


@app.delete("/v1/oauth/clients/{client_id}", dependencies=[Depends(get_api_key)], tags=["Auth"])
def deactivate_oauth_client(client_id: str, request: Request):
    """Deactivate an OAuth2 client (admin); its tokens stop working at once."""
    from .oauth2 import OAuthClient

    with Session(engine) as session:
        client = session.exec(select(OAuthClient).where(OAuthClient.client_id == client_id)).first()
        caller_tenant = (getattr(request.state, "principal", None) or {}).get("tenant_id")
        if client is None or (caller_tenant and client.tenant_id != caller_tenant):
            raise HTTPException(404, "OAuth client not found")
    oauth2_service.deactivate_client(client_id)
    audit_logger.log(AuditAction.API_KEY_REVOKE, actor_id=current_actor(request), resource_type="oauth_client",
                     resource_id=client_id)
    return {"status": "deactivated", "client_id": client_id}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host=os.getenv("HOST", "0.0.0.0"),  # nosec B104 - container entry point; the network policy limits access
        port=int(os.getenv("PORT", "8000")),
        proxy_headers=True,
        forwarded_allow_ips=os.getenv("FORWARDED_ALLOW_IPS", "*"),
    )
