"""Authentication, authorisation and insider-risk heuristics.

Three kinds of credential are accepted:

* the deployment master key (``SENTINEL_API_KEY``) - all scopes;
* managed API keys (``sk_...``) issued through ``/v1/admin/api-keys`` with
  explicit scopes, for bank systems and integrations;
* OIDC/SSO bearer tokens (``Authorization: Bearer <jwt>``) for analysts, verified
  against the identity provider's keys, with IdP roles mapped to scopes.

Scopes form a small hierarchy: ``admin`` > ``write`` > ``read``; ``score`` is
separate (integrations that only score transactions). Every authenticated
request is checked against ``required_scope`` (a central, auditable policy).
"""
import hashlib
import hmac
import json
import logging
import os
import random
import threading
from datetime import datetime
from typing import Dict, List, Optional

from fastapi import HTTPException, Request, Security
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer

logger = logging.getLogger("sentinel.security")

API_KEY_NAME = "X-Sentinel-Key"
DEV_API_KEY = "sentinel-dev-key"
api_key_header = APIKeyHeader(name=API_KEY_NAME, auto_error=False)
bearer_scheme = HTTPBearer(auto_error=False)

SCOPES = ("read", "write", "score", "admin")
_IMPLIED = {"admin": {"admin", "write", "read"}, "write": {"write", "read"}, "read": {"read"}, "score": {"score"}}


# ─────────────────────────────── Principals ───────────────────────────────

def get_sentinel_api_key() -> Optional[str]:
    """Return the master key. Production never falls back to a default."""
    configured = os.getenv("SENTINEL_API_KEY")
    if os.getenv("ENV") == "production":
        return configured
    return configured or DEV_API_KEY


def master_key_enabled() -> bool:
    """The deployment master key can be switched off once managed keys and SSO are in place
    (``SENTINEL_MASTER_KEY_ENABLED=false``). Create the first admin key with ``python -m app.bootstrap``."""
    return os.getenv("SENTINEL_MASTER_KEY_ENABLED", "true").lower() not in ("0", "false", "no", "off")


def _master_candidates():
    """The current master key, plus the previous one during a rotation window.

    Rotate without downtime: set the new key in SENTINEL_API_KEY, the old one in
    SENTINEL_API_KEY_PREVIOUS and a cut-off in SENTINEL_API_KEY_PREVIOUS_UNTIL (ISO 8601).
    The old key stops working at the cut-off even if the variables are left in place.
    """
    yield "master", get_sentinel_api_key()
    previous = os.getenv("SENTINEL_API_KEY_PREVIOUS")
    until = os.getenv("SENTINEL_API_KEY_PREVIOUS_UNTIL")
    if previous and until:
        from datetime import datetime, timezone

        try:
            cutoff = datetime.fromisoformat(until.replace("Z", "+00:00"))
            if cutoff.tzinfo is None:
                cutoff = cutoff.replace(tzinfo=timezone.utc)
        except ValueError:
            logger.error("SENTINEL_API_KEY_PREVIOUS_UNTIL is not an ISO date; previous key refused")
            return
        if datetime.now(timezone.utc) < cutoff:
            yield "master-previous", previous


def effective_scopes(scopes: List[str]) -> set:
    if "*" in scopes:
        return {"*"}
    result = set()
    for scope in scopes:
        result |= _IMPLIED.get(scope, {scope})
    return result


def has_scope(principal: Dict, needed: str) -> bool:
    granted = effective_scopes(principal.get("scopes", []))
    return "*" in granted or needed in granted


def authenticate_key(api_key: Optional[str]) -> Optional[Dict]:
    """Resolve an API key to a principal, or ``None`` if it is not valid."""
    if not api_key:
        return None

    if master_key_enabled():
        for label, candidate in _master_candidates():
            if candidate and hmac.compare_digest(api_key.encode(), candidate.encode()):
                return {"key_id": label, "name": label, "scopes": ["*"], "tenant_id": None, "kind": "master"}

    if api_key.startswith("sk_"):
        try:
            from .api_key_manager import api_key_manager

            principal = api_key_manager.verify_key(api_key)
            if principal:
                principal["kind"] = "api_key"
            return principal
        except Exception as exc:  # DB unavailable must not grant access
            logger.warning("Managed key verification failed: %s", exc)
    return None


# ─────────────────────────────── OIDC / SSO ───────────────────────────────

ROLE_SCOPE_DEFAULTS = {
    "sentinel-admin": ["admin"],
    "sentinel-analyst": ["write"],
    "sentinel-viewer": ["read"],
    "sentinel-integration": ["score"],
}


class OIDCVerifier:
    """Verifies RS256/ES256 JWTs from the configured identity provider.

    Configuration (environment):
      OIDC_ISSUER        expected ``iss`` (required to enable SSO)
      OIDC_AUDIENCE      expected ``aud`` (the console's client id)
      OIDC_JWKS_URL      JWKS endpoint (default: <issuer>/.well-known/jwks.json style via discovery)
      OIDC_PUBLIC_KEY    PEM public key (offline alternative to JWKS)
      OIDC_ROLES_CLAIM   claim holding roles/groups (default "roles"; dotted paths allowed)
      OIDC_ROLE_SCOPES   JSON map of role -> [scopes] (defaults to sentinel-* roles)
      OIDC_CLIENT_ID / OIDC_AUTHORIZE_URL / OIDC_TOKEN_URL  public values for the console's PKCE flow
    """

    def __init__(self):
        self._jwks_client = None
        self._lock = threading.Lock()

    @property
    def enabled(self) -> bool:
        return bool(os.getenv("OIDC_ISSUER"))

    def public_config(self) -> Dict:
        if not self.enabled:
            return {"enabled": False}
        issuer = os.getenv("OIDC_ISSUER", "").rstrip("/")
        return {
            "enabled": True,
            "issuer": issuer,
            "client_id": os.getenv("OIDC_CLIENT_ID") or os.getenv("OIDC_AUDIENCE"),
            "authorize_url": os.getenv("OIDC_AUTHORIZE_URL"),
            "token_url": os.getenv("OIDC_TOKEN_URL"),
            "scope": os.getenv("OIDC_SCOPE", "openid profile email"),
            "display_name": os.getenv("OIDC_DISPLAY_NAME", "single sign-on"),
        }

    def _signing_key(self, token: str):
        pem = os.getenv("OIDC_PUBLIC_KEY")
        if pem:
            return pem.replace("\\n", "\n")
        import jwt

        with self._lock:
            if self._jwks_client is None:
                url = os.getenv("OIDC_JWKS_URL")
                if not url:
                    url = os.getenv("OIDC_ISSUER", "").rstrip("/") + "/.well-known/jwks.json"
                self._jwks_client = jwt.PyJWKClient(url, cache_keys=True, lifespan=3600)
        return self._jwks_client.get_signing_key_from_jwt(token).key

    @staticmethod
    def _claim(claims: Dict, path: str):
        value = claims
        for part in path.split("."):
            if not isinstance(value, dict):
                return None
            value = value.get(part)
        return value

    def verify(self, token: str) -> Optional[Dict]:
        if not self.enabled or not token:
            return None
        import jwt

        try:
            claims = jwt.decode(
                token,
                self._signing_key(token),
                algorithms=["RS256", "RS384", "RS512", "ES256", "ES384", "PS256"],
                audience=os.getenv("OIDC_AUDIENCE") or None,
                issuer=os.getenv("OIDC_ISSUER"),
                options={"require": ["exp", "iss", "sub"], "verify_aud": bool(os.getenv("OIDC_AUDIENCE"))},
                leeway=30,
            )
        except Exception as exc:
            logger.info("Rejected bearer token: %s", type(exc).__name__)
            return None

        roles = self._claim(claims, os.getenv("OIDC_ROLES_CLAIM", "roles")) or []
        if isinstance(roles, str):
            roles = roles.replace(",", " ").split()
        try:
            mapping = json.loads(os.getenv("OIDC_ROLE_SCOPES", "")) if os.getenv("OIDC_ROLE_SCOPES") else ROLE_SCOPE_DEFAULTS
        except ValueError:
            mapping = ROLE_SCOPE_DEFAULTS
        scopes = sorted({s for role in roles for s in mapping.get(role, [])})
        if not scopes:
            logger.info("Token for %s has no SentinelNG role", claims.get("sub"))
            return None
        name = claims.get("name") or claims.get("preferred_username") or claims.get("email") or claims["sub"]
        return {"key_id": f"oidc:{claims['sub']}", "name": name, "scopes": scopes,
                "tenant_id": claims.get("tenant_id"), "kind": "oidc", "email": claims.get("email")}


oidc = OIDCVerifier()


def authenticate(api_key: Optional[str] = None, bearer: Optional[str] = None) -> Optional[Dict]:
    """Resolve any supported credential to a principal."""
    if bearer:
        principal = oidc.verify(bearer)
        if principal:
            return principal
        # A bearer value may also be an API key (some gateways only forward Authorization)
        return authenticate_key(bearer)
    return authenticate_key(api_key)


# ─────────────────────────────── Policy ───────────────────────────────

SCORE_PREFIXES = (
    "/v1/score", "/v1/ussd/", "/v1/voice/", "/v1/cross-border/", "/v1/crypto/",
    "/v1/auth/session-check", "/v1/identity/", "/v1/authorize/", "/v1/session/", "/v1/channel/",
)
ADMIN_PREFIXES = (
    "/v1/admin/api-keys", "/v1/admin/rules/reset", "/v1/admin/rules/shadow/promote", "/v1/admin/chaos",
    "/v1/admin/ml/", "/v1/admin/ab/", "/v1/admin/lists/import",
    "/v1/admin/consortium/", "/v1/admin/models/", "/v1/admin/compliance/", "/v1/admin/integrations/",
)
# Admin even for reads: credentials, and everything held about one person (data subject access).
ADMIN_ALWAYS_PREFIXES = ("/v1/admin/api-keys", "/v1/admin/compliance/subject")


def required_scope(method: str, path: str) -> Optional[str]:
    """Central authorisation policy: the scope a request needs (None = any valid credential)."""
    if path == "/v1/auth/whoami":
        return None
    if path.startswith(SCORE_PREFIXES):
        return "score"
    if path.startswith(ADMIN_PREFIXES) and method not in ("GET", "HEAD"):
        return "admin"
    if path.startswith(ADMIN_ALWAYS_PREFIXES):
        return "admin"
    return "read" if method in ("GET", "HEAD", "OPTIONS") else "write"


async def verify_api_key(
    request: Request,
    api_key: Optional[str] = Security(api_key_header),
    bearer: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
) -> str:
    principal = authenticate(api_key, bearer.credentials if bearer else None)
    if not principal:
        raise HTTPException(status_code=403, detail="Could not validate API Key")
    from .experimental import experimental_enabled, is_experimental_path

    if is_experimental_path(request.url.path) and not experimental_enabled():
        raise HTTPException(status_code=404, detail="This is an experimental feature that uses simulated data "
                                                    "and is switched off. Set SENTINEL_EXPERIMENTAL=true to try it.")
    needed = required_scope(request.method, request.url.path)
    if needed and not has_scope(principal, needed):
        raise HTTPException(
            status_code=403,
            detail=f"This credential lacks the '{needed}' permission required for {request.method} {request.url.path}",
        )
    tenant = principal.get("tenant_id")
    if tenant and request.method not in ("GET", "HEAD", "OPTIONS"):
        from .tenancy import PLATFORM_ONLY_PREFIXES

        if request.url.path.startswith(PLATFORM_ONLY_PREFIXES):
            raise HTTPException(status_code=403, detail="This is a deployment-wide setting. "
                                                        "Only a platform administrator can change it.")
    request.state.principal = principal
    # Row-level isolation: every query in this request is scoped to the caller's tenant.
    from .tenancy import set_current_tenant

    set_current_tenant(tenant)
    return api_key or "bearer"


def current_actor(request: Request, fallback: Optional[str] = None) -> Optional[str]:
    """Who is acting: SSO user, key name, or an explicitly supplied analyst id."""
    principal = getattr(request.state, "principal", None)
    if principal and principal.get("kind") == "oidc":
        return principal["name"]  # SSO identity can't be overridden by the client
    if fallback:
        return fallback
    if principal:
        return principal.get("name")
    return None


# ─────────────────────────────── Insider risk ───────────────────────────────

class SentinelInsider:
    """Insider (employee) risk analytics.

    Signals: historical baseline, bulk export (DLP), restricted-branch access and
    off-hours access. Scores are deterministic for a given input so analysts can
    reproduce a result.
    """

    RESTRICTED_BRANCHES = {"B099"}
    WATCHLIST = {"STAFF_001": "HISTORICAL_SUSPICIOUS_BEHAVIOR"}
    EXFIL_SUSPECTS = {"STAFF_ADMIN_MALICIOUS"}

    def __init__(self):
        self.staff_list = ["STAFF_001", "STAFF_002", "STAFF_ADMIN"]

    @staticmethod
    def _baseline(staff_id: str) -> int:
        return int(hashlib.sha256(staff_id.encode()).hexdigest(), 16) % 16

    def score_staff(self, staff_id: str, branch_id: str = "HQ", access_time: Optional[int] = None) -> Dict:
        risk_score = self._baseline(staff_id)
        alerts = []

        if staff_id in self.WATCHLIST:
            risk_score += 60
            alerts.append(self.WATCHLIST[staff_id])
        if staff_id in self.EXFIL_SUSPECTS:
            risk_score += 40
            alerts.append("POTENTIAL_DATA_EXFILTRATION_BULK_EXPORT")
        if branch_id in self.RESTRICTED_BRANCHES:
            risk_score += 30
            alerts.append("RESTRICTED_BRANCH_ACCESS_ATTEMPT")

        current_hour = access_time if access_time is not None else datetime.now().hour
        if current_hour < 5 or current_hour > 22:
            risk_score += 25
            alerts.append("OFF_HOURS_SYSTEM_ACCESS")

        risk_score = min(risk_score, 100)
        return {
            "staff_id": staff_id,
            "branch_id": branch_id,
            "risk_score": risk_score,
            "alerts": alerts,
            "status": "FLAGGED" if risk_score > 50 else "CLEAN",
        }


class SentinelAuth:
    """Mock device-bound authentication (OTP replacement) used by the demo."""

    def __init__(self):
        self.methods = ["CRYPTO_SIGNATURE", "DEVICE_BINDING", "BIOMETRIC_PASSKEY"]

    def authorize(self, user_id: str) -> Dict:
        return {
            "auth_method": random.choice(self.methods),
            "status": "SUCCESS",
            "token_verification": "VALID_DEVICE_BOUND",
            "otp_used": False,
        }
