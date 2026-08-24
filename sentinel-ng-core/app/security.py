"""Authentication and insider-risk controls.

The production paths in this module never generate synthetic risk or authentication
success. Development behavior is deterministic and explicitly marked as such.
"""

from __future__ import annotations

import os
import hashlib
import secrets
import threading
import time
from typing import Dict, Optional

from fastapi import Depends, HTTPException, Request, Security
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer


class SentinelInsider:
    """Deterministic insider-risk rules based on observed request facts."""

    def __init__(self):
        self.staff_list = ["STAFF_001", "STAFF_002", "STAFF_ADMIN"]
        self.suspicious_staff = {
            value.strip()
            for value in os.getenv("SUSPICIOUS_STAFF_IDS", "").split(",")
            if value.strip()
        }

    def score_staff(
        self,
        staff_id: str,
        branch_id: str = "HQ",
        access_time: Optional[int] = None,
        bulk_export: bool = False,
    ) -> Dict:
        """Score observable insider indicators without random or synthetic inputs."""
        risk_score = 0
        alerts = []

        if staff_id in self.suspicious_staff:
            risk_score += 60
            alerts.append("HISTORICAL_SUSPICIOUS_BEHAVIOR")

        if bulk_export:
            risk_score += 40
            alerts.append("POTENTIAL_DATA_EXFILTRATION_BULK_EXPORT")

        if branch_id == "B099":
            risk_score += 30
            alerts.append("RESTRICTED_BRANCH_ACCESS_ATTEMPT")

        if access_time is not None and (access_time < 5 or access_time > 22):
            risk_score += 25
            alerts.append("OFF_HOURS_SYSTEM_ACCESS")

        return {
            "staff_id": staff_id,
            "branch_id": branch_id,
            "risk_score": min(risk_score, 100),
            "alerts": alerts,
            "status": "FLAGGED" if risk_score > 50 else "CLEAN",
        }


class SentinelAuth:
    """Authentication adapter with no fabricated production approval."""

    def authorize(self, user_id: str) -> Dict:
        """Return an explicit unavailable state until a real provider is configured."""
        if os.getenv("ENV", "development").lower() == "production":
            return {
                "auth_method": "UNAVAILABLE",
                "status": "AUTH_PROVIDER_NOT_CONFIGURED",
                "token_verification": "NONE",
                "otp_used": False,
            }

        # This is a deterministic local development fixture, never a production path.
        return {
            "auth_method": "DEVELOPMENT_FIXTURE",
            "status": "AUTH_PROVIDER_NOT_CONFIGURED",
            "token_verification": "NOT_CONFIGURED",
            "otp_used": False,
        }


API_KEY_NAME = "X-Sentinel-Key"
api_key_header = APIKeyHeader(name=API_KEY_NAME, auto_error=False)
bearer_scheme = HTTPBearer(auto_error=False)

# Verified per-client keys are cached briefly so the hot path does not hit the
# database (and update last_used_at) on every single request.
_KEY_CACHE_TTL_SECONDS = 60
_KEY_CACHE_MAX_ENTRIES = 10_000
_OAUTH_CACHE_TTL_SECONDS = 30
_verified_key_cache: Dict[str, tuple] = {}  # sha256(key) -> (expires_at, epoch, record)
_oauth_token_cache: Dict[str, tuple] = {}  # token -> (expires_at_monotonic, epoch, record)
_cache_lock = threading.Lock()
_cache_epoch = 0  # bumped on revocation/rotation so cached verdicts expire instantly


def invalidate_key_cache():
    global _cache_epoch
    with _cache_lock:
        _cache_epoch += 1
        _verified_key_cache.clear()
        _oauth_token_cache.clear()


def _prune_and_insert(cache: Dict[str, tuple], key: str, value: tuple, max_entries: int):
    """
    Insert with a hard size bound: drop expired entries first, then evict the
    soonest-to-expire survivors. Prevents unbounded memory growth when many
    distinct keys/tokens are presented (including invalid ones).
    """
    now = time.monotonic()
    if len(cache) >= max_entries:
        expired = [k for k, (exp, _epoch, _rec) in cache.items() if exp <= now]
        for k in expired:
            del cache[k]
    if len(cache) >= max_entries:
        victims = sorted(cache.items(), key=lambda item: item[1][0])[: max(1, len(cache) // 10)]
        for k, _ in victims:
            del cache[k]
    cache[key] = value


def get_sentinel_api_key() -> Optional[str]:
    return os.getenv("SENTINEL_API_KEY", "").strip() or None


def _master_key_candidates() -> list[str]:
    """
    Current primary key first, then the previous-generation key during a
    rotation overlap window. Callers minted tokens/keys against either.
    """
    candidates = []
    for name in ("SENTINEL_API_KEY", "SENTINEL_API_KEY_PREVIOUS"):
        value = os.getenv(name, "").strip()
        if value:
            candidates.append(value)
    return candidates


def _authenticate_bearer_token(token: str) -> Optional[Dict]:
    """
    Validate an OAuth2 bearer access token (opaque, DB-backed) with a short
    bounded cache. Returns the client record or None.
    """
    now = time.monotonic()
    cached = _oauth_token_cache.get(token)
    if cached and cached[0] > now and cached[1] == _cache_epoch:
        return cached[2]

    from .oauth2 import oauth2_service
    record = oauth2_service.validate_token(token)

    with _cache_lock:
        if record:
            _prune_and_insert(
                _oauth_token_cache,
                token,
                (now + _OAUTH_CACHE_TTL_SECONDS, _cache_epoch, record),
                max_entries=_KEY_CACHE_MAX_ENTRIES,
            )
    return record


async def verify_api_key(
    request: Request = None,
    api_key: str = Security(api_key_header),
    credentials: HTTPAuthorizationCredentials = Security(bearer_scheme),
):
    """
    Authenticate a caller via any of:
    1. The master environment key (bootstrap/admin), or
    2. A managed per-client key: hashed at rest, tenant-attributed, scoped,
       rate-limit-carrying and revocable (see api_key_manager.APIKeyManager), or
    3. An OAuth2 bearer access token issued by /v1/oauth/token.

    The verified record (managed key or OAuth client) is attached to
    request.state for downstream scope checks.
    """
    # 0. OAuth2 bearer tokens take precedence when presented.
    if credentials is not None and credentials.scheme.lower() == "bearer":
        record = _authenticate_bearer_token(credentials.credentials)
        if record:
            if request is not None:
                request.state.api_key_record = record
            return credentials.credentials

    if not api_key:
        raise HTTPException(status_code=403, detail="Could not validate API Key")

    # 1. Master key(s) — constant-time compare against current and
    # previous-generation keys so rotation windows don't strand callers.
    for candidate in _master_key_candidates():
        if secrets.compare_digest(api_key.encode(), candidate.encode()):
            return api_key

    # 2. Managed per-client keys
    key_fingerprint = hashlib.sha256(api_key.encode()).hexdigest()
    now = time.monotonic()
    cached = _verified_key_cache.get(key_fingerprint)
    record = None
    if cached and cached[0] > now and cached[1] == _cache_epoch:
        record = cached[2]
    else:
        with _cache_lock:
            cached = _verified_key_cache.get(key_fingerprint)
            if cached and cached[0] > now and cached[1] == _cache_epoch:
                record = cached[2]
            else:
                from .api_key_manager import api_key_manager
                record = api_key_manager.verify_key(api_key)
                _prune_and_insert(
                    _verified_key_cache,
                    key_fingerprint,
                    (now + _KEY_CACHE_TTL_SECONDS, _cache_epoch, record),
                    max_entries=_KEY_CACHE_MAX_ENTRIES,
                )

    if record:
        if request is not None:
            request.state.api_key_record = record
        return api_key

    raise HTTPException(status_code=403, detail="Could not validate API Key")


def require_scope(scope: str):
    """
    Dependency factory for endpoints that demand a specific scope on managed
    keys (master-key callers pass by default). Use: Depends(require_scope("write")).
    """
    async def _checker(request: Request, _key=Depends(verify_api_key)):
        record = getattr(request.state, "api_key_record", None)
        if record is None:
            return _key  # master key — unrestricted
        scopes = set(record.get("scopes", []))
        if scope not in scopes and "admin" not in scopes:
            raise HTTPException(status_code=403, detail=f"SCOPE_REQUIRED:{scope}")
        return _key

    return _checker
