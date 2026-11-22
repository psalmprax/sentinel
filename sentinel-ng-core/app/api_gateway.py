"""
SentinelNG API Gateway Policy Module
JWT authentication, per-bank sliding-window rate limiting, and request
tracing. Traffic routing itself is handled by the nginx edge gateway
(gateway/nginx.conf.template); this module never fabricates backend
responses.
"""
import os
import time
import uuid
import hashlib
import hmac
import json
import logging
import secrets
from typing import Optional, Dict, List, Tuple
from datetime import datetime, timedelta, timezone
from functools import wraps
from enum import Enum

logger = logging.getLogger("sentinel.gateway")


class AuthMethod(str, Enum):
    API_KEY = "API_KEY"
    JWT = "JWT"
    MTLS = "MTLS"  # Mutual TLS for inter-bank


class RateLimitTier(str, Enum):
    FREE = "FREE"          # 100 req/min
    STANDARD = "STANDARD"  # 1000 req/min
    PREMIUM = "PREMIUM"    # 10000 req/min
    UNLIMITED = "UNLIMITED"


RATE_LIMITS = {
    RateLimitTier.FREE: 100,
    RateLimitTier.STANDARD: 1000,
    RateLimitTier.PREMIUM: 10000,
    RateLimitTier.UNLIMITED: 999999,
}


class JWTManager:
    """
    JWT token management for API authentication.
    Uses HMAC-SHA256 for token signing.
    """

    def __init__(self):
        self.secret = os.getenv("JWT_SECRET", "")
        # Previous-generation secret: accepted for verification during a
        # rotation overlap window, never used for signing.
        self.previous_secret = os.getenv("JWT_SECRET_PREVIOUS", "")
        self.kid = "jwt-v2"
        self.previous_kid = "jwt-v1"
        if os.getenv("ENV", "development").lower() == "production":
            if len(self.secret) < 32:
                raise ValueError("JWT_SECRET must be configured with at least 32 characters")
            if self.previous_secret and len(self.previous_secret) < 32:
                raise ValueError("JWT_SECRET_PREVIOUS must contain at least 32 characters")
        self.token_ttl_hours = int(os.getenv("JWT_TTL_HOURS", "24"))

    def create_token(self, bank_id: int, bank_code: str, role: str = "analyst",
                     tier: str = "STANDARD") -> str:
        """Creates a JWT token for API access."""
        now = datetime.now(timezone.utc)
        payload = {
            "sub": str(bank_id),
            "bank_code": bank_code,
            "role": role,
            "tier": tier,
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(hours=self.token_ttl_hours)).timestamp()),
        }

        # Header
        header = {"alg": "HS256", "typ": "JWT", "kid": self.kid}

        # Encode
        import base64
        header_b64 = base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b"=").decode()
        payload_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()

        # Sign
        message = f"{header_b64}.{payload_b64}"
        signature = hmac.new(self.secret.encode(), message.encode(), hashlib.sha256).digest()
        signature_b64 = base64.urlsafe_b64encode(signature).rstrip(b"=").decode()

        token = f"{header_b64}.{payload_b64}.{signature_b64}"
        logger.info(f"[JWT] Token created for bank {bank_code} (role: {role})")
        return token

    def verify_token(self, token: str) -> Optional[dict]:
        """Verifies and decodes a JWT token."""
        try:
            import base64
            parts = token.split(".")
            if len(parts) != 3:
                return None

            header_b64, payload_b64, signature_b64 = parts

            header = json.loads(base64.urlsafe_b64decode(header_b64 + "=" * (-len(header_b64) % 4)))
            token_kid = header.get("kid")

            # Verify against the rotation key set: kid-selected first; tokens
            # minted before kid headers existed try both secrets.
            candidates = []
            if token_kid == self.previous_kid:
                if not self.previous_secret:
                    logger.warning("[JWT] Token references retired key")
                    return None
                candidates.append(self.previous_secret)
            else:
                candidates.append(self.secret)
                if token_kid in (None, "", self.kid) and self.previous_secret:
                    candidates.append(self.previous_secret)

            message = f"{header_b64}.{payload_b64}"
            verified = any(
                hmac.compare_digest(
                    signature_b64,
                    base64.urlsafe_b64encode(
                        hmac.new(secret.encode(), message.encode(), hashlib.sha256).digest()
                    ).rstrip(b"=").decode(),
                )
                for secret in candidates
            )
            if not verified:
                logger.warning("[JWT] Invalid signature")
                return None

            # Decode payload
            padding = 4 - len(payload_b64) % 4
            payload_b64 += "=" * padding
            payload = json.loads(base64.urlsafe_b64decode(payload_b64))

            # Check expiration
            if payload.get("exp", 0) < int(datetime.now(timezone.utc).timestamp()):
                logger.warning("[JWT] Token expired")
                return None

            return payload

        except Exception as e:
            logger.error(f"[JWT] Verification failed: {e}")
            return None


class EdgeCache:
    """
    In-memory edge cache for sub-20ms response times on repeated queries.
    Uses TTL-based eviction.
    """

    def __init__(self, max_size: int = 10000, ttl_seconds: int = 300):
        self.cache: Dict[str, Tuple] = {}  # key → (value, expiry_timestamp)
        self.max_size = max_size
        self.ttl = ttl_seconds
        self.hits = 0
        self.misses = 0

    def get(self, key: str) -> Optional[dict]:
        """Get cached response if not expired."""
        if key in self.cache:
            value, expiry = self.cache[key]
            if time.time() < expiry:
                self.hits += 1
                return value
            else:
                del self.cache[key]

        self.misses += 1
        return None

    def set(self, key: str, value: dict):
        """Cache a response with TTL."""
        if len(self.cache) >= self.max_size:
            self._evict()
        self.cache[key] = (value, time.time() + self.ttl)

    def _evict(self):
        """Remove expired entries and oldest if still full."""
        now = time.time()
        expired = [k for k, (_, exp) in self.cache.items() if exp < now]
        for k in expired:
            del self.cache[k]

        # If still full, remove 10% oldest
        if len(self.cache) >= self.max_size:
            sorted_keys = sorted(self.cache.keys(), key=lambda k: self.cache[k][1])
            for k in sorted_keys[:max(len(sorted_keys) // 10, 1)]:
                del self.cache[k]

    def get_stats(self) -> dict:
        total = self.hits + self.misses
        return {
            "size": len(self.cache),
            "max_size": self.max_size,
            "hits": self.hits,
            "misses": self.misses,
            "hit_rate": round(self.hits / max(total, 1), 4),
        }


class SlidingWindowRateLimiter:
    """
    Sliding window rate limiter per bank/API key.

    Uses the shared cache (Redis in production, in-memory fallback in dev) so
    limits hold across pods; falls back to per-process windows only when the
    shared cache is unavailable.
    """

    WINDOW_SECONDS = 60

    def __init__(self):
        self._local_windows: Dict[str, List[float]] = {}
        self.uses_shared_store = False

    def _redis(self):
        try:
            from .redis_cache import cache
            return cache.redis_client if cache.use_redis else None
        except Exception:
            return None

    def _shared_hit(self, client_id: str, limit: int, now: float) -> Optional[bool]:
        """Atomic sliding window in a Redis sorted set (one round trip, shared by every replica).
        A read-modify-write of a JSON list let concurrent replicas overwrite each other's hits.
        Returns None when Redis is not in use, so the caller falls back to this process's window."""
        r = self._redis()
        if r is None:
            return None
        key = f"ratelimit:z:{client_id}"
        member = f"{now:.6f}:{uuid.uuid4().hex[:8]}"
        try:
            pipe = r.pipeline(transaction=True)
            pipe.zremrangebyscore(key, 0, now - self.WINDOW_SECONDS)
            pipe.zadd(key, {member: now})
            pipe.zcard(key)
            pipe.expire(key, self.WINDOW_SECONDS * 2)
            count = pipe.execute()[2]
            self.uses_shared_store = True
            if count > limit:
                r.zrem(key, member)  # a refused request doesn't use up the window
                return False
            return True
        except Exception:
            return None

    def _shared_count(self, client_id: str, now: float) -> Optional[int]:
        r = self._redis()
        if r is None:
            return None
        try:
            return int(r.zcount(f"ratelimit:z:{client_id}", now - self.WINDOW_SECONDS, "+inf"))
        except Exception:
            return None

    def is_allowed(self, client_id: str, tier: RateLimitTier = RateLimitTier.STANDARD) -> bool:
        """Check if the request is within rate limits."""
        limit = RATE_LIMITS[tier]
        now = time.time()
        shared = self._shared_hit(client_id, limit, now)
        if shared is not None:
            return shared
        window_start = now - self.WINDOW_SECONDS
        recent = [ts for ts in self._local_windows.get(client_id, []) if ts > window_start]
        if len(recent) >= limit:
            self._local_windows[client_id] = recent
            return False
        recent.append(now)
        self._local_windows[client_id] = recent
        return True

    def get_remaining(self, client_id: str, tier: RateLimitTier = RateLimitTier.STANDARD) -> int:
        """Get remaining requests in the current window."""
        limit = RATE_LIMITS[tier]
        now = time.time()
        current = self._shared_count(client_id, now)
        if current is None:
            current = len([ts for ts in self._local_windows.get(client_id, []) if ts > now - self.WINDOW_SECONDS])
        return max(limit - current, 0)


class APIGateway:
    """
    Unified API Gateway for SentinelNG.
    
    Features:
    1. JWT + API Key dual authentication
    2. Sliding window rate limiting per bank tier
    3. Edge caching for sub-20ms responses
    4. Request/response transformation
    5. Request tracing with correlation IDs
    6. Health checks and metrics
    """

    def __init__(self):
        self.jwt_manager = JWTManager()
        self.cache = EdgeCache(max_size=10000, ttl_seconds=300)
        self.rate_limiter = SlidingWindowRateLimiter()
        self.request_count = 0
        self.total_latency_ms = 0.0
        self.error_count = 0

    def authenticate_request(self, api_key: Optional[str] = None,
                             jwt_token: Optional[str] = None) -> dict:
        """
        Authenticate incoming request via API key or JWT.
        Returns the authenticated context.
        """
        if jwt_token:
            payload = self.jwt_manager.verify_token(jwt_token)
            if payload:
                return {
                    "authenticated": True,
                    "method": AuthMethod.JWT,
                    "bank_id": int(payload["sub"]),
                    "bank_code": payload["bank_code"],
                    "role": payload.get("role", "analyst"),
                    "tier": payload.get("tier", "STANDARD"),
                }

        expected_api_key = os.getenv("SENTINEL_API_KEY", "")
        if api_key and expected_api_key and secrets.compare_digest(api_key, expected_api_key):
            key_hash = hashlib.sha256(api_key.encode()).hexdigest()
            return {
                "authenticated": True,
                "method": AuthMethod.API_KEY,
                "bank_code": "default",
                "tier": "STANDARD",
                "key_hash": key_hash[:8],
            }

        return {"authenticated": False, "error": "No authentication provided"}

    def check_rate_limit(self, client_id: str, tier: str = "STANDARD") -> dict:
        """Check rate limits for the client."""
        rate_tier = RateLimitTier(tier)
        allowed = self.rate_limiter.is_allowed(client_id, rate_tier)
        remaining = self.rate_limiter.get_remaining(client_id, rate_tier)

        return {
            "allowed": allowed,
            "remaining": remaining,
            "limit": RATE_LIMITS[rate_tier],
            "tier": tier,
        }

    def process_request(self, path: str, method: str, api_key: Optional[str] = None,
                        jwt_token: Optional[str] = None, body: Optional[dict] = None) -> dict:
        """
        Gateway policy pipeline: authentication and per-bank rate limiting.

        This module does NOT proxy traffic. Actual routing is performed by the
        nginx edge gateway (gateway/nginx.conf.template); the result returned
        here is a policy decision only and never a backend response.
        """
        start_time = time.time()
        self.request_count += 1

        # Generate correlation ID
        correlation_id = hashlib.md5(f"{time.time()}:{self.request_count}".encode(), usedforsecurity=False).hexdigest()[:12]

        # 1. Authenticate
        auth = self.authenticate_request(api_key, jwt_token)
        if not auth.get("authenticated"):
            self.error_count += 1
            return {"status": 401, "error": "Unauthorized", "correlation_id": correlation_id}

        # 2. Rate limit
        client_id = auth.get("bank_code", "unknown")
        rate_check = self.check_rate_limit(client_id, auth.get("tier", "STANDARD"))
        if not rate_check["allowed"]:
            self.error_count += 1
            return {
                "status": 429,
                "error": "Rate limit exceeded",
                "retry_after_seconds": 60,
                "correlation_id": correlation_id,
            }

        latency = (time.time() - start_time) * 1000
        self.total_latency_ms += latency

        return {
            "status": 200,
            "policy_decision": "ACCEPTED",
            "method": method,
            "auth_method": auth.get("method"),
            "rate_limit_remaining": rate_check["remaining"],
            "latency_ms": round(latency, 2),
            "correlation_id": correlation_id,
        }

    def get_metrics(self) -> dict:
        """Returns gateway performance metrics."""
        avg_latency = self.total_latency_ms / max(self.request_count, 1)
        return {
            "total_requests": self.request_count,
            "error_count": self.error_count,
            "error_rate": round(self.error_count / max(self.request_count, 1), 4),
            "avg_latency_ms": round(avg_latency, 2),
            "cache_stats": self.cache.get_stats(),
            "uptime_since": datetime.now(timezone.utc).isoformat(),
        }


# Singletons
gateway = APIGateway()
jwt_manager = JWTManager()
