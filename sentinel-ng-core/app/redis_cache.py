"""
Redis Caching Layer
Provides centralized caching for SentinelNG with automatic fallback
to in-memory cache when Redis is unavailable.

Cached Data:
- ML risk scores (5 min TTL) — avoid re-scoring same account patterns
- Graph network positions (15 min TTL) — heaviest computation
- KYC/sanctions results (24 hr TTL) — PEP lists rarely change
- Federation alert lookups (5 min TTL) — cross-bank latency sensitive
- Feature store values (10 min TTL) — shared across pods
- API gateway responses (5 min TTL) — replaces in-memory EdgeCache

Architecture:
    Pod 1 ──┐
    Pod 2 ──┼──▶ Redis (shared) ──▶ Consistent cache across all pods
    Pod 3 ──┘
                     │
                     └──▶ Fallback: per-pod in-memory dict if Redis is down
"""
import json
import time
import hashlib
import logging
import os
from typing import Optional, Any, Dict, Tuple

logger = logging.getLogger("sentinel.cache")


class InMemoryFallback:
    """Simple in-memory cache used when Redis is unavailable."""

    def __init__(self, max_size: int = 10000):
        self.store: Dict[str, Tuple[str, float]] = {}  # key → (json_value, expiry)
        self.max_size = max_size
        self.stats = {"hits": 0, "misses": 0, "sets": 0, "evictions": 0}

    def get(self, key: str) -> Optional[str]:
        if key in self.store:
            value, expiry = self.store[key]
            if time.time() < expiry:
                self.stats["hits"] += 1
                return value
            else:
                del self.store[key]
                self.stats["evictions"] += 1
        self.stats["misses"] += 1
        return None

    def set(self, key: str, value: str, ttl: int = 300):
        if len(self.store) >= self.max_size:
            self._evict()
        self.store[key] = (value, time.time() + ttl)
        self.stats["sets"] += 1

    def delete(self, key: str) -> bool:
        if key in self.store:
            del self.store[key]
            return True
        return False

    def flush_pattern(self, pattern: str) -> int:
        """Delete all keys matching a prefix pattern (e.g. 'score:*')."""
        prefix = pattern.rstrip("*")
        keys_to_delete = [k for k in self.store if k.startswith(prefix)]
        for k in keys_to_delete:
            del self.store[k]
        return len(keys_to_delete)

    def _evict(self):
        """Evict expired entries, then oldest entries if still over limit."""
        now = time.time()
        expired = [k for k, (_, exp) in self.store.items() if exp < now]
        for k in expired:
            del self.store[k]
            self.stats["evictions"] += 1

        if len(self.store) >= self.max_size:
            sorted_keys = sorted(self.store.keys(), key=lambda k: self.store[k][1])
            for k in sorted_keys[: len(sorted_keys) // 4]:
                del self.store[k]
                self.stats["evictions"] += 1

    def get_stats(self) -> dict:
        return {**self.stats, "size": len(self.store), "max_size": self.max_size}


class RedisCache:
    """
    Production-grade Redis caching with automatic in-memory fallback.

    Usage:
        from app.redis_cache import cache

        # Store a value
        cache.set_json("score:ACC001", {"risk": 45, "level": "MEDIUM"}, ttl=300)

        # Retrieve
        data = cache.get_json("score:ACC001")

        # Cache-aside pattern (get or compute)
        score = cache.get_or_set("score:ACC001", lambda: compute_score("ACC001"), ttl=300)
    """

    # ── TTL Constants (seconds) ──
    TTL_RISK_SCORE = 300       # 5 minutes — ML scores
    TTL_GRAPH = 900            # 15 minutes — graph analysis
    TTL_KYC = 86400            # 24 hours — KYC/sanctions
    TTL_FEDERATION = 300       # 5 minutes — federation alerts
    TTL_FEATURES = 600         # 10 minutes — feature store
    TTL_API = 300              # 5 minutes — API response cache

    # ── Key Prefixes ──
    PREFIX_SCORE = "score"
    PREFIX_GRAPH = "graph"
    PREFIX_KYC = "kyc"
    PREFIX_FEDERATION = "fed"
    PREFIX_FEATURES = "feat"
    PREFIX_API = "api"

    def __init__(self, redis_url: str = None):
        self.redis_url = redis_url
        self.fail_closed = os.getenv("ENV", "development").lower() == "production"
        self.redis_client = None
        self.fallback = InMemoryFallback(max_size=50000)
        self.use_redis = False
        self.stats = {"redis_ops": 0, "fallback_ops": 0, "connection_failures": 0}

        self._connect(redis_url)

    def _connect(self, redis_url: str = None):
        """Attempt Redis connection, fall back to in-memory if unavailable."""
        import os
        url = redis_url or os.getenv("REDIS_URL", "redis://localhost:6379/0")

        try:
            import redis
            self.redis_client = redis.from_url(
                url, decode_responses=True,
                socket_connect_timeout=2,
                socket_timeout=1,
                retry_on_timeout=True,
            )
            self.redis_client.ping()
            self.use_redis = True
            logger.info(f"[CACHE] Redis connected: {url}")
        except Exception as e:
            self.use_redis = False
            self.redis_client = None
            logger.warning(f"[CACHE] Redis unavailable ({e}), using in-memory fallback")

    # ──────────────────── Core Operations ────────────────────

    def get(self, key: str) -> Optional[str]:
        """Get a raw string value."""
        if self.use_redis:
            try:
                self.stats["redis_ops"] += 1
                return self.redis_client.get(key)
            except Exception:
                self.stats["connection_failures"] += 1
                self._fallback_mode()

        self.stats["fallback_ops"] += 1
        return self.fallback.get(key)

    def set(self, key: str, value: str, ttl: int = 300) -> bool:
        """Set a raw string value with TTL."""
        if self.use_redis:
            try:
                self.stats["redis_ops"] += 1
                return self.redis_client.set(key, value, ex=ttl)
            except Exception:
                self.stats["connection_failures"] += 1
                self._fallback_mode()

        self.stats["fallback_ops"] += 1
        self.fallback.set(key, value, ttl)
        return True

    def delete(self, key: str) -> bool:
        """Delete a key."""
        if self.use_redis:
            try:
                self.stats["redis_ops"] += 1
                return bool(self.redis_client.delete(key))
            except Exception:
                self.stats["connection_failures"] += 1
                self._fallback_mode()

        return self.fallback.delete(key)

    # ──────────────────── JSON Operations ────────────────────

    def get_json(self, key: str) -> Optional[Any]:
        """Get a JSON-deserialized value."""
        raw = self.get(key)
        if raw:
            try:
                return json.loads(raw)
            except json.JSONDecodeError:
                return raw
        return None

    def set_json(self, key: str, value: Any, ttl: int = 300) -> bool:
        """Set a JSON-serialized value."""
        return self.set(key, json.dumps(value, default=str), ttl)

    # ──────────────────── Cache-Aside Pattern ────────────────────

    def get_or_set(self, key: str, compute_fn, ttl: int = 300) -> Any:
        """
        Cache-aside: return cached value or compute, cache, and return.

        Usage:
            score = cache.get_or_set(
                "score:ACC001",
                lambda: compute_score(txn),
                ttl=300
            )
        """
        cached = self.get_json(key)
        if cached is not None:
            return cached

        value = compute_fn()
        self.set_json(key, value, ttl)
        return value

    # ──────────────────── Domain-Specific Methods ────────────────────

    def cache_risk_score(self, account_id: str, score_data: dict) -> bool:
        """Cache an ML risk score for an account."""
        key = f"{self.PREFIX_SCORE}:{account_id}"
        return self.set_json(key, score_data, self.TTL_RISK_SCORE)

    def get_risk_score(self, account_id: str) -> Optional[dict]:
        """Get cached risk score for an account."""
        return self.get_json(f"{self.PREFIX_SCORE}:{account_id}")

    def cache_graph_position(self, account_id: str, position_data: dict) -> bool:
        """Cache graph network position analysis."""
        key = f"{self.PREFIX_GRAPH}:{account_id}"
        return self.set_json(key, position_data, self.TTL_GRAPH)

    def get_graph_position(self, account_id: str) -> Optional[dict]:
        """Get cached graph network position."""
        return self.get_json(f"{self.PREFIX_GRAPH}:{account_id}")

    def cache_kyc_result(self, entity_id: str, result: dict) -> bool:
        """Cache KYC/sanctions screening result (24h TTL)."""
        key = f"{self.PREFIX_KYC}:{entity_id}"
        return self.set_json(key, result, self.TTL_KYC)

    def get_kyc_result(self, entity_id: str) -> Optional[dict]:
        """Get cached KYC screening result."""
        return self.get_json(f"{self.PREFIX_KYC}:{entity_id}")

    def cache_federation_query(self, account_id: str, query_result: dict) -> bool:
        """Cache federation cross-bank query result."""
        key = f"{self.PREFIX_FEDERATION}:{account_id}"
        return self.set_json(key, query_result, self.TTL_FEDERATION)

    def get_federation_query(self, account_id: str) -> Optional[dict]:
        """Get cached federation query result."""
        return self.get_json(f"{self.PREFIX_FEDERATION}:{account_id}")

    def cache_features(self, entity_type: str, entity_id: str, features: dict) -> bool:
        """Cache feature store values."""
        key = f"{self.PREFIX_FEATURES}:{entity_type}:{entity_id}"
        return self.set_json(key, features, self.TTL_FEATURES)

    def get_features(self, entity_type: str, entity_id: str) -> Optional[dict]:
        """Get cached features."""
        return self.get_json(f"{self.PREFIX_FEATURES}:{entity_type}:{entity_id}")

    # ──────────────────── Bulk Operations ────────────────────

    def invalidate_account(self, account_id: str) -> int:
        """Invalidate all cached data for an account (after fraud confirmed)."""
        patterns = [
            f"{self.PREFIX_SCORE}:{account_id}",
            f"{self.PREFIX_GRAPH}:{account_id}",
            f"{self.PREFIX_KYC}:{account_id}",
            f"{self.PREFIX_FEDERATION}:{account_id}",
        ]
        count = 0
        for key in patterns:
            if self.delete(key):
                count += 1
        return count

    def flush_scores(self) -> int:
        """Flush all cached risk scores (after model retrain)."""
        if self.use_redis:
            try:
                keys = list(self.redis_client.scan_iter(f"{self.PREFIX_SCORE}:*"))
                if keys:
                    return self.redis_client.delete(*keys)
                return 0
            except Exception:
                pass
        return self.fallback.flush_pattern(f"{self.PREFIX_SCORE}:")

    # ──────────────────── Utilities ────────────────────

    def _fallback_mode(self):
        """Use in-process storage until Redis is back (app.degraded_mode reconnects in the background).

        Scoring keeps working; decisions that depended on shared counters are held for review by the
        degraded-mode policy and carry DEGRADED_SHARED_STATE, so nothing is silently trusted."""
        if self.use_redis:
            self.use_redis = False
            log = logger.error if self.fail_closed else logger.warning
            log("[CACHE] Redis error: in-process fallback until it reconnects (degraded mode)")
            try:
                from .degraded_mode import invalidate

                invalidate()
            except Exception:
                pass

    def reconnect(self) -> bool:
        """Attempt to reconnect to Redis."""
        self._connect(self.redis_url)
        return self.use_redis

    def get_stats(self) -> dict:
        """Get cache statistics."""
        stats = {
            "backend": "redis" if self.use_redis else "in-memory",
            **self.stats,
            "fallback_stats": self.fallback.get_stats(),
        }

        if self.use_redis:
            try:
                info = self.redis_client.info("memory")
                stats["redis_memory_used"] = info.get("used_memory_human", "N/A")
                stats["redis_keys"] = self.redis_client.dbsize()
            except Exception:
                pass

        return stats

    @staticmethod
    def make_key(*parts) -> str:
        """Build a cache key from parts."""
        return ":".join(str(p) for p in parts)

    @staticmethod
    def hash_key(data: str) -> str:
        """Hash long data into a fixed-length cache key."""
        return hashlib.md5(data.encode(), usedforsecurity=False).hexdigest()  # cache key, not security


# ── Singleton ──
cache = RedisCache()
