"""State that must be shared by every API worker and node.

Counters kept in a worker's memory are wrong as soon as there is more than one
worker: with four workers a sender gets four times the allowance. Anything that
enforces a limit therefore goes through Redis when it is configured
(``REDIS_URL``), with an in-process fallback for single-process development and
tests. The fallback is logged once, so a production misconfiguration is visible.
"""
import logging
import os
import threading
import time
import uuid
from typing import Dict, List, Optional

logger = logging.getLogger("sentinel.shared_state")


class _RedisHandle:
    def __init__(self) -> None:
        self._client = None
        self._checked_at = 0.0
        self._lock = threading.Lock()
        self._warned = False

    def get(self):
        url = os.getenv("REDIS_URL")
        if not url:
            return None
        now = time.monotonic()
        with self._lock:
            if self._client is not None:
                return self._client
            if now - self._checked_at < 30:
                return None
            self._checked_at = now
            try:
                import redis

                client = redis.Redis.from_url(url, socket_connect_timeout=0.5, socket_timeout=0.5)
                client.ping()
                self._client = client
                logger.info("Shared state in Redis at %s", url.split("@")[-1])
            except Exception as exc:
                if not self._warned:
                    logger.warning("Redis unavailable (%s): limits fall back to per-process counters", exc)
                    self._warned = True
                return None
            return self._client

    def drop(self) -> None:
        with self._lock:
            self._client = None
            self._checked_at = time.monotonic()


redis_handle = _RedisHandle()


class SlidingWindow:
    """Count events per key inside a sliding time window, shared across processes when Redis is up."""

    def __init__(self, name: str, window_seconds: float, max_keys: int = 100_000):
        self.name, self.window = name, window_seconds
        self._local: Dict[str, List[float]] = {}
        self._lock = threading.Lock()
        self._max_keys = max_keys

    def hit(self, key: str, now: Optional[float] = None) -> int:
        """Record one event for ``key`` and return how many fall inside the window (including this one)."""
        now = time.time() if now is None else now
        client = redis_handle.get()
        if client is not None:
            rkey = f"sentinel:{self.name}:{key}"
            try:
                pipe = client.pipeline()
                pipe.zremrangebyscore(rkey, 0, now - self.window)
                pipe.zadd(rkey, {f"{now}:{uuid.uuid4().hex[:8]}": now})
                pipe.zcard(rkey)
                pipe.expire(rkey, int(self.window) + 5)
                return int(pipe.execute()[2])
            except Exception as exc:
                logger.warning("Redis error in %s (%s); using per-process counter", self.name, exc)
                redis_handle.drop()
        with self._lock:
            window = [t for t in self._local.get(key, []) if now - t < self.window]
            window.append(now)
            self._local[key] = window[-500:]
            if len(self._local) > self._max_keys:
                self._local.clear()
            return len(window)


def rate_limit_storage_uri() -> str:
    """Storage for the HTTP rate limiter: Redis when configured, otherwise memory."""
    # RATE_LIMIT_STORAGE_URL is the spelling used in older .env files and Helm values.
    return (os.getenv("RATE_LIMIT_STORAGE_URI") or os.getenv("RATE_LIMIT_STORAGE_URL")
            or os.getenv("REDIS_URL") or "memory://")
