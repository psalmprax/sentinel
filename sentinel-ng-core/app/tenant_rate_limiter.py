import os
import time
from typing import Dict, Optional
from collections import defaultdict
import redis


class TenantRateLimiter:
    """Per-tenant rate limiting using Redis."""
    
    def __init__(self):
        redis_url = os.getenv("REDIS_URL", "redis://localhost:6379/0")
        self.redis_client = redis.from_url(redis_url, decode_responses=True)
        self.default_limit = int(os.getenv("RATE_LIMIT_DEFAULT", "100"))
        self.default_window = int(os.getenv("RATE_LIMIT_WINDOW", "60"))
    
    def _get_limit(self, tenant_id: str) -> tuple:
        limit_key = f"rate_limit:{tenant_id}:limit"
        window_key = f"rate_limit:{tenant_id}:window"
        
        limit = self.redis_client.get(limit_key)
        window = self.redis_client.get(window_key)
        
        return (
            int(limit) if limit else self.default_limit,
            int(window) if window else self.default_window
        )
    
    async def check_rate_limit(
        self,
        tenant_id: str,
        endpoint: str,
        user_id: Optional[str] = None
    ) -> Dict[str, any]:
        limit, window = self._get_limit(tenant_id)
        
        key = f"ratelimit:{tenant_id}:{endpoint}"
        if user_id:
            key = f"ratelimit:{tenant_id}:{endpoint}:{user_id}"
        
        current = self.redis_client.get(key)
        current = int(current) if current else 0
        
        remaining = max(0, limit - current - 1)
        reset_time = int(time.time()) + window
        
        if current >= limit:
            return {
                "allowed": False,
                "limit": limit,
                "remaining": 0,
                "reset": reset_time,
                "retry_after": window
            }
        
        pipe = self.redis_client.pipeline()
        pipe.incr(key)
        pipe.expire(key, window)
        pipe.execute()
        
        return {
            "allowed": True,
            "limit": limit,
            "remaining": remaining,
            "reset": reset_time
        }
    
    def set_limit(self, tenant_id: str, limit: int, window: int = 60):
        limit_key = f"rate_limit:{tenant_id}:limit"
        window_key = f"rate_limit:{tenant_id}:window"
        
        self.redis_client.set(limit_key, limit)
        self.redis_client.set(window_key, window)
    
    def get_stats(self, tenant_id: str) -> Dict:
        limit, window = self._get_limit(tenant_id)
        
        keys = self.redis_client.keys(f"ratelimit:{tenant_id}:*")
        
        total_requests = 0
        for key in keys:
            val = self.redis_client.get(key)
            total_requests += int(val) if val else 0
        
        return {
            "tenant_id": tenant_id,
            "limit": limit,
            "window_seconds": window,
            "total_requests": total_requests
        }


tenant_rate_limiter = TenantRateLimiter()
