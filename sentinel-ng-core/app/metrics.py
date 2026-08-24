import os
import time
from typing import Dict, List, Optional
from datetime import datetime, timedelta, timezone
import redis


class MetricsService:
    """Dashboard metrics and monitoring."""
    
    def __init__(self):
        redis_url = os.getenv("REDIS_URL", "redis://localhost:6379/0")
        self.redis = redis.from_url(redis_url, decode_responses=True)
    
    def record_request(self, endpoint: str, status_code: int, latency_ms: float):
        now = int(time.time())
        minute_key = f"metrics:{now // 60}"
        
        self.redis.hincrby(minute_key, f"requests:{endpoint}", 1)
        self.redis.hincrby(minute_key, f"status:{status_code}", 1)
        self.redis.hincrbyfloat(minute_key, f"latency:{endpoint}", latency_ms)
        
        self.redis.expire(minute_key, 86400)
    
    def record_transaction(self, risk_score: float, action: str):
        now = int(time.time())
        minute_key = f"metrics:{now // 60}"
        
        self.redis.hincrby(minute_key, "transactions:total", 1)
        
        if risk_score >= 90:
            self.redis.hincrby(minute_key, "transactions:critical", 1)
        elif risk_score >= 70:
            self.redis.hincrby(minute_key, "transactions:high", 1)
        elif risk_score >= 50:
            self.redis.hincrby(minute_key, "transactions:medium", 1)
        else:
            self.redis.hincrby(minute_key, "transactions:low", 1)
        
        self.redis.hincrby(minute_key, f"action:{action}", 1)
    
    def record_alert(self, alert_type: str):
        now = int(time.time())
        minute_key = f"metrics:{now // 60}"
        self.redis.hincrby(minute_key, f"alerts:{alert_type}", 1)
    
    def get_summary(self, hours: int = 24) -> Dict:
        now = int(time.time())
        start_minute = (now - hours * 3600) // 60
        
        total_requests = 0
        total_transactions = 0
        total_alerts = 0
        status_counts = {}
        action_counts = {}
        risk_distribution = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        
        for minute in range(start_minute, now // 60):
            key = f"metrics:{minute}"
            
            data = self.redis.hgetall(key)
            
            for k, v in data.items():
                v = int(v) if k.startswith("requests:") or k.startswith("status:") or k.startswith("transactions:") or k.startswith("alerts:") else v
                
                if k.startswith("requests:"):
                    total_requests += v
                elif k.startswith("transactions:"):
                    total_transactions += v
                elif k.startswith("alerts:"):
                    total_alerts += v
                elif k.startswith("status:"):
                    code = k.split(":")[1]
                    status_counts[code] = status_counts.get(code, 0) + v
                elif k.startswith("action:"):
                    action = k.split(":")[1]
                    action_counts[action] = action_counts.get(action, 0) + v
            
            if "transactions:critical" in data:
                risk_distribution["critical"] += int(data.get("transactions:critical", 0))
            if "transactions:high" in data:
                risk_distribution["high"] += int(data.get("transactions:high", 0))
            if "transactions:medium" in data:
                risk_distribution["medium"] += int(data.get("transactions:medium", 0))
            if "transactions:low" in data:
                risk_distribution["low"] += int(data.get("transactions:low", 0))
        
        return {
            "period_hours": hours,
            "total_requests": total_requests,
            "total_transactions": total_transactions,
            "total_alerts": total_alerts,
            "status_codes": status_counts,
            "actions": action_counts,
            "risk_distribution": risk_distribution,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
    
    def get_fraud_trends(self, days: int = 7) -> List[Dict]:
        trends = []
        
        for day in range(days):
            date = datetime.now(timezone.utc) - timedelta(days=day)
            day_key = date.strftime("%Y-%m-%d")
            
            total = self.redis.get(f"fraud:day:{day_key}:total") or 0
            blocked = self.redis.get(f"fraud:day:{day_key}:blocked") or 0
            flagged = self.redis.get(f"fraud:day:{day_key}:flagged") or 0
            
            trends.append({
                "date": day_key,
                "total_transactions": int(total),
                "blocked": int(blocked),
                "flagged": int(flagged),
                "block_rate": round(int(blocked) / int(total) * 100, 2) if int(total) > 0 else 0
            })
        
        return list(reversed(trends))
    
    def get_tenant_stats(self, tenant_id: str) -> Dict:
        return {
            "tenant_id": tenant_id,
            "total_transactions": self.redis.get(f"tenant:{tenant_id}:transactions") or 0,
            "total_alerts": self.redis.get(f"tenant:{tenant_id}:alerts") or 0,
            "api_calls_remaining": 1000000
        }


metrics_service = MetricsService()
