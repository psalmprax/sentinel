"""Operational metrics.

Fast counters are kept in Redis (per-minute hashes plus per-day keys). Redis is
an accelerator, not a dependency: every write is best-effort and every read
falls back to the database when Redis is unreachable.
"""
import logging
import os
import time
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

import redis

logger = logging.getLogger("sentinel.metrics")

COUNTER_TTL_SECONDS = 86400 * 35


class MetricsService:
    """Dashboard metrics and monitoring."""

    def __init__(self):
        redis_url = os.getenv("REDIS_URL", "redis://localhost:6379/0")
        self.redis = redis.from_url(
            redis_url, decode_responses=True, socket_connect_timeout=0.5, socket_timeout=0.5
        )

    # ------------------------------------------------------------------ writes
    def _safe(self, fn, *args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except Exception as exc:  # Redis down must never break scoring
            logger.debug("metrics write skipped: %s", exc)
            return None

    def record_request(self, endpoint: str, status_code: int, latency_ms: float):
        minute_key = f"metrics:{int(time.time()) // 60}"
        self._safe(self.redis.hincrby, minute_key, f"requests:{endpoint}", 1)
        self._safe(self.redis.hincrby, minute_key, f"status:{status_code}", 1)
        self._safe(self.redis.hincrbyfloat, minute_key, f"latency:{endpoint}", latency_ms)
        self._safe(self.redis.expire, minute_key, 86400)

    def record_transaction(self, risk_score: float, action: str):
        minute_key = f"metrics:{int(time.time()) // 60}"
        if risk_score >= 90:
            band = "critical"
        elif risk_score >= 70:
            band = "high"
        elif risk_score >= 50:
            band = "medium"
        else:
            band = "low"
        self._safe(self.redis.hincrby, minute_key, "transactions:total", 1)
        self._safe(self.redis.hincrby, minute_key, f"transactions:{band}", 1)
        self._safe(self.redis.hincrby, minute_key, f"action:{action}", 1)
        self._safe(self.redis.expire, minute_key, 86400)

        day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        self._safe(self.redis.incr, f"fraud:day:{day}:total")
        if action in ("ACCOUNT_FREEZE", "BLOCK"):
            self._safe(self.redis.incr, f"fraud:day:{day}:blocked")
        elif action != "APPROVE":
            self._safe(self.redis.incr, f"fraud:day:{day}:flagged")
        for suffix in ("total", "blocked", "flagged"):
            self._safe(self.redis.expire, f"fraud:day:{day}:{suffix}", COUNTER_TTL_SECONDS)

    def record_alert(self, alert_type: str):
        minute_key = f"metrics:{int(time.time()) // 60}"
        self._safe(self.redis.hincrby, minute_key, f"alerts:{alert_type}", 1)

    # ------------------------------------------------------------------- reads
    def get_summary(self, hours: int = 24) -> Dict:
        try:
            return self._summary_from_redis(hours)
        except Exception as exc:
            logger.info("Redis unavailable for metrics summary, using database: %s", exc)
            return self._summary_from_db(hours)

    def _summary_from_redis(self, hours: int) -> Dict:
        now_minute = int(time.time()) // 60
        start_minute = now_minute - hours * 60
        total_requests = total_transactions = total_alerts = 0
        status_counts: Dict[str, int] = {}
        action_counts: Dict[str, int] = {}
        risk_distribution = {"critical": 0, "high": 0, "medium": 0, "low": 0}

        keys = [f"metrics:{m}" for m in range(start_minute, now_minute + 1)]
        pipe = self.redis.pipeline()
        for key in keys:
            pipe.hgetall(key)
        rows = pipe.execute() if hasattr(pipe, "execute") else [self.redis.hgetall(k) for k in keys]
        if not isinstance(rows, list):
            rows = [self.redis.hgetall(k) for k in keys]

        for data in rows:
            for k, v in (data or {}).items():
                if k.startswith("latency:"):
                    continue
                v = int(float(v))
                if k.startswith("requests:"):
                    total_requests += v
                elif k == "transactions:total":
                    total_transactions += v
                elif k.startswith("transactions:"):
                    band = k.split(":", 1)[1]
                    if band in risk_distribution:
                        risk_distribution[band] += v
                elif k.startswith("alerts:"):
                    total_alerts += v
                elif k.startswith("status:"):
                    code = k.split(":", 1)[1]
                    status_counts[code] = status_counts.get(code, 0) + v
                elif k.startswith("action:"):
                    action = k.split(":", 1)[1]
                    action_counts[action] = action_counts.get(action, 0) + v

        return {
            "source": "redis",
            "period_hours": hours,
            "total_requests": total_requests,
            "total_transactions": total_transactions,
            "total_alerts": total_alerts,
            "status_codes": status_counts,
            "actions": action_counts,
            "risk_distribution": risk_distribution,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    def _summary_from_db(self, hours: int) -> Dict:
        from sqlmodel import Session

        from .analytics import overview
        from .database import engine

        with Session(engine) as session:
            data = overview(session, hours=hours)
        dist = data["risk_distribution"]
        return {
            "source": "database",
            "period_hours": hours,
            "total_requests": None,
            "total_transactions": data["transactions"]["total"],
            "total_alerts": data["transactions"]["elevated"],
            "status_codes": {},
            "actions": data["actions"],
            "risk_distribution": {k.lower(): v for k, v in dist.items()},
            "timestamp": data["generated_at"],
        }

    def get_fraud_trends(self, days: int = 7) -> List[Dict]:
        try:
            return self._trends_from_redis(days)
        except Exception as exc:
            logger.info("Redis unavailable for fraud trends, using database: %s", exc)
            return self._trends_from_db(days)

    def _trends_from_redis(self, days: int) -> List[Dict]:
        trends = []
        for day in range(days):
            day_key = (datetime.now(timezone.utc) - timedelta(days=day)).strftime("%Y-%m-%d")
            total = int(self.redis.get(f"fraud:day:{day_key}:total") or 0)
            blocked = int(self.redis.get(f"fraud:day:{day_key}:blocked") or 0)
            flagged = int(self.redis.get(f"fraud:day:{day_key}:flagged") or 0)
            trends.append({
                "date": day_key,
                "total_transactions": total,
                "blocked": blocked,
                "flagged": flagged,
                "block_rate": round(blocked / total * 100, 2) if total else 0,
            })
        return list(reversed(trends))

    def _trends_from_db(self, days: int) -> List[Dict]:
        from sqlmodel import Session, select

        from .database import engine
        from .models import RiskAssessment

        start = (datetime.now(timezone.utc) - timedelta(days=days - 1)).strftime("%Y-%m-%d")
        buckets = {
            (datetime.now(timezone.utc) - timedelta(days=d)).strftime("%Y-%m-%d"): {"total": 0, "blocked": 0, "flagged": 0}
            for d in range(days)
        }
        with Session(engine) as session:
            rows = session.exec(
                select(RiskAssessment.created_at, RiskAssessment.recommended_action).where(
                    RiskAssessment.created_at >= start
                )
            ).all()
        for created_at, action in rows:
            bucket = buckets.get((created_at or "")[:10])
            if bucket is None:
                continue
            action = getattr(action, "value", action)
            bucket["total"] += 1
            if action == "ACCOUNT_FREEZE":
                bucket["blocked"] += 1
            elif action != "APPROVE":
                bucket["flagged"] += 1
        return [
            {
                "date": day,
                "total_transactions": b["total"],
                "blocked": b["blocked"],
                "flagged": b["flagged"],
                "block_rate": round(b["blocked"] / b["total"] * 100, 2) if b["total"] else 0,
            }
            for day, b in sorted(buckets.items())
        ]

    def get_tenant_stats(self, tenant_id: str) -> Dict:
        try:
            transactions = int(self.redis.get(f"tenant:{tenant_id}:transactions") or 0)
            alerts = int(self.redis.get(f"tenant:{tenant_id}:alerts") or 0)
        except Exception:
            transactions = alerts = 0
        return {
            "tenant_id": tenant_id,
            "total_transactions": transactions,
            "total_alerts": alerts,
        }


metrics_service = MetricsService()
