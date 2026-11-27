"""Degraded mode: what scoring does when a dependency is actually down, and drills that rehearse it.

Each dependency is probed (at most every ``DEGRADED_PROBE_SECONDS``, 5 s) and the policy below applies
while it is down. Every affected decision carries a reason code, so analysts and reports can see which
decisions were made in degraded mode.

| Dependency | What is lost | Policy |
|---|---|---|
| Redis | Shared velocity counters, consortium and wallet caches: each worker only sees its own traffic | Payments at or above ``DEGRADED_REVIEW_AMOUNT`` (default a tenth of the jurisdiction's large-transaction threshold) are held for review: ``DEGRADED_SHARED_STATE`` |
| NATS | Alert and webhook delivery | No change to decisions: events wait in the outbox and are delivered when NATS is back (reported as ``outbox_backlog``) |
| Database | Storing decisions | The core answers 503; the Go edge decides with its rules and queues the payment for the core |

The policy is enforced in production and reported only in development (``DEGRADED_POLICY`` overrides).

Drills (``POST /v1/admin/degraded/drills``) mark a dependency as down for a few minutes on every worker,
so the policy, alerts and runbooks can be rehearsed without breaking anything: decisions during a drill
carry the same reason code plus ``DEGRADED_DRILL``. Drills are refused in production unless
``ALLOW_DEGRADED_DRILLS=true``.
"""
from __future__ import annotations

import logging
import os
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional, Tuple

logger = logging.getLogger("sentinel.degraded")

DEPENDENCIES = ("redis", "nats", "database")
_DRILL_PREFIX = "degraded_drill:"
_lock = threading.Lock()
_cached: Tuple[float, Dict[str, Any]] = (0.0, {})


def _probe_seconds() -> float:
    return float(os.getenv("DEGRADED_PROBE_SECONDS", "5"))


_reconnecting = threading.Event()


def _reconnect_in_background() -> None:
    """Reconnect off the request path: a connection attempt can wait up to its 2 s connect timeout."""
    from .redis_cache import cache

    if _reconnecting.is_set():
        return
    _reconnecting.set()

    def run():
        try:
            if cache.reconnect():
                logger.warning("[DEGRADED] Redis is back")
                invalidate()
        finally:
            _reconnecting.clear()
    threading.Thread(target=run, name="redis-reconnect", daemon=True).start()


def _probe_redis() -> bool:
    from .redis_cache import cache

    if not cache.use_redis:
        _reconnect_in_background()
        return False
    try:
        return bool(cache.use_redis and cache.redis_client.ping())
    except Exception:
        cache.use_redis = False
        return False


def _probe_nats() -> bool:
    try:
        from .broker import broker

        return broker.is_connected()
    except Exception:
        return False


def _probe_database() -> bool:
    from .database import check_db

    return check_db()


def _active_drills() -> Dict[str, str]:
    """dependency -> drill end (ISO), read from the database so every worker sees the same drills."""
    from sqlmodel import Session, select

    from .database import engine
    from .models import SystemRule

    now = datetime.now(timezone.utc).isoformat()
    drills = {}
    try:
        with Session(engine) as session:
            for rule in session.exec(select(SystemRule).where(SystemRule.rule_key.startswith(_DRILL_PREFIX))).all():
                if rule.rule_value > now:
                    drills[rule.rule_key[len(_DRILL_PREFIX):]] = rule.rule_value
    except Exception as exc:
        logger.warning("[DEGRADED] Could not read drills: %s", exc)
    return drills


def status(force: bool = False) -> Dict[str, Any]:
    """{"redis": {"up": bool, "drill_until": str|None}, ..., "degraded": [...]}"""
    global _cached
    now = time.monotonic()
    with _lock:
        if not force and _cached[1] and now - _cached[0] < _probe_seconds():
            return _cached[1]
    probes = {"redis": _probe_redis, "nats": _probe_nats, "database": _probe_database}
    drills = _active_drills()
    result: Dict[str, Any] = {}
    for dep in DEPENDENCIES:
        try:
            up = probes[dep]()
        except Exception:
            up = False
        result[dep] = {"up": up and dep not in drills, "probe_up": up, "drill_until": drills.get(dep)}
    result["degraded"] = [d for d in DEPENDENCIES if not result[d]["up"]]
    with _lock:
        _cached = (now, result)
    return result


def invalidate() -> None:
    global _cached
    with _lock:
        _cached = (0.0, {})


def policy() -> str:
    """"enforce" (production default) or "report" (development default: one process, so in-process
    counters are exact and nothing needs holding; the outage is still reported). Drills always enforce.
    Override with DEGRADED_POLICY."""
    value = os.getenv("DEGRADED_POLICY", "").strip().lower()
    if value in ("enforce", "report"):
        return value
    return "enforce" if os.getenv("ENV", "development").lower() == "production" else "report"


def review_amount() -> float:
    override = os.getenv("DEGRADED_REVIEW_AMOUNT")
    if override:
        return float(override)
    from .jurisdictions import get_jurisdiction

    return float(get_jurisdiction().large_transaction_threshold) / 10


def adjust(score: float, amount: float, currency: Optional[str], review_score: float
           ) -> Tuple[float, Optional[Dict[str, Any]]]:
    """Apply the degraded-mode policy to a score: (new score, reason or None)."""
    state = status()
    if "redis" not in state["degraded"]:
        return score, None
    drill = bool(state["redis"]["drill_until"])
    if not drill and policy() != "enforce":
        return score, None
    from .amount_scale import in_reporting_currency

    value = in_reporting_currency(amount, currency)
    if value is None or value < review_amount() or score >= review_score:
        return score, None
    related = ["DEGRADED_DRILL"] if drill else []
    return float(review_score), {"code": "DEGRADED_SHARED_STATE", "points": round(review_score - score, 2),
                                 "related": related}


def start_drill(dependency: str, minutes: int) -> Dict[str, Any]:
    from sqlmodel import Session

    from .database import engine
    from .models import SystemRule

    if dependency not in DEPENDENCIES:
        raise ValueError(f"dependency must be one of {', '.join(DEPENDENCIES)}")
    if not 1 <= minutes <= 60:
        raise ValueError("minutes must be between 1 and 60")
    if os.getenv("ENV", "development").lower() == "production" and \
            os.getenv("ALLOW_DEGRADED_DRILLS", "false").lower() != "true":
        raise PermissionError("Degraded-mode drills are disabled in production (ALLOW_DEGRADED_DRILLS)")
    until = (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat()
    with Session(engine) as session:
        key = _DRILL_PREFIX + dependency
        rule = session.get(SystemRule, key) or SystemRule(rule_key=key, rule_value=until, category="operations")
        rule.rule_value, rule.description = until, f"Degraded-mode drill: {dependency} treated as down"
        session.add(rule)
        session.commit()
    invalidate()
    logger.warning("[DEGRADED] Drill started: %s down until %s", dependency, until)
    return {"dependency": dependency, "until": until}


def stop_drills() -> int:
    from sqlmodel import Session, select

    from .database import engine
    from .models import SystemRule

    with Session(engine) as session:
        rules = session.exec(select(SystemRule).where(SystemRule.rule_key.startswith(_DRILL_PREFIX))).all()
        for rule in rules:
            session.delete(rule)
        session.commit()
    invalidate()
    return len(rules)
