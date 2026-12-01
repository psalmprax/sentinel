"""Operational gauges on /metrics, read at scrape time (cached a few seconds so a busy scraper costs nothing).

Alert rules on them: infra/k8s/alerts.yaml (PrometheusRule) and infra/prometheus/alerts.yml.
"""

import threading
import time

from prometheus_client import REGISTRY
from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily

_lock = threading.Lock()
_cache = {"at": 0.0, "values": None}
_decisions = {}          # (level) -> count, incremented on the scoring path
_TTL = 10.0


def count_decision(level: str) -> None:
    with _lock:
        _decisions[level] = _decisions.get(level, 0) + 1


def _outbox_backlog() -> int:
    try:
        from sqlalchemy import func
        from sqlmodel import Session, select

        from .database import engine
        from .models import EventOutbox

        with Session(engine) as session:
            return session.exec(select(func.count()).select_from(EventOutbox)
                                .where(EventOutbox.published_at.is_(None))).one()
    except Exception:
        return -1


def _read() -> dict:
    from . import degraded_mode
    from .high_risk_jurisdictions import status as fatf_status

    deps = degraded_mode.status()
    fatf = fatf_status()
    return {"deps": {d: bool(deps[d]["up"]) for d in degraded_mode.DEPENDENCIES},
            "drills": [d for d in degraded_mode.DEPENDENCIES if deps[d].get("drill_until")],
            "outbox": _outbox_backlog(), "fatf_age": fatf["age_days"]}


class _Collector:
    def collect(self):
        now = time.monotonic()
        with _lock:
            fresh = _cache["values"] is not None and now - _cache["at"] < _TTL
        if not fresh:
            try:
                values = _read()
            except Exception as exc:
                import logging

                logging.getLogger(__name__).warning("ops metrics unavailable: %s", exc)
                values = None
            with _lock:
                _cache.update(at=now, values=values)
        values = _cache["values"]
        if values:
            up = GaugeMetricFamily("sentinel_dependency_up", "1 when the dependency answers (0 during a drill).",
                                   labels=["dependency"])
            for dep, ok in values["deps"].items():
                up.add_metric([dep], 1.0 if ok else 0.0)
            yield up
            drill = GaugeMetricFamily("sentinel_degraded_drill_active", "1 while a degraded-mode drill runs.",
                                      labels=["dependency"])
            for dep in values["deps"]:
                drill.add_metric([dep], 1.0 if dep in values["drills"] else 0.0)
            yield drill
            yield GaugeMetricFamily("sentinel_outbox_backlog", "Events waiting for NATS (-1: unknown).",
                                    value=float(values["outbox"]))
            if values["fatf_age"] is not None:
                yield GaugeMetricFamily("sentinel_fatf_lists_age_days", "Age of the FATF lists in force.",
                                        value=float(values["fatf_age"]))
        decisions = CounterMetricFamily("sentinel_decisions", "Scoring decisions by risk level.", labels=["level"])
        with _lock:
            for level, n in sorted(_decisions.items()):
                decisions.add_metric([level], float(n))
        yield decisions


_registered = False


def register() -> None:
    global _registered
    if not _registered:
        REGISTRY.register(_Collector())
        _registered = True
