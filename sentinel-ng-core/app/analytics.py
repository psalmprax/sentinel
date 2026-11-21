"""Database-backed analytics for the analyst console.

Everything here is derived from the system of record (transactions, risk
assessments, investigations, account profiles) so the dashboard is correct
even when Redis is unavailable or has been flushed.
"""
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import func
from sqlmodel import Session, select

from .decisioning import describe, stored_reasons
from .models import (
    reporting_amount,
    AccountProfile,
    AccountStatus,
    Action,
    InvestigationReport,
    RiskAssessment,
    RiskLevel,
    Transaction,
)

RESOLVED_INVESTIGATION_STATES = {"REVERSED_BY_ANALYST", "DISMISSED_BY_ANALYST"}
ELEVATED_LEVELS = (RiskLevel.HIGH, RiskLevel.CRITICAL)


def _enum(value: Any) -> str:
    return getattr(value, "value", value)


def _cutoff(hours: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()


def overview(session: Session, hours: int = 24) -> Dict[str, Any]:
    cutoff = _cutoff(hours)
    in_window = RiskAssessment.created_at >= cutoff

    total_all = session.exec(select(func.count()).select_from(RiskAssessment)).one()
    total = session.exec(select(func.count()).select_from(RiskAssessment).where(in_window)).one()
    avg_score = session.exec(select(func.avg(RiskAssessment.risk_score)).where(in_window)).one() or 0.0

    by_level = {level.value: 0 for level in RiskLevel}
    for level, count in session.exec(
        select(RiskAssessment.risk_level, func.count()).where(in_window).group_by(RiskAssessment.risk_level)
    ).all():
        by_level[_enum(level)] = count

    by_action = {action.value: 0 for action in Action}
    for action, count in session.exec(
        select(RiskAssessment.recommended_action, func.count())
        .where(in_window)
        .group_by(RiskAssessment.recommended_action)
    ).all():
        by_action[_enum(action)] = count

    value_at_risk = session.exec(
        select(func.coalesce(func.sum(reporting_amount()), 0.0))
        .join(RiskAssessment, RiskAssessment.transaction_id == Transaction.transaction_id)
        .where(in_window, RiskAssessment.risk_level.in_(ELEVATED_LEVELS))
    ).one()

    # Flags and the hourly series are computed over a bounded recent sample.
    recent = session.exec(
        select(RiskAssessment.flags, RiskAssessment.created_at, RiskAssessment.risk_level)
        .where(in_window)
        .order_by(RiskAssessment.id.desc())
        .limit(5000)
    ).all()
    flag_counter: Counter = Counter()
    now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    buckets = {(now - timedelta(hours=h)).strftime("%Y-%m-%dT%H"): {"total": 0, "elevated": 0}
               for h in range(min(hours, 48) - 1, -1, -1)}
    for flags, created_at, level in recent:
        for flag in (flags or "").split(","):
            if flag and flag != "NONE":
                flag_counter[flag] += 1
        key = (created_at or "")[:13]
        if key in buckets:
            buckets[key]["total"] += 1
            if _enum(level) in ("HIGH", "CRITICAL"):
                buckets[key]["elevated"] += 1

    investigations = Counter(
        status for status in session.exec(select(InvestigationReport.status)).all()
    )
    pending = sum(c for s, c in investigations.items() if s not in RESOLVED_INVESTIGATION_STATES)
    now_iso = datetime.now(timezone.utc).isoformat()
    sla_breached = session.exec(
        select(func.count()).select_from(InvestigationReport).where(
            InvestigationReport.status.not_in(list(RESOLVED_INVESTIGATION_STATES)),
            InvestigationReport.sla_due_at.is_not(None),
            InvestigationReport.sla_due_at < now_iso,
        )
    ).one()

    frozen = session.exec(
        select(func.count()).select_from(AccountProfile).where(AccountProfile.status == AccountStatus.FROZEN)
    ).one()

    # Scam warnings shown to customers in the window, and how customers responded
    cutoff_iso = _cutoff(hours)
    warning_rows = session.exec(
        select(RiskAssessment.warning_response, func.count())
        .where(RiskAssessment.created_at >= cutoff_iso, RiskAssessment.customer_warning.is_not(None))
        .group_by(RiskAssessment.warning_response)
    ).all()
    warned = {(k or "no_response"): v for k, v in warning_rows}
    per_code: Dict[str, Dict[str, int]] = {}
    for code, response, n in session.exec(
        select(RiskAssessment.customer_warning, RiskAssessment.warning_response, func.count())
        .where(RiskAssessment.created_at >= cutoff_iso, RiskAssessment.customer_warning.is_not(None))
        .group_by(RiskAssessment.customer_warning, RiskAssessment.warning_response)
    ).all():
        entry = per_code.setdefault(code, {"shown": 0, "cancelled": 0, "proceeded": 0})
        entry["shown"] += n
        if response in ("cancelled", "proceeded"):
            entry[response] += n
    cancelled_value = session.exec(
        select(func.coalesce(func.sum(reporting_amount()), 0.0))
        .join(RiskAssessment, RiskAssessment.transaction_id == Transaction.transaction_id)
        .where(RiskAssessment.created_at >= cutoff_iso, RiskAssessment.warning_response == "cancelled")
    ).one()

    elevated = by_level["HIGH"] + by_level["CRITICAL"]
    return {
        "window_hours": hours,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "transactions": {
            "total_all_time": total_all,
            "total": total,
            "elevated": elevated,
            "elevated_rate": round(elevated / total * 100, 2) if total else 0.0,
            "average_score": round(float(avg_score), 2),
            "value_at_risk": round(float(value_at_risk), 2),
        },
        "risk_distribution": by_level,
        "actions": by_action,
        "top_flags": [{"flag": f, "count": c, "description": describe(f)} for f, c in flag_counter.most_common(8)],
        "hourly": [{"hour": k, **v} for k, v in buckets.items()],
        "investigations": {
            "total": sum(investigations.values()),
            "pending": pending,
            "sla_breached": sla_breached,
            "reversed": investigations.get("REVERSED_BY_ANALYST", 0),
            "dismissed": investigations.get("DISMISSED_BY_ANALYST", 0),
        },
        "accounts": {"frozen": frozen},
        "warnings": {
            "shown": sum(warned.values()),
            "cancelled": warned.get("cancelled", 0),
            "proceeded": warned.get("proceeded", 0),
            "no_response": warned.get("no_response", 0),
            "cancelled_value": round(float(cancelled_value or 0), 2),
            # A warning most customers click through is not working: watch proceed_rate per message.
            "by_code": {c: {**v, "proceed_rate": round(v["proceeded"] / (v["cancelled"] + v["proceeded"]), 3)
                            if (v["cancelled"] + v["proceeded"]) else None} for c, v in per_code.items()},
        },
    }


def recent_transactions(
    session: Session,
    limit: int = 50,
    offset: int = 0,
    risk_level: Optional[str] = None,
    search: Optional[str] = None,
) -> Dict[str, Any]:
    query = select(Transaction, RiskAssessment).join(
        RiskAssessment, RiskAssessment.transaction_id == Transaction.transaction_id
    )
    if risk_level:
        query = query.where(RiskAssessment.risk_level == RiskLevel(risk_level.upper()))
    if search:
        like = f"%{search.strip()}%"
        query = query.where(
            (Transaction.transaction_id.like(like))
            | (Transaction.sender_id.like(like))
            | (Transaction.receiver_id.like(like))
        )
    total = session.exec(select(func.count()).select_from(query.subquery())).one()
    rows = session.exec(query.order_by(RiskAssessment.id.desc()).offset(offset).limit(limit)).all()
    items: List[Dict[str, Any]] = []
    for txn, assessment in rows:
        items.append({
            "transaction_id": txn.transaction_id,
            "sender_id": txn.sender_id,
            "receiver_id": txn.receiver_id,
            "amount": txn.amount,
            "currency": txn.currency,
            "channel": txn.channel,
            "location": txn.location,
            "timestamp": txn.timestamp,
            "risk_score": assessment.risk_score,
            "risk_level": _enum(assessment.risk_level),
            "recommended_action": _enum(assessment.recommended_action),
            "flags": [f for f in (assessment.flags or "").split(",") if f],
            "analysis": assessment.analysis,
            "scored_at": assessment.created_at,
            "reason_codes": stored_reasons(assessment),
            "ml_score": assessment.ml_score,
            "direction": getattr(txn, "direction", None) or "outflow",
            "customer_warning": assessment.customer_warning,
            "warning_response": assessment.warning_response,
            "policy_blocks": [f.split(":", 1)[1] for f in (assessment.flags or "").split(",") if f.startswith("POLICY:")],
        })
    return {"total": total, "items": items, "limit": limit, "offset": offset}


def count_recent_for_sender(session: Session, sender_id: str, window_hours: int) -> int:
    """Number of transactions this sender made inside the velocity window."""
    cutoff = _cutoff(window_hours)
    return session.exec(
        select(func.count())
        .select_from(RiskAssessment)
        .join(Transaction, RiskAssessment.transaction_id == Transaction.transaction_id)
        .where(Transaction.sender_id == sender_id, RiskAssessment.created_at >= cutoff)
    ).one()
