"""Rule lab, entity intelligence and model governance.

* Rule simulation (backtesting): replay recent history under proposed thresholds
  and compare alert volume, catch rate and false positives against analyst outcomes.
* Shadow mode: run a candidate rule set silently on live traffic, then promote it.
* Rule performance: precision of every signal, measured against analyst decisions.
* Entity 360: one account's profile, lists, history and counterparty network.
* Model health: score-distribution drift (PSI), alert-rate trend, shadow agreement.
"""
import math
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
from sqlalchemy import func
from sqlmodel import Session, select

from .audit import AuditAction, audit_logger
from .database import get_session
from .decisioning import behavioural_profile, describe, replay, stored_reasons
from .lists import EntityType, list_service
from .models import AccountProfile, InvestigationReport, RiskAssessment, RiskLevel, SystemRule, Transaction, amount_in_reporting
from .consortium import consortium
from .payment_controls import DeviceBinding, PaymentPreference, preference_dict
from .rules_engine import (
    RULE_SPECS,
    SHADOW_KEY,
    get_shadow_overrides,
    parse_value,
    rules_provider,
    serialize_value,
    set_shadow_overrides,
    validate_cross_field,
)
from .security import current_actor, verify_api_key

router = APIRouter(prefix="/v1/admin", tags=["Rule lab & intelligence"], dependencies=[Depends(verify_api_key)])

LEVELS = [lvl.value for lvl in RiskLevel]
FRAUD_STATES = {"REVERSED_BY_ANALYST"}
LEGIT_STATES = {"DISMISSED_BY_ANALYST"}


def _cutoff(hours: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()


def _level(value) -> str:
    return getattr(value, "value", value)


def _history(session: Session, days: int, limit: int = 20_000):
    """(transaction, assessment, outcome) for recent history. outcome: fraud | legit | None."""
    rows = session.exec(
        select(Transaction, RiskAssessment)
        .join(RiskAssessment, RiskAssessment.transaction_id == Transaction.transaction_id)
        .where(RiskAssessment.created_at >= _cutoff(days * 24))
        .order_by(RiskAssessment.id.desc())
        .limit(limit)
    ).all()
    ids = [t.transaction_id for t, _ in rows]
    outcomes: Dict[str, str] = {}
    for chunk in range(0, len(ids), 900):
        for rep in session.exec(select(InvestigationReport).where(
                InvestigationReport.transaction_id.in_(ids[chunk:chunk + 900]))).all():
            if rep.status in FRAUD_STATES:
                outcomes[rep.transaction_id] = "fraud"
            elif rep.status in LEGIT_STATES:
                outcomes[rep.transaction_id] = "legit"
        # Disputes are the main source of fraud the rules missed; a confirmed dispute wins over a dismissal.
        from .claims import FraudClaim

        for claim in session.exec(select(FraudClaim).where(
                FraudClaim.transaction_id.in_(ids[chunk:chunk + 900]))).all():
            if claim.status in ("APPROVED", "REFUNDED"):
                outcomes[claim.transaction_id] = "fraud"
            elif claim.status == "DENIED":
                outcomes.setdefault(claim.transaction_id, "legit")
    return [(t, a, outcomes.get(t.transaction_id)) for t, a in rows]


def _summarise(decisions: List[Dict[str, Any]], alert_score: float) -> Dict[str, Any]:
    by_level = Counter(d["level"] for d in decisions)
    alerts = [d for d in decisions if d["score"] >= alert_score]
    labelled_fraud = [d for d in decisions if d["outcome"] == "fraud"]
    caught = [d for d in labelled_fraud if d["score"] >= alert_score]
    false_pos = [d for d in alerts if d["outcome"] == "legit"]
    labelled_alerts = [d for d in alerts if d["outcome"]]
    return {
        "transactions": len(decisions),
        "by_level": {lvl: by_level.get(lvl, 0) for lvl in LEVELS},
        "alerts": len(alerts),
        "alert_rate": round(len(alerts) / len(decisions) * 100, 2) if decisions else 0.0,
        "confirmed_fraud_caught": len(caught),
        "confirmed_fraud_total": len(labelled_fraud),
        "detection_rate": round(len(caught) / len(labelled_fraud) * 100, 1) if labelled_fraud else None,
        "known_false_positives": len(false_pos),
        "precision": round((len(labelled_alerts) - len(false_pos)) / len(labelled_alerts) * 100, 1)
        if labelled_alerts else None,
        "value_alerted": round(sum(d["amount"] for d in alerts), 2),
    }


# ─────────────────────────────── Simulation ───────────────────────────────

def _validated_overrides(session: Session, overrides: Dict[str, Any]) -> Dict[str, Any]:
    unknown = [k for k in overrides if k not in RULE_SPECS]
    if unknown:
        raise HTTPException(422, f"Unknown rules: {', '.join(unknown)}")
    try:
        parsed = {k: parse_value(k, v) for k, v in overrides.items()}
        validate_cross_field({**rules_provider.get(session), **parsed})
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    return parsed


@router.post("/rules/simulate")
async def simulate_rules(
    overrides: Dict[str, Any] = Body(..., embed=True, description="rule_key -> proposed value"),
    days: int = Body(7, embed=True, ge=1, le=90),
    session: Session = Depends(get_session),
):
    """Backtest proposed thresholds against recent history before changing anything.

    Amount bands and decision thresholds are recomputed exactly; other signals keep
    the contribution they had when the transaction was scored.
    """
    current = rules_provider.get(session)
    proposed = {**current, **_validated_overrides(session, overrides)}
    from .rules_engine import REPLAYABLE_RULES

    not_backtestable = sorted(k for k in overrides if k not in REPLAYABLE_RULES)
    history = _history(session, days)

    now_d, new_d, changed = [], [], []
    for txn, a, outcome in history:
        reasons = stored_reasons(a)
        amount = amount_in_reporting(txn)
        c_score, c_level, _ = replay(amount, reasons, current)
        p_score, p_level, p_action = replay(amount, reasons, proposed)
        now_d.append({"score": c_score, "level": c_level.value, "outcome": outcome, "amount": amount})
        new_d.append({"score": p_score, "level": p_level.value, "outcome": outcome, "amount": txn.amount})
        if c_level != p_level and len(changed) < 25:
            changed.append({"transaction_id": txn.transaction_id, "amount": txn.amount, "outcome": outcome,
                            "current": {"score": c_score, "level": c_level.value},
                            "proposed": {"score": p_score, "level": p_level.value, "action": p_action.value}})
    cur = _summarise(now_d, current["auto_alert_score"])
    prop = _summarise(new_d, proposed["auto_alert_score"])
    return {
        "days": days,
        "overrides": {k: serialize_value(v) for k, v in proposed.items() if k in overrides},
        "current": cur,
        "proposed": prop,
        "delta": {"alerts": prop["alerts"] - cur["alerts"],
                  "confirmed_fraud_caught": prop["confirmed_fraud_caught"] - cur["confirmed_fraud_caught"],
                  "known_false_positives": prop["known_false_positives"] - cur["known_false_positives"]},
        "changed_examples": changed,
        "method": "Replay of stored reason codes; amount bands and thresholds recomputed, ML adjustment excluded.",
        "not_backtestable": not_backtestable,
        "advice": (f"{', '.join(not_backtestable)} change how signals are computed, so this replay can't show "
                   "their effect. Run them in shadow mode: shadow mode re-runs the full pipeline on live traffic."
                   if not_backtestable else None),
    }


# ─────────────────────────────── Calibration ───────────────────────────────

@router.get("/rules/calibration")
async def calibration(days: int = Query(90, ge=7, le=365), target_precision: float = Query(0.5, gt=0, le=1),
                      min_labelled: int = Query(20, ge=5, le=10_000), session: Session = Depends(get_session)):
    """How often each score band turns out to be fraud, and thresholds the data supports.

    Scores are sums of rule points, not probabilities. This table shows what a score actually means
    on your traffic, so thresholds can be set from evidence instead of by convention.
    """
    history = _history(session, days, limit=100_000)
    bands = []
    for lo in range(0, 100, 10):
        hi = lo + 10
        rows = [(a.risk_score, o) for _, a, o in history if lo <= a.risk_score < hi or (hi == 100 and a.risk_score == 100)]
        labelled = [o for _, o in rows if o]
        fraud = sum(1 for o in labelled if o == "fraud")
        bands.append({"band": f"{lo}-{hi if hi < 100 else 100}", "transactions": len(rows), "labelled": len(labelled),
                      "fraud": fraud, "fraud_rate": round(fraud / len(labelled), 4) if labelled else None})
    total_fraud = sum(1 for _, _, o in history if o == "fraud")
    curve = []
    for t in range(0, 101, 5):
        alerts = [(a, o) for _, a, o in history if a.risk_score >= t]
        labelled = [o for _, o in alerts if o]
        fraud = sum(1 for o in labelled if o == "fraud")
        curve.append({"threshold": t, "alerts": len(alerts),
                      "alert_rate": round(len(alerts) / len(history), 4) if history else None,
                      "labelled": len(labelled), "precision": round(fraud / len(labelled), 4) if labelled else None,
                      "recall": round(fraud / total_fraud, 4) if total_fraud else None})
    # A threshold is only supported by evidence if the band it starts in has enough labelled cases and
    # every labelled band from there upward meets the target. Without this, bands with no labels at all
    # (usually low scores, which analysts never see) would look as good as the bands above them.
    min_band = max(3, min_labelled // 4)
    rules = rules_provider.get(session)
    suggestion = None
    for b_index in range(len(bands)):
        band = bands[b_index]
        if band["labelled"] < min_band:
            continue
        upward = [b for b in bands[b_index:] if b["labelled"] >= min_band]
        if all((b["fraud_rate"] or 0) >= target_precision for b in upward):
            t = b_index * 10
            point = next(c for c in curve if c["threshold"] == t)
            if point["labelled"] >= min_labelled:
                suggestion = {"auto_alert_score": t, "precision": point["precision"], "recall": point["recall"],
                              "alert_rate": point["alert_rate"],
                              "note": f"Lowest score band where labelled payments were fraud at least "
                                      f"{target_precision:.0%} of the time, in that band and every band above "
                                      f"(based on {point['labelled']} labelled cases)."}
            break
    return {"days": days, "transactions": len(history),
            "labelled": sum(1 for *_, o in history if o), "fraud": total_fraud,
            "bands": bands, "curve": curve, "current_alert_score": rules["auto_alert_score"],
            "suggestion": suggestion,
            "caveat": "Labels come from analyst decisions and disputes, which mostly cover payments the rules "
                      "already flagged. Turn on audit sampling (audit_sample_rate) for an unbiased view of low scores."}


# ─────────────────────────────── Shadow mode ───────────────────────────────

@router.get("/rules/shadow")
async def shadow_status(days: int = Query(7, ge=1, le=90), session: Session = Depends(get_session)):
    """Candidate rule set running silently, and how its decisions compare with live ones."""
    overrides = get_shadow_overrides(session)
    row = session.get(SystemRule, SHADOW_KEY)
    rows = session.exec(
        select(RiskAssessment.risk_level, RiskAssessment.shadow_level, RiskAssessment.risk_score, RiskAssessment.shadow_score)
        .where(RiskAssessment.shadow_level.is_not(None), RiskAssessment.created_at >= _cutoff(days * 24))
    ).all()
    agree = sum(1 for live, shadow, *_ in rows if _level(live) == shadow)
    matrix: Dict[str, Counter] = defaultdict(Counter)
    for live, shadow, *_ in rows:
        matrix[_level(live)][shadow] += 1
    alert = rules_provider.get(session)["auto_alert_score"]
    return {
        "active": bool(overrides),
        "overrides": {k: serialize_value(v) for k, v in overrides.items()},
        "note": row.description if row else None,
        "evaluated": len(rows),
        "agreement_rate": round(agree / len(rows) * 100, 1) if rows else None,
        "live_alerts": sum(1 for *_, ls, _ in rows if ls >= alert),
        "shadow_alerts": sum(1 for *_, ss in rows if ss is not None and ss >= alert),
        "matrix": {live: dict(counts) for live, counts in matrix.items()},
    }


@router.put("/rules/shadow")
async def start_shadow(
    request: Request,
    overrides: Dict[str, Any] = Body(..., embed=True),
    session: Session = Depends(get_session),
):
    """Start (or replace) shadow mode with candidate overrides. An empty object stops it."""
    actor = current_actor(request)
    try:
        parsed = set_shadow_overrides(session, overrides, started_by=actor)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    audit_logger.log(AuditAction.RULE_UPDATE, actor_id=actor, resource_type="shadow_ruleset", resource_id="shadow",
                     details={"overrides": {k: serialize_value(v) for k, v in parsed.items()}})
    return {"active": bool(parsed), "overrides": {k: serialize_value(v) for k, v in parsed.items()}}


@router.post("/rules/shadow/promote")
async def promote_shadow(request: Request, session: Session = Depends(get_session)):
    """Apply the shadow rule set to live scoring and stop shadow mode."""
    overrides = get_shadow_overrides(session)
    if not overrides:
        raise HTTPException(409, "No shadow rule set is running")
    rules_provider.seed(session)
    for key, value in overrides.items():
        rule = session.get(SystemRule, key)
        if rule:
            rule.rule_value = serialize_value(value)
            session.add(rule)
    session.commit()
    set_shadow_overrides(session, {})
    rules_provider.invalidate()
    actor = current_actor(request)
    audit_logger.log(AuditAction.RULE_UPDATE, actor_id=actor, resource_type="shadow_ruleset", resource_id="promote",
                     details={"promoted": {k: serialize_value(v) for k, v in overrides.items()}})
    return {"promoted": {k: serialize_value(v) for k, v in overrides.items()}}


# ─────────────────────────────── Rule performance ───────────────────────────────

@router.get("/rules/performance")
async def rule_performance(days: int = Query(30, ge=1, le=365), session: Session = Depends(get_session)):
    """How often each signal fires and how often analysts confirmed it as fraud."""
    stats: Dict[str, Dict[str, float]] = defaultdict(lambda: {"hits": 0, "fraud": 0, "legit": 0, "points": 0.0})
    for txn, a, outcome in _history(session, days):
        for reason in stored_reasons(a):
            if reason["points"] <= 0:
                continue
            s = stats[reason["code"]]
            s["hits"] += 1
            s["points"] += reason["points"]
            if outcome == "fraud":
                s["fraud"] += 1
            elif outcome == "legit":
                s["legit"] += 1
    rows = []
    for code, s in stats.items():
        labelled = s["fraud"] + s["legit"]
        precision = round(s["fraud"] / labelled * 100, 1) if labelled else None
        rows.append({
            "code": code,
            "description": describe(code),
            "hits": int(s["hits"]),
            "avg_points": round(s["points"] / s["hits"], 1),
            "confirmed_fraud": int(s["fraud"]),
            "false_positives": int(s["legit"]),
            "precision": precision,
            "recommendation": (
                "Review: mostly false positives" if precision is not None and labelled >= 5 and precision < 20
                else "Strong signal" if precision is not None and labelled >= 5 and precision >= 70 else None
            ),
        })
    rows.sort(key=lambda r: -r["hits"])
    return {"days": days, "rules": rows}


# ─────────────────────────────── Entity 360 ───────────────────────────────

@router.get("/entities/{account_id}")
async def entity_360(account_id: str, days: int = Query(90, ge=1, le=365), session: Session = Depends(get_session)):
    """Everything known about one account, plus its two-hop counterparty network."""
    profile_row = session.get(AccountProfile, account_id)
    cutoff = _cutoff(days * 24)

    def txns_for(acct: str, limit: int = 200):
        return session.exec(
            select(Transaction, RiskAssessment)
            .join(RiskAssessment, RiskAssessment.transaction_id == Transaction.transaction_id)
            .where((Transaction.sender_id == acct) | (Transaction.receiver_id == acct), RiskAssessment.created_at >= cutoff)
            .order_by(RiskAssessment.id.desc()).limit(limit)
        ).all()

    own = txns_for(account_id)
    if not own and not profile_row:
        raise HTTPException(404, f"No activity found for account '{account_id}' in the last {days} days")

    nodes: Dict[str, Dict[str, Any]] = {account_id: {"id": account_id, "hop": 0, "max_score": 0.0, "volume": 0.0}}
    edges: Dict[tuple, Dict[str, Any]] = {}

    def add_edge(t: Transaction, a: RiskAssessment, hop: int):
        for acct in (t.sender_id, t.receiver_id):
            node = nodes.setdefault(acct, {"id": acct, "hop": hop, "max_score": 0.0, "volume": 0.0})
            node["max_score"] = max(node["max_score"], a.risk_score)
            node["volume"] += amount_in_reporting(t)
        key = (t.sender_id, t.receiver_id)
        e = edges.setdefault(key, {"source": t.sender_id, "target": t.receiver_id, "count": 0, "amount": 0.0, "max_score": 0.0})
        e["count"] += 1
        e["amount"] += amount_in_reporting(t)
        e["max_score"] = max(e["max_score"], a.risk_score)

    for t, a in own:
        add_edge(t, a, 1)
    first_hop = [n for n in list(nodes) if n != account_id][:15]
    for neighbour in first_hop:
        for t, a in txns_for(neighbour, limit=25):
            if len(nodes) >= 60:
                break
            add_edge(t, a, 2)

    hits = list_service.match([(EntityType.ACCOUNT.value, n, "node") for n in nodes])
    listed = {h["value"]: h["list_type"] for h in hits}
    frozen = {r.account_id for r in session.exec(select(AccountProfile).where(
        AccountProfile.account_id.in_(list(nodes)))).all() if _level(r.status) == "FROZEN"}
    for node in nodes.values():
        node["list"] = listed.get(node["id"])
        node["frozen"] = node["id"] in frozen
        node["volume"] = round(node["volume"], 2)

    sent = [(t, a) for t, a in own if t.sender_id == account_id]
    received = [(t, a) for t, a in own if t.receiver_id == account_id]
    flags = Counter(f for _, a in own for f in (a.flags or "").split(",") if f)
    profile = behavioural_profile(session, account_id, days=days)
    inv = session.exec(select(InvestigationReport).where(InvestigationReport.transaction_id.in_(
        [t.transaction_id for t, _ in own]))).all() if own else []

    return {
        "account_id": account_id,
        "status": _level(profile_row.status) if profile_row else "ACTIVE",
        "lists": [h for h in hits if h["value"] == account_id],
        "summary": {
            "transactions": len(own),
            "sent_count": len(sent), "sent_value": round(sum(amount_in_reporting(t) for t, _ in sent), 2),
            "received_count": len(received), "received_value": round(sum(amount_in_reporting(t) for t, _ in received), 2),
            "distinct_counterparties": len(nodes) - 1,
            "distinct_senders_in": len({t.sender_id for t, _ in received}),
            "max_score": max((a.risk_score for _, a in own), default=0.0),
            "average_sent": profile["mean_amount"],
            "channels": sorted(profile["channels"]),
            "investigations": len(inv),
            "confirmed_fraud": sum(1 for r in inv if r.status in FRAUD_STATES),
        },
        "top_flags": [{"flag": f, "count": c, "description": describe(f)} for f, c in flags.most_common(6)],
        "recent": [{
            "transaction_id": t.transaction_id, "direction": "out" if t.sender_id == account_id else "in",
            "counterparty": t.receiver_id if t.sender_id == account_id else t.sender_id,
            "amount": t.amount, "currency": t.currency, "channel": t.channel,
            "risk_score": a.risk_score, "risk_level": _level(a.risk_level), "scored_at": a.created_at,
        } for t, a in own[:25]],
        "graph": {"nodes": list(nodes.values()), "edges": [
            {**e, "amount": round(e["amount"], 2)} for e in edges.values()]},
        "devices": [{"device_id": d.device_id, "active": d.active, "first_seen": d.first_seen, "bound_at": d.bound_at,
                     "last_seen": d.last_seen} for d in sorted(
            session.exec(select(DeviceBinding).where(DeviceBinding.account_id == account_id)).all(),
            key=lambda d: d.last_seen or "", reverse=True)[:10]],
        "payment_settings": preference_dict(session.get(PaymentPreference, account_id), account_id,
                                            rules_provider.get(session)),
        "consortium": [{"reporters": c["reporters"], "categories": c["categories"], "latest": c["latest"]}
                       for c in consortium.lookup([("account", account_id, "account")])],
    }


# ─────────────────────────────── Model health ───────────────────────────────

BINS = [0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 101]


def _histogram(scores: List[float]) -> List[float]:
    counts = [0] * (len(BINS) - 1)
    for s in scores:
        for i in range(len(BINS) - 1):
            if BINS[i] <= s < BINS[i + 1]:
                counts[i] += 1
                break
    total = sum(counts) or 1
    return [c / total for c in counts]


def psi(expected: List[float], actual: List[float]) -> float:
    """Population Stability Index between two binned distributions."""
    value = 0.0
    for e, a in zip(expected, actual):
        e, a = max(e, 1e-4), max(a, 1e-4)
        value += (a - e) * math.log(a / e)
    return round(value, 4)


@router.get("/model-health")
async def model_health(session: Session = Depends(get_session)):
    """Score drift (PSI, last 24 h vs the 7 days before), alert-rate trend and model status."""
    recent = [s for s in session.exec(select(RiskAssessment.risk_score).where(
        RiskAssessment.created_at >= _cutoff(24))).all()]
    baseline = [s for s in session.exec(select(RiskAssessment.risk_score).where(
        RiskAssessment.created_at >= _cutoff(24 * 8), RiskAssessment.created_at < _cutoff(24))).all()]
    drift = psi(_histogram(baseline), _histogram(recent)) if recent and baseline else None
    status = None
    if drift is not None:
        status = "stable" if drift < 0.1 else "moderate shift" if drift < 0.25 else "significant shift"

    ml_rows = session.exec(select(func.avg(RiskAssessment.ml_score), func.count(RiskAssessment.ml_score))
                           .where(RiskAssessment.created_at >= _cutoff(24))).one()
    model = {"available": False}
    from .model_registry import as_dict, model_registry

    champion = model_registry.champion(session)
    if champion:
        info = as_dict(champion)
        model = {"available": True, "source": "outcomes", "type": info["algorithm"], "version": info["version"],
                 "trained_at": info["created_at"], "promoted_at": info["promoted_at"],
                 "n_train": info["n_train"], "n_test": info["n_test"], "metrics": info["metrics"]}
    else:
        try:
            import json as _json

            from .ml_pipeline import METADATA_PATH

            if METADATA_PATH.exists():
                meta = _json.loads(METADATA_PATH.read_text())
                model = {"available": True, "source": "synthetic", "type": meta.get("model_type"),
                         "version": meta.get("version"), "trained_at": meta.get("trained_at"),
                         "metrics": meta.get("metrics", {})}
        except Exception:
            pass
    rules = rules_provider.get(session)
    alert = rules["auto_alert_score"]
    return {
        "drift": {"psi": drift, "status": status, "recent_count": len(recent), "baseline_count": len(baseline),
                  "recent_distribution": _histogram(recent) if recent else None,
                  "baseline_distribution": _histogram(baseline) if baseline else None, "bins": BINS},
        "alert_rate": {
            "last_24h": round(sum(1 for s in recent if s >= alert) / len(recent) * 100, 2) if recent else None,
            "previous_7d": round(sum(1 for s in baseline if s >= alert) / len(baseline) * 100, 2) if baseline else None,
        },
        "ml": {"enabled": bool(rules.get("ml_enabled")), "blend_weight": rules.get("ml_blend_weight"),
               "scored_24h": ml_rows[1] or 0, "avg_probability_24h": round(ml_rows[0], 4) if ml_rows[0] is not None else None,
               "model": model},
    }
