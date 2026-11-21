"""Decision pipeline: every signal, one explainable score.

Order of evaluation
  1. Hard stops      frozen sender, block-list hits
  2. Base rules      amount bands, social engineering, geography, known mules, channel adapters
  3. Context         velocity, the sender's behavioural profile, receiver fan-in (mule collection)
  4. Screening       KYC/AML watchlists and custom watch/allow lists
  5. Model           optional blend with the trained ML model
  6. Decision        level and action from the live thresholds
  7. Shadow          the same transaction under a candidate rule set (never enforced)

Every contribution is recorded as a reason ``{code, points, description}`` so
analysts, customers and regulators can see exactly why a decision was made.
The same reasons let us *replay* history under different thresholds for rule
simulation and shadow mode without re-running external adapters.
"""
import json
import logging
import math
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import func, or_
from sqlmodel import Session, select

from .consortium import consortium
from .lists import EntityType, ListType, list_service
from .models import AccountProfile, AccountStatus, Action, RiskAssessment, RiskLevel, Transaction
from .scorers import Scorer
from .session_intel import SESSION_REASON_TEXT, customer_warning, latest as latest_session_signals, session_reasons

logger = logging.getLogger("sentinel.decisioning")

REASON_TEXT = {
    "HIGH_VALUE_TRANSACTION": "Amount is at or above the high-value threshold",
    "SUBSTANTIAL_AMOUNT": "Amount is above the review threshold",
    "SOCIAL_ENGINEERING_MARKER": "Narration uses urgency language typical of scams",
    "BLACKLISTED_IP_GEOGRAPHY": "Session came from infrastructure linked to fraud",
    "KNOWN_MULE_NETWORK_LINK": "Receiver is a known mule account",
    "VELOCITY_LIMIT_EXCEEDED": "Sender exceeded the transaction velocity limit",
    "AMOUNT_SPIKE_VS_PROFILE": "Amount is far above what this customer normally sends",
    "FIRST_TIME_BENEFICIARY": "Customer has never paid this receiver before",
    "NEW_CHANNEL_FOR_CUSTOMER": "Customer has not used this channel before",
    "MULE_FAN_IN_PATTERN": "Many different people paid this receiver recently (collection account)",
    "BLOCKLIST_MATCH": "Party is on a block list",
    "WATCHLIST_MATCH": "Party is on a watch list",
    "ALLOWLISTED_BENEFICIARY": "Receiver is on the allow list",
    "PEP_MATCH": "Party is a politically exposed person",
    "SANCTIONS_HIT": "Party matches a sanctions list",
    "KNOWN_FRAUD_ACCOUNT": "Party is a known fraud account",
    "ACCOUNT_LOCKED": "Sender account is frozen",
    "ML_MODEL_SIGNAL": "Machine-learning model adjustment",
    "SAFE_FAIL_ADJUSTMENT": "Resilience adjustment while a dependency is degraded",
    "SIM_SWAP_DETECTED": "SIM swap detected during the USSD session",
    "SANCTIONED_WALLET_MATCH": "Destination wallet linked to a sanctioned entity",
    "CONSORTIUM_REPORTED": "Party was reported for fraud by other banks in the consortium",
    "RAPID_PASS_THROUGH": "Money just received from others is being sent straight on (mule layering)",
    "CREDIT_TO_FROZEN_ACCOUNT": "Money is arriving at an account that is frozen",
    "INFLOW_SPIKE_VS_PROFILE": "Incoming amount is far above what this account normally receives",
}
REASON_TEXT.update(SESSION_REASON_TEXT)

# Points assumed for legacy assessments stored before reasons were recorded.
LEGACY_POINTS = {
    "HIGH_VALUE_TRANSACTION": 40, "SUBSTANTIAL_AMOUNT": 20, "SOCIAL_ENGINEERING_MARKER": 30,
    "BLACKLISTED_IP_GEOGRAPHY": 50, "KNOWN_MULE_NETWORK_LINK": 60, "VELOCITY_LIMIT_EXCEEDED": 25,
    "ACCOUNT_LOCKED": 100,
}
AMOUNT_CODES = {"HIGH_VALUE_TRANSACTION", "SUBSTANTIAL_AMOUNT"}
NON_REPLAYABLE = {"ML_MODEL_SIGNAL"}


POLICY_TEXT = {
    "NEW_DEVICE_LIMIT": "Held: over the new-device limit (CBN instant-payment rule)",
    "NEW_ACCOUNT_LIMIT": "Held: over the new-account limit (CBN instant-payment rule)",
    "INSTANT_TRANSFERS_DISABLED": "Held: customer has switched instant transfers off",
    "INSTANT_LIMIT_EXCEEDED": "Held: over the customer's 24-hour instant limit",
}


def describe(code: str) -> str:
    if code.startswith("POLICY:"):
        return POLICY_TEXT.get(code[7:], "Held by payment policy")
    return REASON_TEXT.get(code, code.replace("_", " ").capitalize())


def _reason(code: str, points: float, related: Optional[List[str]] = None, detail: Optional[str] = None) -> Dict:
    return {"code": code, "points": round(float(points), 2), "description": detail or describe(code),
            "related": related or []}


@dataclass
class Decision:
    score: float
    level: RiskLevel
    action: Action
    flags: List[str]
    reasons: List[Dict[str, Any]]
    ml_score: Optional[float] = None
    shadow: Optional[Dict[str, Any]] = None
    profile: Dict[str, Any] = field(default_factory=dict)
    customer_warning: Optional[Dict[str, Any]] = None
    session_signals: Optional[Dict[str, Any]] = None
    policy_blocks: List[Dict[str, Any]] = field(default_factory=list)


# ─────────────────────────────── Context signals ───────────────────────────────

def _cutoff(hours: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()


PROFILE_ROW_LIMIT = int(__import__("os").getenv("PROFILE_ROW_LIMIT", "500"))


def behavioural_profile(session: Session, sender_id: str, days: int = 90, limit: Optional[int] = None) -> Dict[str, Any]:
    """The sender's own baseline from their recent history (before this transaction)."""
    limit = limit or PROFILE_ROW_LIMIT
    rows = session.exec(
        select(Transaction.amount, Transaction.receiver_id, Transaction.channel, Transaction.device_fingerprint,
               RiskAssessment.created_at)
        .join(RiskAssessment, RiskAssessment.transaction_id == Transaction.transaction_id)
        .where(Transaction.sender_id == sender_id, RiskAssessment.created_at >= _cutoff(days * 24),
               or_(Transaction.direction != "inflow", Transaction.direction.is_(None)))
        .order_by(RiskAssessment.id.desc())
        .limit(limit)
    ).all()
    amounts = [r[0] for r in rows]
    count = len(amounts)
    mean = sum(amounts) / count if count else 0.0
    std = math.sqrt(sum((a - mean) ** 2 for a in amounts) / count) if count > 1 else 0.0
    return {
        "count": count,
        "mean_amount": round(mean, 2),
        "std_amount": round(std, 2),
        "max_amount": max(amounts) if amounts else 0.0,
        "known_receivers": {r[1] for r in rows},
        "channels": {r[2] for r in rows},
        "devices": {r[3] for r in rows if r[3]},
        # (created_at, amount), newest first: lets velocity and policy windows reuse this query.
        "recent": [(r[4] or "", r[0]) for r in rows],
        # True when every outflow in the look-back fits in ``recent`` (no truncation by ``limit``).
        "complete": count < limit,
    }


def outflow_in_window(profile: Dict[str, Any], since_iso: str) -> Optional[Tuple[int, float]]:
    """(count, total) of the sender's outflows since ``since_iso`` from the profile rows, or None if unknown."""
    recent = profile.get("recent")
    if recent is None:
        return None
    rows = [(ts, amt) for ts, amt in recent if ts >= since_iso]
    if len(rows) == len(recent) and not profile.get("complete", False):
        return None  # the window may extend past the rows we loaded
    return len(rows), float(sum(a for _, a in rows))


def receiver_fan_in(session: Session, receiver_id: str, hours: int, min_amount: float = 0.0) -> int:
    """Distinct *new* senders that paid this receiver inside the window.

    Only first-time relationships count: a shop or utility is paid by many repeat
    customers, while a mule collection account is paid by many strangers at once.
    """
    cutoff = _cutoff(hours)
    base = (
        select(Transaction.sender_id)
        .join(RiskAssessment, RiskAssessment.transaction_id == Transaction.transaction_id)
        .where(Transaction.receiver_id == receiver_id)
    )
    recent = set(session.exec(base.where(RiskAssessment.created_at >= cutoff, Transaction.amount >= min_amount)
                              .distinct()).all())
    if not recent:
        return 0
    earlier = set(session.exec(base.where(RiskAssessment.created_at < cutoff,
                                          Transaction.sender_id.in_(list(recent))).distinct()).all())
    return len(recent - earlier)


def lock_customer(session: Session, account_id: str) -> None:
    """Serialise decisions for one customer until the current database transaction commits.

    Limits that depend on what the customer already sent (new-device cap, 24-hour limit,
    velocity) are otherwise racy: two simultaneous payments would each see the other as
    not yet sent. PostgreSQL advisory locks are per transaction and cost one round trip;
    SQLite already serialises writers.
    """
    bind = session.get_bind()
    if bind.dialect.name != "postgresql":
        return
    from sqlalchemy import text

    from .tenancy import current_tenant

    session.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:k, 0))"),
                    {"k": f"{current_tenant() or ''}:{account_id}"})


def recent_inflows(session: Session, account_id: str, minutes: int) -> Tuple[float, int]:
    """Total received by ``account_id`` inside the window, and from how many distinct payers."""
    row = session.exec(
        select(func.coalesce(func.sum(Transaction.amount), 0.0), func.count(func.distinct(Transaction.sender_id)))
        .join(RiskAssessment, RiskAssessment.transaction_id == Transaction.transaction_id)
        .where(Transaction.receiver_id == account_id, RiskAssessment.created_at >= _cutoff(minutes / 60))
    ).one()
    return float(row[0] or 0.0), int(row[1] or 0)


def inflow_profile(session: Session, account_id: str, days: int = 90, limit: int = 500) -> Dict[str, Any]:
    amounts = [a for a in session.exec(
        select(Transaction.amount)
        .join(RiskAssessment, RiskAssessment.transaction_id == Transaction.transaction_id)
        .where(Transaction.receiver_id == account_id, RiskAssessment.created_at >= _cutoff(days * 24))
        .order_by(RiskAssessment.id.desc()).limit(limit)).all()]
    n = len(amounts)
    mean = sum(amounts) / n if n else 0.0
    std = math.sqrt(sum((a - mean) ** 2 for a in amounts) / n) if n > 1 else 0.0
    return {"count": n, "mean_amount": mean, "std_amount": std}


def paid_before(session: Session, sender_id: str, receiver_id: str) -> bool:
    return session.exec(select(Transaction.transaction_id).where(
        Transaction.sender_id == sender_id, Transaction.receiver_id == receiver_id).limit(1)).first() is not None


def sender_velocity(session: Session, sender_id: str, hours: int) -> int:
    return session.exec(
        select(func.count())
        .select_from(RiskAssessment)
        .join(Transaction, RiskAssessment.transaction_id == Transaction.transaction_id)
        .where(Transaction.sender_id == sender_id, RiskAssessment.created_at >= _cutoff(hours))
    ).one()


# ─────────────────────────────── Model ───────────────────────────────

def ml_probability(txn: Transaction, profile: Dict[str, Any], sender: Optional[AccountProfile]) -> Optional[float]:
    """Fraud probability from the trained model, or None when no model is available."""
    try:
        from .feature_engineering import feature_extractor
        from .ml_pipeline import FEATURE_NAMES, fraud_trainer

        if fraud_trainer.model is None:
            fraud_trainer._load_model()
        if fraud_trainer.model is None:
            return None
        features = feature_extractor.extract_all_features(
            amount=txn.amount, currency=txn.currency, channel=txn.channel,
            timestamp=txn.timestamp or datetime.now(timezone.utc).isoformat(),
            sender_id=txn.sender_id, receiver_id=txn.receiver_id,
            total_txn_count=profile.get("count", 0),
            account_status=(sender.status.value if sender and hasattr(sender.status, "value") else "ACTIVE"),
            location=txn.location, ip_address=txn.ip_address,
            last_known_ip=sender.last_known_ip if sender else None,
            hardware_imei=txn.hardware_imei, device_fingerprint=txn.device_fingerprint,
            last_known_device=sender.last_known_device_id if sender else None,
            is_new_recipient=txn.receiver_id not in profile.get("known_receivers", set()),
            terminal_id=txn.terminal_id,
        )
        vector = [float(features.get(name, 0.0)) for name in FEATURE_NAMES]
        return float(fraud_trainer.predict_proba(vector))
    except Exception as exc:  # A model problem must never block scoring
        logger.warning("ML scoring skipped: %s", exc)
        return None


# ─────────────────────────────── Replay ───────────────────────────────

def needs_full_rerun(rules: Dict[str, Any], candidate: Dict[str, Any]) -> bool:
    """True when the candidate changes a rule that replaying stored reasons can't reproduce."""
    from .rules_engine import REPLAYABLE_RULES

    return any(candidate.get(k) != rules.get(k) for k in candidate if k not in REPLAYABLE_RULES)


def recommend(score: float, rules: Dict[str, Any]) -> Tuple[RiskLevel, Action]:
    if score >= rules["auto_freeze_score"]:
        return RiskLevel.CRITICAL, Action.FREEZE
    if score >= rules["mfa_threshold_score"]:
        return RiskLevel.HIGH, Action.MFA
    if score >= rules["review_threshold_score"]:
        return RiskLevel.MEDIUM, Action.REVIEW
    return RiskLevel.LOW, Action.APPROVE


def stored_reasons(assessment: RiskAssessment) -> List[Dict[str, Any]]:
    if assessment.reasons:
        try:
            return json.loads(assessment.reasons)
        except ValueError:
            pass
    return [_reason(f, LEGACY_POINTS.get(f, 0)) for f in (assessment.flags or "").split(",") if f]


def replay(amount: float, reasons: List[Dict[str, Any]], rules: Dict[str, Any]) -> Tuple[float, RiskLevel, Action]:
    """Re-decide a past transaction under different thresholds.

    Amount bands and decision thresholds are recomputed; other signals keep the
    contribution they had at the time. The ML adjustment is excluded because it
    depends on the model version.
    """
    hard_stop = any(r["code"] in ("ACCOUNT_LOCKED", "BLOCKLIST_MATCH") for r in reasons)
    score = sum(r["points"] for r in reasons if r["code"] not in AMOUNT_CODES | NON_REPLAYABLE)
    if amount >= rules["high_amount_threshold"]:
        score += 40
    elif amount > rules["medium_amount_threshold"]:
        score += 20
    score = max(0.0, min(100.0, score))
    if hard_stop:
        score = max(score, rules["auto_freeze_score"])
    level, action = recommend(score, rules)
    return round(score, 2), level, action


# ─────────────────────────────── Pipeline ───────────────────────────────

class DecisionEngine:
    def __init__(self, scorer: Optional[Scorer] = None):
        self.scorer = scorer or Scorer()

    def decide(self, session: Session, txn: Transaction, rules: Dict[str, Any],
               shadow_rules: Optional[Dict[str, Any]] = None, evaluate_policy: bool = True) -> Decision:
        reasons: List[Dict[str, Any]] = []
        inflow = (getattr(txn, "direction", None) or "outflow") == "inflow"
        lock_customer(session, txn.receiver_id if inflow else txn.sender_id)
        sender = session.get(AccountProfile, txn.sender_id)

        # 1. Hard stop: frozen sender (outflows). A credit to a frozen account is suspicious, not blocked.
        if not inflow and sender and sender.status == AccountStatus.FROZEN:
            reasons.append(_reason("ACCOUNT_LOCKED", 100))
            return self._finish(100.0, reasons, rules, txn, shadow_rules, hard_stop=True)
        if inflow:
            receiver = session.get(AccountProfile, txn.receiver_id)
            if receiver and receiver.status == AccountStatus.FROZEN:
                reasons.append(_reason("CREDIT_TO_FROZEN_ACCOUNT", 30))

        # 2. Lists
        hits = list_service.match([
            (EntityType.ACCOUNT.value, txn.sender_id, "sender"),
            (EntityType.ACCOUNT.value, txn.receiver_id, "receiver"),
            (EntityType.DEVICE.value, txn.device_fingerprint, "device"),
            (EntityType.DEVICE.value, txn.hardware_imei, "device"),
            (EntityType.IP.value, txn.ip_address, "ip"),
            (EntityType.TERMINAL.value, txn.terminal_id, "terminal"),
        ])
        blocked = [h for h in hits if h["list_type"] == ListType.BLOCK.value]
        watched = [h for h in hits if h["list_type"] == ListType.WATCH.value]
        receiver_allowed = any(h["list_type"] == ListType.ALLOW.value and h["role"] == "receiver" for h in hits)

        # 3. Base rules
        _, _, base = self.scorer.calculate_risk_explained(txn, rules)
        for r in base:
            r["description"] = describe(r["code"])
        reasons.extend(base)

        # 4-5. Behavioural profile (also used for velocity, fan-in and the policy windows)
        profile = behavioural_profile(session, txn.sender_id) if not inflow else {
            "count": 0, "mean_amount": 0.0, "std_amount": 0.0, "max_amount": 0.0,
            "known_receivers": {txn.receiver_id} if paid_before(session, txn.sender_id, txn.receiver_id) else set(),
            "channels": set(), "devices": set()}
        if not inflow:
            window = outflow_in_window(profile, _cutoff(rules["velocity_window_hours"]))
            n_recent = window[0] if window else sender_velocity(session, txn.sender_id, rules["velocity_window_hours"])
            if n_recent >= rules["max_transactions_per_window"]:
                reasons.append(_reason("VELOCITY_LIMIT_EXCEEDED", 25))
        if inflow and rules.get("profile_anomaly_enabled", True):
            ip = inflow_profile(session, txn.receiver_id)
            if ip["count"] >= 5 and txn.amount > max(ip["mean_amount"] + 3 * ip["std_amount"], 3 * ip["mean_amount"]) \
                    and txn.amount > 50_000:
                reasons.append(_reason("INFLOW_SPIKE_VS_PROFILE", 15, detail=
                                       f"Incoming amount is {txn.amount / ip['mean_amount']:.1f}x this account's "
                                       f"average receipt of {ip['mean_amount']:,.0f}"))
        if not inflow and rules.get("profile_anomaly_enabled", True):
            n, mean, std = profile["count"], profile["mean_amount"], profile["std_amount"]
            if n >= 5 and txn.amount > max(mean + 3 * std, 2 * mean) and txn.amount > 10_000:
                ratio = txn.amount / mean if mean else 0
                reasons.append(_reason("AMOUNT_SPIKE_VS_PROFILE", 20,
                                       detail=f"Amount is {ratio:.1f}x this customer's average of {mean:,.0f}"))
            if n >= 3 and txn.receiver_id not in profile["known_receivers"] and not receiver_allowed:
                reasons.append(_reason("FIRST_TIME_BENEFICIARY", 10))
            if n >= 5 and txn.channel not in profile["channels"]:
                reasons.append(_reason("NEW_CHANNEL_FOR_CUSTOMER", 5))
            if n >= 3 and txn.device_fingerprint and profile["devices"] and txn.device_fingerprint not in profile["devices"]:
                reasons.append(_reason("NEW_DEVICE_FOR_CUSTOMER", 10))

        # 6. Receiver fan-in (mule collection accounts): only when this is a new relationship
        new_relationship = txn.receiver_id not in profile["known_receivers"]
        min_fan_in = float(rules.get("fan_in_min_amount", 0) or 0)
        if not receiver_allowed and new_relationship and txn.channel != "POS" and txn.amount >= min_fan_in:
            fan_in = receiver_fan_in(session, txn.receiver_id, rules["fan_in_window_hours"], min_fan_in)
            if fan_in + 1 >= rules["mule_fan_in_threshold"]:
                reasons.append(_reason("MULE_FAN_IN_PATTERN", 25,
                                       detail=f"{fan_in + 1} different senders paid this receiver in {rules['fan_in_window_hours']} h"))

        # 6a. Rapid pass-through: money received from others moving straight back out (layering)
        if not inflow and not receiver_allowed:
            received, payers = recent_inflows(session, txn.sender_id, int(rules["pass_through_window_minutes"]))
            if received >= 50_000 and txn.amount >= 0.7 * received:
                reasons.append(_reason("RAPID_PASS_THROUGH", 25 if payers < 3 else 35, detail=
                                       f"NGN {received:,.0f} received from {payers} account{'s' if payers != 1 else ''} "
                                       f"in the last {int(rules['pass_through_window_minutes'])} min; "
                                       f"{txn.amount / received:.0%} of it is being sent on"))

        # 6b. Consortium: parties other banks have reported
        if rules.get("consortium_enabled", True):
            for hit in consortium.lookup([
                ("account", txn.receiver_id, "receiver"),
                ("account", txn.sender_id, "sender"),
                ("device", txn.device_fingerprint, "device"),
            ]):
                if hit["role"] == "receiver" and receiver_allowed:
                    continue
                n_banks = len(hit["reporters"])
                reasons.append(_reason(
                    "CONSORTIUM_REPORTED", min(40, 20 + 10 * (n_banks - 1)),
                    detail=f"{hit['role'].capitalize()} reported as {' / '.join(c.replace('_', ' ') for c in hit['categories'])} "
                           f"by {n_banks} other bank{'s' if n_banks != 1 else ''} (latest {hit['latest'][:10]})"))

        # 7. Screening
        if rules.get("kyc_watchlist_enabled", True):
            try:
                from .kyc_screening import kyc_service

                screen = kyc_service.screen_transaction(txn.sender_id, txn.receiver_id)
                if screen.flags:
                    reasons.append(_reason(screen.flags[0], screen.risk_boost, screen.flags[1:]))
            except Exception as exc:
                logger.warning("KYC screening skipped: %s", exc)
        for hit in watched:
            reasons.append(_reason("WATCHLIST_MATCH", 15,
                                   detail=f"{hit['role'].capitalize()} {hit['value']} is on a watch list"
                                   + (f": {hit['reason']}" if hit.get("reason") else "")))
        if receiver_allowed:
            reasons.append(_reason("ALLOWLISTED_BENEFICIARY", -15))
        for hit in blocked:
            reasons.append(_reason("BLOCKLIST_MATCH", 100,
                                   detail=f"{hit['role'].capitalize()} {hit['value']} is on a block list"
                                   + (f": {hit['reason']}" if hit.get("reason") else "")))

        # 7b. Session and device signals from the bank's app
        signals = None
        if not inflow and rules.get("session_signals_enabled", True):
            if getattr(txn, "session_id", None):
                signals = latest_session_signals(session, txn.session_id, txn.sender_id)
            reasons.extend(session_reasons(signals, {r["code"] for r in reasons}, _reason, rules, txn.channel))

        score = max(0.0, min(100.0, sum(r["points"] for r in reasons)))

        # 8. Model blend
        ml_score = None
        if rules.get("ml_enabled"):
            model_label = "synthetic baseline model"
            try:
                from .model_registry import model_registry

                pred = model_registry.predict(session, txn.amount, txn.timestamp, txn.channel, reasons)
            except Exception as exc:  # a model problem must never block scoring
                logger.warning("Champion model skipped: %s", exc)
                pred = None
            if pred:
                model_label, ml_score = f"model {pred[0]}", pred[1]
            else:
                ml_score = ml_probability(txn, profile, sender)
            weight = float(rules.get("ml_blend_weight", 0.0))
            if ml_score is not None and weight > 0 and not blocked:
                blended = (1 - weight) * score + weight * ml_score * 100
                reasons.append(_reason("ML_MODEL_SIGNAL", blended - score,
                                       detail=f"Fraud probability {ml_score:.0%} from {model_label} (weight {weight:.0%})"))
                score = max(0.0, min(100.0, blended))

        decision = self._finish(score, reasons, rules, txn, shadow_rules, hard_stop=bool(blocked))
        decision.ml_score = ml_score
        decision.profile = {k: v for k, v in profile.items()
                            if k not in ("known_receivers", "channels", "devices", "recent", "complete")}
        decision.session_signals = signals
        if not inflow and rules.get("customer_warnings_enabled", True):
            from .payment_controls import PaymentPreference

            pref = session.get(PaymentPreference, txn.sender_id)
            language = (pref.language if pref and pref.language else None) or (signals or {}).get("language")
            decision.customer_warning = customer_warning(decision.reasons, decision.action.value, language)

        # 8b. Shadow: thresholds-only candidates are replayed; anything touching signal logic is re-run in full.
        if shadow_rules and needs_full_rerun(rules, shadow_rules):
            full = self.decide(session, txn, shadow_rules, None, evaluate_policy=False)
            decision.shadow = {"score": full.score, "level": full.level.value, "action": full.action.value,
                               "method": "full re-run"}

        if not evaluate_policy:
            return decision

        # 9. Policy: CBN instant-payment controls. Not a risk score: a breach holds the payment.
        from .payment_controls import evaluate as policy_blocks

        decision.policy_blocks = policy_blocks(session, txn, rules, None if inflow else profile)
        if decision.policy_blocks:
            # A held payment can't proceed, so a "continue anyway" warning would mislead the customer.
            decision.customer_warning = None
            if decision.action == Action.APPROVE:
                decision.action = Action.REVIEW
        return decision

    def _finish(self, score: float, reasons: List[Dict], rules: Dict, txn: Transaction,
                shadow_rules: Optional[Dict], hard_stop: bool) -> Decision:
        if hard_stop:
            score = max(score, rules["auto_freeze_score"])
        level, action = recommend(score, rules)
        flags = []
        for r in reasons:
            if r["points"] >= 0 or r["code"] == "ALLOWLISTED_BENEFICIARY":
                flags.append(r["code"])
                flags.extend(r.get("related", []))
        shadow = None
        if shadow_rules:
            s_score, s_level, s_action = replay(txn.amount, reasons, shadow_rules)
            shadow = {"score": s_score, "level": s_level.value, "action": s_action.value}
        reasons.sort(key=lambda r: -abs(r["points"]))
        return Decision(round(score, 2), level, action, list(dict.fromkeys(flags)), reasons, shadow=shadow)


decision_engine = DecisionEngine()
