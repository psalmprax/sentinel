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
import threading
import math
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import func, or_
from sqlmodel import Session, select

from .consortium import consortium
from .lists import EntityType, ListType, list_service
from .models import AccountProfile, AccountStatus, Action, RiskAssessment, RiskLevel, Transaction, reporting_amount
from .scorers import Scorer
from .session_intel import SESSION_REASON_TEXT, customer_warning, latest as latest_session_signals, session_reasons
from .tenancy import by_account  # noqa: E402
from .strategic_intelligence import (RobustNoveltyDetector, TemporalFraudGraph, device_consistency,
                                      detect_coached_payment_sequence)

logger = logging.getLogger("sentinel.decisioning")

# Per-worker, per-bank one-minute model cache; source data remains in the tenant-scoped database.
_STRATEGIC_NOVELTY_CACHE: Dict[str, Tuple[float, RobustNoveltyDetector, Dict[str, int], int]] = {}
_STRATEGIC_NOVELTY_CACHE_LOCK = threading.Lock()
_STRATEGIC_NOVELTY_CACHE_MAX_TENANTS = 1024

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
    "RISKY_OPENING_RECEIVING": "Money is arriving at a new account whose opening showed mule-farm signs",
    "RAPID_PASS_THROUGH": "Money just received from others is being sent straight on (mule layering)",
    "CREDIT_TO_FROZEN_ACCOUNT": "Money is arriving at an account that is frozen",
    "INFLOW_SPIKE_VS_PROFILE": "Incoming amount is far above what this account normally receives",
    "SANCTIONS_POTENTIAL_MATCH": "Payer or payee name resembles a sanctions designation: held for compliance review",
    "SANCTIONS_SCREENING_UNAVAILABLE": "Names could not be screened against sanctions lists: held for review",
    "SANCTIONS_LISTS_NOT_LOADED": "No sanctions list is loaded",
    "FX_RATE_UNAVAILABLE": "No exchange rate for this currency: amount rules could not be applied",
    "FX_RATE_STALE": "Converted with an exchange rate older than the allowed age",
    "SCAM_NARRATIVE": "The payment reference uses wording typical of a scam",
    "PAYEE_NAME_MISMATCH": "The payee name doesn't match the account holder",
    "PAYEE_DETAILS_CHANGED": "A payee paid before by name now has different bank details",
    "REFUND_REQUEST_PATTERN": "Sending on money just received from someone else (reversal scam)",
    "ESCALATING_PAYMENTS_NEW_PAYEE": "Repeated, growing payments to a recently added payee",
    "ACCOUNT_DRAIN": "The payment empties most of the account",
    "CRYPTO_ON_RAMP": "Payment to a crypto-asset exchange or wallet provider",
    "CROSS_BORDER_NEW_PAYEE": "First payment to a payee abroad",
    "REQUEST_TO_PAY_NEW_REQUESTER": "Approving a payment request from someone not paid before",
    "SIM_SWAP_RECENT": "The customer's SIM card was changed recently",
    "STRUCTURING_BELOW_THRESHOLD": "Repeated payments just under the reporting threshold (structuring)",
    "DORMANT_ACCOUNT": "A dormant account is moving money again (a common sign of a sold or hired mule account)",
    "DEEPFAKE_MEDIA_DETECTED": "The verification provider found a synthetic face or voice for this account in the last 30 minutes",
    "LIVENESS_FAILED": "The account failed a vendor-signed liveness check in the last 30 minutes",
    "DEGRADED_SHARED_STATE": "Shared counters were unavailable (Redis down), so a larger payment is held for review",
    "CALL_FOR_ACTION_JURISDICTION": "Counterparty in a FATF call-for-action jurisdiction",
    "INCREASED_MONITORING_JURISDICTION": "Counterparty in a FATF increased-monitoring jurisdiction",
    "CORRESPONDENT_IN_CALL_FOR_ACTION_JURISDICTION": "Routed through a bank in a FATF call-for-action jurisdiction",
    "CORRESPONDENT_BIC_ON_WATCHLIST": "Routed through a correspondent bank on the watch list",
    "UETR_MISSING": "Wire without the end-to-end reference (UETR) its message type requires",
    "UETR_MALFORMED": "Wire with a malformed end-to-end reference (UETR)",
    "MERCHANT_BUST_OUT_PATTERN": "A terminal registered this week is processing a reportable volume within an hour",
    "HIGH_RISK_MCC_NEW_TERMINAL": "High-risk merchant category on a terminal registered this month",
    "ESTABLISHED_PAYEE": "Long-standing payee paid similar amounts before",
    "PAYEE_ACCOUNT_NOT_FOUND": "The payee-name check says the account doesn't exist",
    "PAYEE_RISK_HIGH": "The receiving account scores high on a network risk model",
    "FIRST_EVER_CRYPTO_PAYMENT": "The customer's first payment to a crypto-asset provider",
    "INVESTMENT_TO_PERSONAL_ACCOUNT": "An investment payment to a personal account",
    "EARLY_ESCALATION": "Second, much larger payment to a payee first paid this week",
    "ROUND_TRIP_CYCLE": "Money going back round to an account it came from",
    "SCATTER_GATHER_PATTERN": "Several accounts fed by one source all paying the same receiver",
    "FAN_OUT_BURST": "Money split across many new payees in a day",
    "NEW_ACCOUNT_COLLECTING": "A new account collecting money from many new payers",
    "INBOUND_FAN_IN": "Money arriving from many new payers in a day",
    "RECOVERY_HOLD_ACTIVE": "Traced fraud money is held in this account",
    "REFUND_WITHOUT_RECEIPT": "A 'refund' with no matching payment received",
    "IMPERSONATING_PAYEE_NAME": "The payee's name claims to be a bank, support desk or authority",
    "PAYEE_ACCOUNT_LOOKALIKE": "Account number one character off a regular payee's",
    "AT_LIMIT_PAYMENT": "Payment at the customer's maximum limit",
    "DICTATED_PAYEE_DETAILS": "Account details typed as if read out by someone else",
    "HESITATION_ON_PAYMENT": "Long pause on the payment screen",
    "PAYEE_ADDED_IN_SESSION": "Payee added in the same session as the payment",
    "UNSUPERVISED_COHORT_NOVELTY": "Transaction is an extreme outlier against the bank's historical cohort",
    "DEVICE_BEHAVIOUR_RISK": "Device integrity, device reuse or session evidence is anomalous",
    "BEHAVIOURAL_BIOMETRIC_ANOMALY": "Session timing differs from the customer's established behavioural baseline",
    "TEMPORAL_FAN_IN": "Persistent transaction graph shows multiple recent payers converging on one account",
    "TEMPORAL_FAN_OUT": "Persistent transaction graph shows one account rapidly dispersing funds",
    "RECIPROCAL_TRANSFER": "Persistent transaction graph shows a recent reciprocal transfer cycle",
    "TEMPORAL_RAPID_PASS_THROUGH": "Recent graph activity shows funds arriving and being sent onward quickly",
    "TEMPORAL_CLOSED_CYCLE": "Recent directed transfers close a three-account circulation cycle",
    "SESSION_ATTACK_SEQUENCE": "Verified session telemetry shows a pressured new-beneficiary payment sequence",
}

# Codes raised outside this module (scorers, onboarding, card and voice checks), for coverage reports.
# tests/test_global.py checks each one is really raised somewhere in app/.
EXTERNAL_CODES = {"IMPOSSIBLE_TRAVEL", "POSSIBLE_CARD_TESTING", "BLACKLISTED_TERMINAL", "TERMINAL_LOCATION_MISMATCH",
                  "POTENTIAL_AML_LAYERING_PATTERN",
                  "ONBOARDING_VELOCITY_BURST", "THROWAWAY_EMAIL_DOMAIN", "ANONYMOUS_IP_SOURCE",
                  "SIM_SWAP_DETECTED", "BVN_VERIFICATION_FAILED", "SANCTIONED_WALLET_MATCH", "CHAIN_INTEL_HIGH_RISK_WALLET",
                  "HIGH_RISK_CRYPTO_VASP", "KNOWN_MULE_NETWORK_LINK", "BLACKLISTED_IP_GEOGRAPHY", "SANCTIONS_HIT"}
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
    "NEW_DEVICE_LIMIT": "Held: over the new-device limit (instant-payment controls)",
    "NEW_ACCOUNT_LIMIT": "Held: over the new-account limit (instant-payment controls)",
    "INSTANT_TRANSFERS_DISABLED": "Held: customer has switched instant transfers off",
    "INSTANT_LIMIT_EXCEEDED": "Held: over the customer's 24-hour instant limit",
    "NIGHT_LIMIT_EXCEEDED": "Held: over the overnight limit",
}


def describe(code: str) -> str:
    if code.startswith("POLICY:"):
        return POLICY_TEXT.get(code[7:], "Held by payment policy")
    return REASON_TEXT.get(code, code.replace("_", " ").capitalize())


def _reason(code: str, points: float, related: Optional[List[str]] = None, detail: Optional[str] = None,
            evidence: Optional[Dict[str, Any]] = None) -> Dict:
    reason = {"code": code, "points": round(float(points), 2), "description": detail or describe(code),
              "related": related or []}
    # Evidence is deliberately structured and bounded; do not attach raw device,
    # account, phone, name, keystroke or pointer identifiers to a risk explanation.
    if evidence:
        reason["evidence"] = evidence
    return reason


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
    from .clock import now

    return (now() - timedelta(hours=hours)).isoformat()


PROFILE_ROW_LIMIT = int(__import__("os").getenv("PROFILE_ROW_LIMIT", "500"))


def behavioural_profile(session: Session, sender_id: str, days: int = 90, limit: Optional[int] = None) -> Dict[str, Any]:
    """The sender's own baseline from their recent history (before this transaction)."""
    limit = limit or PROFILE_ROW_LIMIT
    rows = session.exec(
        select(reporting_amount(), Transaction.receiver_id, Transaction.channel, Transaction.device_fingerprint,
               Transaction.scored_at)
        .where(Transaction.sender_id == sender_id, Transaction.scored_at >= _cutoff(days * 24),
               or_(Transaction.direction != "inflow", Transaction.direction.is_(None)))
        .order_by(Transaction.scored_at.desc())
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
    One query: the window is a range on (receiver_id, scored_at) and "paid before?" is one probe of
    (sender_id, receiver_id, scored_at) per payer, so a hub's older history is never read.
    """
    from sqlalchemy import and_, exists
    from sqlalchemy.orm import aliased

    cutoff = _cutoff(hours)
    earlier = aliased(Transaction)
    paid_before = exists().where(and_(earlier.sender_id == Transaction.sender_id,
                                      earlier.receiver_id == receiver_id, earlier.scored_at < cutoff))
    return int(session.exec(
        select(func.count(func.distinct(Transaction.sender_id)))
        .where(Transaction.receiver_id == receiver_id, Transaction.scored_at >= cutoff,
               reporting_amount() >= min_amount, ~paid_before)).one() or 0)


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
        select(func.coalesce(func.sum(reporting_amount()), 0.0), func.count(func.distinct(Transaction.sender_id)))
        .where(Transaction.receiver_id == account_id, Transaction.scored_at >= _cutoff(minutes / 60))
    ).one()
    return float(row[0] or 0.0), int(row[1] or 0)


def inflow_profile(session: Session, account_id: str, days: int = 90, limit: int = 500) -> Dict[str, Any]:
    amounts = [a for a in session.exec(
        select(reporting_amount())
        .where(Transaction.receiver_id == account_id, Transaction.scored_at >= _cutoff(days * 24))
        .order_by(Transaction.scored_at.desc()).limit(limit)).all()]
    n = len(amounts)
    mean = sum(amounts) / n if n else 0.0
    std = math.sqrt(sum((a - mean) ** 2 for a in amounts) / n) if n > 1 else 0.0
    return {"count": n, "mean_amount": mean, "std_amount": std}


def paid_before(session: Session, sender_id: str, receiver_id: str) -> bool:
    return session.exec(select(Transaction.transaction_id).where(
        Transaction.sender_id == sender_id, Transaction.receiver_id == receiver_id).limit(1)).first() is not None


def last_activity(session: Session, account_id: str, exclude_txn: str) -> Optional[str]:
    """The latest scored payment in or out of ``account_id`` other than ``exclude_txn`` (ISO), or None."""
    latest = None
    for column in (Transaction.sender_id, Transaction.receiver_id):
        value = session.exec(select(func.max(Transaction.scored_at)).where(
            column == account_id, Transaction.transaction_id != exclude_txn)).one()
        if value and (latest is None or value > latest):
            latest = value
    return latest


def sender_velocity(session: Session, sender_id: str, hours: int) -> int:
    return session.exec(
        select(func.count())
        .select_from(Transaction)
        .where(Transaction.sender_id == sender_id, Transaction.scored_at >= _cutoff(hours))
    ).one()


# ─────────────────────────────── Model ───────────────────────────────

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
    if any(r["code"] in REVIEW_FLOOR_CODES | COMPLIANCE_HOLD_CODES for r in reasons):
        score = max(score, rules["review_threshold_score"])
    level, action = recommend(score, rules)
    level, action = _apply_floors(score, reasons, rules, level, action)
    return round(score, 2), level, action


# Signals that mean the payment could not be assessed properly: never below manual review.
REVIEW_FLOOR_CODES = {"FX_RATE_UNAVAILABLE", "SANCTIONS_SCREENING_UNAVAILABLE", "RECOVERY_HOLD_ACTIVE"}
# Compliance stops: held for an analyst whatever the score. Step-up authentication can't clear them,
# because the customer proving who they are says nothing about who they are paying.
COMPLIANCE_HOLD_CODES = {"SANCTIONS_POTENTIAL_MATCH"}


def _apply_floors(score: float, reasons: List[Dict[str, Any]], rules: Dict[str, Any],
                  level: RiskLevel, action: Action) -> Tuple[RiskLevel, Action]:
    codes = {r["code"] for r in reasons}
    if codes & COMPLIANCE_HOLD_CODES and action != Action.FREEZE:
        return (RiskLevel.HIGH if level in (RiskLevel.LOW, RiskLevel.MEDIUM) else level), Action.REVIEW
    return level, action


def _in_reporting_currency(txn: Transaction, reasons: List[Dict[str, Any]]) -> Transaction:
    """The payment as the rules see it: its amount in the reporting currency.

    Records the converted amount on the stored transaction (``base_amount``), so profiles,
    velocity and fan-in sums compare like with like. With no published rate the amount is
    left as sent and the payment goes to review (FX_RATE_UNAVAILABLE): scoring EUR 9,000
    against naira thresholds would wave it through as small.
    """
    from .fx import fx_service, normalise_code

    conversion = fx_service.convert(txn.amount, txn.currency)
    if conversion is None:
        reasons.append(_reason("FX_RATE_UNAVAILABLE", 0, detail=(
            f"No exchange rate from {normalise_code(txn.currency)} to the reporting currency; amount rules "
            "could not be applied, so the payment needs review. Publish rates at /v1/admin/fx/rates.")))
        return txn
    if isinstance(txn, Transaction):
        txn.base_amount = round(conversion.amount, 4)
        txn.base_currency = conversion.currency
        txn.fx_rate = conversion.rate
    if conversion.rate == 1.0 and normalise_code(txn.currency) == conversion.currency:
        return txn
    if conversion.stale:
        reasons.append(_reason("FX_RATE_STALE", 5, detail=(
            f"Converted at a rate published {conversion.as_of[:16] if conversion.as_of else 'at an unknown time'}, "
            "older than FX_MAX_AGE_HOURS")))
    data = txn.model_dump()
    data.update(amount=conversion.amount, currency=conversion.currency, base_amount=conversion.amount,
                base_currency=conversion.currency, fx_rate=conversion.rate)
    return Transaction(**{k: v for k, v in data.items() if k in Transaction.model_fields})


def _sanctions_reasons(session: Session, txn: Transaction, rules: Dict[str, Any]) -> List[Dict[str, Any]]:
    import os

    from .sanctions import screen_payment

    try:
        hits, loaded = screen_payment(session, txn, float(rules.get("sanctions_match_threshold", 88)))
    except Exception as exc:
        logger.error("Sanctions screening failed: %s", exc)
        hits, loaded = [], None
    if loaded is None or (not loaded and os.getenv("ENV", "development").lower() == "production"):
        return [_reason("SANCTIONS_SCREENING_UNAVAILABLE", 0, detail=(
            "Payer/payee names could not be screened (no sanctions list loaded or screening failed); "
            "held for review. Load lists at /v1/admin/sanctions/lists."))]
    if not loaded:
        return [_reason("SANCTIONS_LISTS_NOT_LOADED", 0, detail="No sanctions list is loaded (development)")]
    out = []
    for hit in hits[:3]:
        out.append(_reason("SANCTIONS_POTENTIAL_MATCH", 40, detail=(
            f"{hit['role'].capitalize()} '{hit['party_name']}' resembles {hit['source']} designation "
            f"'{hit['listed_name']}' (ref {hit['ref']}, {hit['score']:.0f}% similar"
            + (f", {hit['programs']}" if hit.get("programs") else "") + ")")))
    return out


CRYPTO_MCCS = {"6051"}  # quasi-cash, including crypto-asset purchases


def scam_signals(session: Session, txn: Transaction, rules: Dict[str, Any], profile: Dict[str, Any],
                 inflow: bool, receiver_allowed: bool, existing: set) -> List[Dict[str, Any]]:
    """Signals for the scam typologies in app.typologies that the core rules don't already raise."""
    from .fx import money
    from .typologies import NARRATIVE_POINTS, narration_signals

    out: List[Dict[str, Any]] = []
    new_payee = txn.receiver_id not in profile.get("known_receivers", set())

    # Traced fraud money is blocked in this account (funds trace): money leaving it needs review
    if not inflow:
        from .funds_tracer import active_holds

        holds = active_holds(session, txn.sender_id)
        if holds:
            out.append(_reason("RECOVERY_HOLD_ACTIVE", 0, detail=(
                f"{money(sum(h.amount for h in holds))} of traced fraud money is held in this account "
                f"(trace of {holds[0].origin_transaction_id}) until {holds[0].expires_at[:10]}")))

    # Scam wording in the reference, in any of the lexicon's languages (urgency is SOCIAL_ENGINEERING_MARKER)
    narrative_points = 0.0
    for family, words in narration_signals(txn.description):
        if family == "URGENCY":
            continue
        points = min(NARRATIVE_POINTS.get(family, 10), max(0.0, 35 - narrative_points))
        narrative_points += points
        reason = _reason("SCAM_NARRATIVE", points, detail=f"Reference contains '{words}' "
                         f"({family.replace('_', ' ').lower()} scam wording)")
        reason["family"] = family
        out.append(reason)
    if inflow:
        out.extend(_inbound_mule_signals(session, txn, rules))
        return out
    if receiver_allowed:
        return out

    # The bank's own payee-name check (CoP / VoP / NIP name inquiry)
    verdict = getattr(txn, "payee_name_verdict", None)
    if verdict == "NO_MATCH":
        out.append(_reason("PAYEE_NAME_MISMATCH", 30, detail="The name the customer entered doesn't match the "
                           "account holder's name (payee-name check)"))
    elif verdict == "CLOSE_MATCH":
        out.append(_reason("PAYEE_NAME_MISMATCH", 10, detail="The payee name only partly matches the account holder"))
    elif verdict == "ACCOUNT_NOT_FOUND":
        out.append(_reason("PAYEE_ACCOUNT_NOT_FOUND", 30, detail="The payee-name check says this account doesn't "
                           "exist: the details are wrong or were changed by someone else"))

    # Receiving-account risk from a network or consortium model (the strongest early scam signal:
    # it sees the payee's activity across banks, which the sending bank can't)
    payee_risk = getattr(txn, "payee_risk_score", None)
    if payee_risk is not None and payee_risk >= 40:
        points = 35 if payee_risk >= 80 else 20 if payee_risk >= 60 else 10
        out.append(_reason("PAYEE_RISK_HIGH", points, detail=f"The receiving account scores {payee_risk:.0f}/100 "
                           "on the network's receiving-account risk model"))

    # "Refund" with nothing to refund: the 'sent to you by mistake' message was fake (M-Pesa, NIP, UPI)
    narrative_families = {r.get("family") for r in out}
    if "REFUND" in narrative_families:
        week = _cutoff(7 * 24)
        received = session.exec(
            select(func.count()).select_from(Transaction)
            .where(Transaction.receiver_id == txn.sender_id, Transaction.scored_at >= week,
                   or_(Transaction.sender_id == txn.receiver_id,
                       func.abs(reporting_amount() - txn.amount) <= 0.02 * txn.amount))).one()
        if not received:
            out.append(_reason("REFUND_WITHOUT_RECEIPT", 25, detail="A 'refund' or 'reversal', but no matching "
                               "payment arrived this week: the 'sent by mistake' message may be fake"))

    # A payee name that claims to be a bank, support desk or authority
    payee_name = getattr(txn, "receiver_name", None)
    if payee_name:
        from .typologies import impersonation_terms

        claimed = impersonation_terms(payee_name)
        if claimed:
            risky = getattr(txn, "payee_account_type", None) == "personal" or \
                getattr(txn, "initiation", None) == "request_to_pay"
            if risky or new_payee:
                out.append(_reason("IMPERSONATING_PAYEE_NAME", 25 if risky else 10, detail=(
                    f"The payee calls itself '{claimed}'" + (" but it is a personal account" if
                    getattr(txn, "payee_account_type", None) == "personal" else "")
                    + ": banks, support desks and authorities don't collect money this way")))

    # Invoice / mandate redirection: a payee the customer pays by name, now at a different account
    name = getattr(txn, "receiver_name", None)
    if name and new_payee:
        from .sanctions import normalise_name

        wanted = normalise_name(name, entity=True)
        previous = session.exec(
            select(Transaction.receiver_id, Transaction.receiver_name)
            .where(Transaction.sender_id == txn.sender_id, Transaction.receiver_name.is_not(None),
                   Transaction.receiver_id != txn.receiver_id, Transaction.transaction_id != txn.transaction_id)
            .limit(500)).all()
        if wanted and any(normalise_name(n, entity=True) == wanted for _, n in previous):
            out.append(_reason("PAYEE_DETAILS_CHANGED", 35, detail=f"'{name}' has been paid before at a different "
                               "account: the bank details have changed (invoice redirection pattern)"))

    amount_floor = float(rules.get("amount_spike_min_amount", 0) or 0)

    # 'Sent by mistake, please send it back' to someone else: an outflow to a new payee matching a recent inflow
    if new_payee and txn.amount >= amount_floor:
        since = _cutoff(72)
        recent_in = session.exec(
            select(reporting_amount(), Transaction.sender_id)
            .where(Transaction.receiver_id == txn.sender_id, Transaction.scored_at >= since)
            .limit(200)).all()
        if any(abs(a - txn.amount) <= 0.02 * max(a, 1.0) and payer != txn.receiver_id for a, payer in recent_in):
            out.append(_reason("REFUND_REQUEST_PATTERN", 30, detail="This payment matches money just received from "
                               "someone else, but goes to a different account (reversal / overpayment scam)"))

    history = [] if new_payee else session.exec(
        select(reporting_amount(), Transaction.scored_at)
        .where(Transaction.sender_id == txn.sender_id, Transaction.receiver_id == txn.receiver_id)
        .order_by(Transaction.scored_at).limit(200)).all()

    # Romance, investment and task scams: a payee first paid in the last 30 days, and each payment
    # clearly bigger than the one before (chance rises are small; scams grow by half or more)
    if len(history) >= 2 and history[0][1] >= _cutoff(30 * 24):
        amounts = [a for a, _ in history] + [txn.amount]
        tail = amounts[-3:]
        growing = all(b >= 1.25 * a for a, b in zip(tail, tail[1:]))
        total = sum(amounts)
        mean = profile.get("mean_amount") or 0.0
        if growing and total >= max(3 * mean, 3 * amount_floor):
            out.append(_reason("ESCALATING_PAYMENTS_NEW_PAYEE", 25, detail=(
                f"Payment {len(amounts)} to a payee first paid in the last 30 days, each much larger than the last "
                f"({money(total)} in total)")))

    # An established relationship lowers the risk of a large payment (rent to the same landlord):
    # paid at least three times over a month or more, and not much more than before.
    if len(history) >= 3 and history[0][1] < _cutoff(30 * 24) and txn.amount <= 2 * max(a for a, _ in history) \
            and not ({"PAYEE_NAME_MISMATCH", "PAYEE_DETAILS_CHANGED"} & {r["code"] for r in out}):
        out.append(_reason("ESTABLISHED_PAYEE", -15, detail=f"Paid {len(history)} times since "
                           f"{str(history[0][1])[:10]}, for similar amounts"))

    # Structuring: repeated amounts just under the market's reporting threshold
    from .jurisdictions import get_jurisdiction

    limit = float(get_jurisdiction().large_transaction_threshold or 0)
    if limit and 0.9 * limit <= txn.amount < limit:
        near = session.exec(
            select(func.count()).select_from(Transaction)
            .where(Transaction.sender_id == txn.sender_id, Transaction.scored_at >= _cutoff(7 * 24),
                   reporting_amount() >= 0.9 * limit, reporting_amount() < limit)).one()
        if near >= 1:
            out.append(_reason("STRUCTURING_BELOW_THRESHOLD", 25, detail=(
                f"{near + 1} payments in 7 days just under the {money(limit)} reporting threshold")))

    # Emptying the account (safe-account scams, takeover cash-out)
    balance = getattr(txn, "sender_balance", None)
    if balance and balance > 0 and txn.amount >= 0.8 * balance and txn.amount >= amount_floor:
        out.append(_reason("ACCOUNT_DRAIN", 20, detail=f"Moves {txn.amount / balance:.0%} of the available balance"))

    # Crypto on-ramp to a new payee (investment scams, cash-out)
    if (getattr(txn, "vasp_name", None) or (getattr(txn, "mcc", None) or "") in CRYPTO_MCCS) and (
            new_payee or "AMOUNT_SPIKE_VS_PROFILE" in existing):
        out.append(_reason("CRYPTO_ON_RAMP", 15, detail="Payment to a crypto-asset exchange or wallet provider"
                           + (f" ({txn.vasp_name})" if getattr(txn, "vasp_name", None) else "")))

    crypto = bool(getattr(txn, "vasp_name", None) or (getattr(txn, "mcc", None) or "") in CRYPTO_MCCS)
    if crypto:
        earlier_crypto = session.exec(
            select(Transaction.transaction_id).where(
                Transaction.sender_id == txn.sender_id, Transaction.transaction_id != txn.transaction_id,
                or_(Transaction.vasp_name.is_not(None), Transaction.mcc.in_(list(CRYPTO_MCCS)))).limit(1)).first()
        if earlier_crypto is None and profile.get("count", 0) >= 3:
            out.append(_reason("FIRST_EVER_CRYPTO_PAYMENT", 10, detail="The customer's first payment to a crypto-asset "
                               "provider (investment scams often start with one)"))

    # "Investment" money into a personal account: real investment firms use business accounts
    investment_wording = any(r.get("family") == "INVESTMENT" for r in out)
    if getattr(txn, "payee_account_type", None) == "personal" and (investment_wording or crypto):
        out.append(_reason("INVESTMENT_TO_PERSONAL_ACCOUNT", 20, detail="An investment payment to a personal "
                           "account: regulated firms take investments into business accounts"))

    # An account number one character off a regular payee's (lookalike paybill / till, typo-squatted IBAN)
    if new_payee and len(txn.receiver_id) >= 6:
        from rapidfuzz.distance import DamerauLevenshtein

        regulars = session.exec(
            select(Transaction.receiver_id)
            .where(Transaction.sender_id == txn.sender_id, Transaction.receiver_id != txn.receiver_id)
            .group_by(Transaction.receiver_id).having(func.count() >= 2).limit(200)).all()
        twin = next((r for r in regulars if len(r) == len(txn.receiver_id)
                     and DamerauLevenshtein.distance(r, txn.receiver_id) == 1), None)
        if twin:
            out.append(_reason("PAYEE_ACCOUNT_LOOKALIKE", 25, detail=f"This account number is one character "
                               f"different from {twin}, which the customer pays regularly"))

    # Pushed to the limit: coached victims are told to send the most they can in one go
    limit = float(rules.get("instant_limit_individual", 0) or 0)
    if limit and new_payee and 0.95 * limit <= txn.amount <= limit:
        out.append(_reason("AT_LIMIT_PAYMENT", 10, detail="The payment is at the customer's maximum instant limit"))

    # Early escalation: the second, much bigger payment to a payee first paid this week, with an
    # investment context (the third payment is caught by ESCALATING_PAYMENTS_NEW_PAYEE)
    if len(history) == 1 and history[0][1] >= _cutoff(7 * 24) and txn.amount >= 1.5 * history[0][0] and (
            crypto or investment_wording or getattr(txn, "payee_account_type", None) == "personal"
            or (payee_risk or 0) >= 40):
        out.append(_reason("EARLY_ESCALATION", 15, detail=f"Second payment to a payee first paid this week, "
                           f"{txn.amount / max(history[0][0], 1):.1f}x the first"))

    # Laundering motifs (the patterns public AML benchmarks plant): round trips, scatter-gather, fan-out
    if rules.get("graph_motifs_enabled", True):
        out.extend(_motif_signals(session, txn, amount_floor))

    # New payee abroad
    country = getattr(txn, "receiver_country", None)
    if country and new_payee:
        from .jurisdictions import get_jurisdiction

        home = set(get_jurisdiction().countries)
        if home and country not in home:
            out.append(_reason("CROSS_BORDER_NEW_PAYEE", 10, detail=f"First payment to this payee, in {country}"))

    # Approving a payment request from a new requester (UPI collect, Pix cobranca, request-to-pay)
    if getattr(txn, "initiation", None) == "request_to_pay" and new_payee:
        out.append(_reason("REQUEST_TO_PAY_NEW_REQUESTER", 20, detail="The customer is approving a payment request "
                           "from someone they haven't paid before ('approve to receive money' scam)"))

    # Operator SIM-swap check
    if getattr(txn, "sender_phone", None) and rules.get("sim_swap_check_enabled", True):
        from .telco_signals import recent_sim_swap

        check = recent_sim_swap(txn.sender_phone)
        if check["available"] and check["swapped"]:
            points = 40 if (new_payee or "NEW_DEVICE_FOR_CUSTOMER" in existing) else 25
            out.append(_reason("SIM_SWAP_RECENT", points, detail=f"The customer's SIM was changed in the last "
                               f"{check['max_age_hours']} hours (mobile operator)"))
    return out


def _payers(session: Session, account: str, since: str, limit: int = 50) -> List[Tuple[str, float]]:
    return list(session.exec(
        select(Transaction.sender_id, reporting_amount())
        .where(Transaction.receiver_id == account, Transaction.scored_at >= since)
        .order_by(Transaction.scored_at.desc()).limit(limit)).all())


def _payers_many(session: Session, accounts, since: str, limit: int) -> Dict[str, set]:
    """_payers for several accounts in one query: each account's latest `limit` payers (same semantics)."""
    accounts = list(dict.fromkeys(accounts))
    if not accounts:
        return {}
    rank = func.row_number().over(partition_by=Transaction.receiver_id,
                                  order_by=Transaction.scored_at.desc()).label("rank")
    ranked = (select(Transaction.receiver_id.label("account"), Transaction.sender_id.label("payer"), rank)
              .where(Transaction.receiver_id.in_(accounts), Transaction.scored_at >= since)).subquery()
    found: Dict[str, set] = {a: set() for a in accounts}
    for account, payer in session.exec(select(ranked.c.account, ranked.c.payer).where(ranked.c.rank <= limit)).all():
        found[account].add(payer)
    return found


def _motif_signals(session: Session, txn: Transaction, amount_floor: float) -> List[Dict[str, Any]]:
    """Laundering shapes around this payment, from stored payments (bounded queries, 7-day window)."""
    out: List[Dict[str, Any]] = []
    since = _cutoff(7 * 24)
    sender, receiver = txn.sender_id, txn.receiver_id
    payers_of_sender = {p for p, _ in _payers(session, sender, since)}
    # Round trip: the money comes back to whoever sent it (receiver -> sender, or receiver -> X -> sender)
    cycle = receiver in payers_of_sender
    if not cycle:
        middles = list(payers_of_sender)[:20]
        cycle = any(receiver in payers for payers in _payers_many(session, middles, since, 20).values())
    if cycle and txn.amount >= amount_floor:
        out.append(_reason("ROUND_TRIP_CYCLE", 25, detail="Money is going back round to an account it came from "
                           "(a cycle of payments within 7 days: layering)"))
    # Scatter-gather: one source paid several accounts which now all pay the same receiver
    gather_since = _cutoff(72)
    payers_of_receiver = {p for p, _ in _payers(session, receiver, gather_since)} | {sender}
    if len(payers_of_receiver) >= 3:
        sources: Dict[str, int] = {}
        for payers in _payers_many(session, list(payers_of_receiver)[:25], gather_since, 20).values():
            for g in payers:
                if g != receiver:
                    sources[g] = sources.get(g, 0) + 1
        top = max(sources.values(), default=0)
        if top >= 3:
            out.append(_reason("SCATTER_GATHER_PATTERN", 30, detail=f"{top} accounts paid by one source are all paying "
                               "this receiver within 72 hours (scatter-gather layering)"))
    # Fan-out burst: splitting money across many new payees in a day
    day = _cutoff(24)
    recent = session.exec(
        select(Transaction.receiver_id)
        .where(Transaction.sender_id == sender, Transaction.scored_at >= day).distinct().limit(100)).all()
    targets = set(recent) | {receiver}
    if len(targets) >= 6:
        older = set(session.exec(
            select(Transaction.receiver_id)
            .where(Transaction.sender_id == sender, Transaction.scored_at < day,
                   Transaction.receiver_id.in_(list(targets))).distinct()).all())
        new_targets = targets - older
        if len(new_targets) >= 6:
            out.append(_reason("FAN_OUT_BURST", 20, detail=f"Paid {len(new_targets)} new payees in 24 hours "
                               "(splitting money across accounts)"))
    return out


def _inbound_mule_signals(session: Session, txn: Transaction, rules: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Receiving-bank checks on money arriving for our customer. Mule accounts pass money on within
    hours, so they must be caught on the inbound payment itself."""
    from .payment_controls import PaymentPreference

    out: List[Dict[str, Any]] = []
    account = txn.receiver_id
    day = _cutoff(24)
    payers = _payers(session, account, day, 200)
    distinct = {p for p, _ in payers} | {txn.sender_id}
    known = set(session.exec(
        select(Transaction.sender_id)
        .where(Transaction.receiver_id == account, Transaction.scored_at < day,
               Transaction.sender_id.in_(list(distinct))).distinct()).all())
    new_payers = distinct - known
    from .onboarding_intel import RISKY_OPENING_SCORE, opening_risk

    pref = by_account(session, PaymentPreference, account)
    young = bool(pref and pref.opened_at and pref.opened_at >= _cutoff(90 * 24))
    opening = opening_risk(session, account) if young else None
    if opening and opening["score"] >= RISKY_OPENING_SCORE:
        out.append(_reason("RISKY_OPENING_RECEIVING", 20, detail=(
            f"Money is arriving at an account opened {opening['opened_at'][:10]} whose opening was flagged "
            f"({', '.join(opening['flags'][:3]) or 'high risk'})")))
    received = sum(a for _, a in payers) + txn.amount
    if young and len(new_payers) >= 3 and received >= float(rules.get("pass_through_min_amount", 0) or 0):
        # Enough on its own for review (30 at three new payers, the default review threshold), more with each
        # further stranger. At a flat 25 it reached review only with another signal on top.
        points = min(45, 30 + 5 * (len(new_payers) - 3))
        out.append(_reason("NEW_ACCOUNT_COLLECTING", points, detail=f"An account opened in the last 90 days has received "
                           f"money from {len(new_payers)} new payers today: the shape of a mule account"))
    elif len(new_payers) >= 5:
        out.append(_reason("INBOUND_FAN_IN", 15, detail=f"Money from {len(new_payers)} new payers in 24 hours"))
    return out


# ─────────────────────────────── Pipeline ───────────────────────────────

GRAPH_MOTIF_CORROBORATORS = {
    # High fan-in is common for shops and utilities. Require independent customer,
    # account-opening, network or prior-fraud evidence before it affects a score.
    "TEMPORAL_FAN_IN": {
        "CONSORTIUM_REPORTED", "KNOWN_MULE_NETWORK_LINK", "KNOWN_FRAUD_ACCOUNT",
        "RISKY_OPENING_RECEIVING", "PAYEE_RISK_HIGH", "DORMANT_ACCOUNT",
    },
    "TEMPORAL_FAN_OUT": {
        "RAPID_PASS_THROUGH", "ACCOUNT_DRAIN", "CONSORTIUM_REPORTED",
        "KNOWN_FRAUD_ACCOUNT", "POTENTIAL_AML_LAYERING_PATTERN",
    },
    "TEMPORAL_RAPID_PASS_THROUGH": {
        "RAPID_PASS_THROUGH", "CONSORTIUM_REPORTED", "KNOWN_MULE_NETWORK_LINK",
        "KNOWN_FRAUD_ACCOUNT", "POTENTIAL_AML_LAYERING_PATTERN",
    },
    "TEMPORAL_CLOSED_CYCLE": {
        "ROUND_TRIP_CYCLE", "CONSORTIUM_REPORTED", "KNOWN_FRAUD_ACCOUNT",
        "POTENTIAL_AML_LAYERING_PATTERN",
    },
    "RECIPROCAL_TRANSFER": {
        "ROUND_TRIP_CYCLE", "CONSORTIUM_REPORTED", "KNOWN_FRAUD_ACCOUNT",
    },
}


def graph_motif_corroboration(code: str, existing_reason_codes: set[str]) -> List[str]:
    """Return independent non-graph reasons needed before a temporal motif adds score."""
    required = GRAPH_MOTIF_CORROBORATORS.get(code, set())
    return sorted(required.intersection(existing_reason_codes))


def graph_motif_score(code: str, mode: str, existing_reason_codes: set[str]) -> Tuple[int, List[str]]:
    """Topology-only events are evidence leads; only independently corroborated motifs score."""
    corroborators = graph_motif_corroboration(code, existing_reason_codes)
    proposed = (12 if code in {"RECIPROCAL_TRANSFER", "TEMPORAL_CLOSED_CYCLE"}
                else 6 if code == "TEMPORAL_RAPID_PASS_THROUGH" else 8)
    return (proposed if mode == "score" and corroborators else 0), corroborators


def _strategic_discovery_reasons(session: Session, txn: Transaction, profile: Dict[str, Any],
                                 signals: Optional[Dict[str, Any]], inflow: bool,
                                 rules: Optional[Dict[str, Any]] = None,
                                 existing_reason_codes: Optional[set[str]] = None) -> List[Dict[str, Any]]:
    """Tenant-scoped, abstention-first novelty, device and persistent temporal-graph signals."""
    from .clock import now
    from .tenancy import current_tenant

    out: List[Dict[str, Any]] = []
    rules = rules or {}
    existing_reason_codes = existing_reason_codes or set()
    # New strategic detectors default to shadow-only. A bank must explicitly opt a
    # detector into score mode after calibration and approval.
    def detector_mode(name: str) -> str:
        value = str(rules.get(f"{name}_mode", "shadow")).lower()
        return value if value in {"off", "shadow", "score"} else "shadow"

    novelty_mode = detector_mode("strategic_novelty")
    device_mode = detector_mode("strategic_device")
    graph_mode = detector_mode("strategic_graph")
    sequence_mode = detector_mode("strategic_sequence")
    tenant = current_tenant()
    # A missing tenant context is the supported single-bank deployment, not an unavailable signal.
    tenant_key = str(tenant or "__single_tenant__")

    # Discover cohort-level outliers without labels. Use only prior scored transactions;
    # do not let the candidate transaction contaminate its own reference distribution.
    try:
        if novelty_mode == "off":
            raise StopIteration
        from .models import Transaction, reporting_amount
        cutoff = (now() - timedelta(days=90)).isoformat()
        import time
        from collections import Counter
        global _STRATEGIC_NOVELTY_CACHE
        with _STRATEGIC_NOVELTY_CACHE_LOCK:
            cache = _STRATEGIC_NOVELTY_CACHE.get(tenant_key)
        if cache is None or time.monotonic() - cache[0] > 60:
            rows = session.exec(
                select(reporting_amount(), Transaction.timestamp, Transaction.channel)
                .where(Transaction.scored_at >= cutoff)
                .order_by(Transaction.scored_at.desc()).limit(5000)
            ).all()
            channel_counts = Counter(str(ch or "").strip().lower() for _, _, ch in rows)
            cohort_size = len(rows)
            def features(amount: float, timestamp: Optional[str], channel: Optional[str]) -> Dict[str, float]:
                try:
                    stamp = datetime.fromisoformat(str(timestamp or "").replace("Z", "+00:00"))
                    hour = stamp.hour + stamp.minute / 60.0
                except (TypeError, ValueError):
                    hour = 12.0
                channel_key = str(channel or "").strip().lower()
                channel_rarity = math.log((cohort_size + 1.0) / (channel_counts.get(channel_key, 0) + 1.0))
                return {"log_amount": math.log1p(max(0.0, float(amount or 0.0))),
                        "hour_sin": math.sin(2.0 * math.pi * hour / 24.0),
                        "hour_cos": math.cos(2.0 * math.pi * hour / 24.0),
                        "channel_rarity": channel_rarity}
            history = [features(a, ts, ch) for a, ts, ch in rows]
            detector = RobustNoveltyDetector(min_rows=30, z_threshold=4.5).fit(history)
            built = (time.monotonic(), detector, dict(channel_counts), cohort_size)
            with _STRATEGIC_NOVELTY_CACHE_LOCK:
                # A bank may have been idle for a long time; expire old entries on each
                # rebuild, then enforce a hard per-worker tenant cap to bound memory.
                for stale_key in [
                    key for key, value in _STRATEGIC_NOVELTY_CACHE.items()
                    if built[0] - value[0] > 300
                ]:
                    _STRATEGIC_NOVELTY_CACHE.pop(stale_key, None)
                if tenant_key not in _STRATEGIC_NOVELTY_CACHE and (
                    len(_STRATEGIC_NOVELTY_CACHE) >= _STRATEGIC_NOVELTY_CACHE_MAX_TENANTS
                ):
                    oldest_key = min(
                        _STRATEGIC_NOVELTY_CACHE,
                        key=lambda key: _STRATEGIC_NOVELTY_CACHE[key][0],
                    )
                    _STRATEGIC_NOVELTY_CACHE.pop(oldest_key, None)
                _STRATEGIC_NOVELTY_CACHE[tenant_key] = built
        else:
            detector, channel_counts, cohort_size = cache[1], cache[2], cache[3]
        def current_features(amount: float, timestamp: Optional[str], channel: Optional[str]) -> Dict[str, float]:
            try:
                stamp = datetime.fromisoformat(str(timestamp or "").replace("Z", "+00:00"))
                hour = stamp.hour + stamp.minute / 60.0
            except (TypeError, ValueError):
                hour = 12.0
            channel_key = str(channel or "").strip().lower()
            channel_rarity = math.log((cohort_size + 1.0) / (channel_counts.get(channel_key, 0) + 1.0))
            return {"log_amount": math.log1p(max(0.0, float(amount or 0.0))),
                    "hour_sin": math.sin(2.0 * math.pi * hour / 24.0),
                    "hour_cos": math.cos(2.0 * math.pi * hour / 24.0),
                    "channel_rarity": channel_rarity}
        novelty = detector.score(current_features(txn.amount, txn.timestamp, txn.channel))
        if novelty_mode != "off" and novelty.available and novelty.unusual_features and novelty.score >= 80:
            points = 8 if novelty_mode == "score" else 0
            out.append(_reason("UNSUPERVISED_COHORT_NOVELTY", points,
                               detail="Unusual transaction features versus the bank's prior 90-day cohort "
                                      f"({', '.join(novelty.unusual_features)}; novelty {novelty.score:.0f}/100). "
                                      "Requires corroboration; not a standalone fraud verdict.",
                               evidence={"detector": "robust_cohort_novelty_v1",
                                         "reference_window_days": 90, "reference_rows": cohort_size,
                                         "unusual_features": list(novelty.unusual_features),
                                         "novelty_score": novelty.score}))
    except StopIteration:
        pass
    except Exception as exc:
        logger.warning("Cohort novelty unavailable; abstaining: %s", exc)

    # Device/session evidence is sourced from the bank's own app and the bank-keyed device identifier.
    try:
        if not inflow and device_mode != "off":
            integrity = (signals or {}).get("integrity") or {}
            if not isinstance(integrity, dict):
                integrity = {}
            # Only a verifier-issued integrity result is an attestation; a client boolean
            # named device_attested is not trusted.
            device_attested = integrity.get("verified") is True
            device_signals = {
                "device_token": getattr(txn, "device_fingerprint", None) or (signals or {}).get("_device_id"),
                "integrity_failed": device_attested and (
                    integrity.get("device_integrity") is False
                    or integrity.get("app_recognized") is False
                ),
                "rooted": device_attested and (signals or {}).get("rooted") is True,
                "emulator": device_attested and (signals or {}).get("emulator") is True,
                "automation": device_attested and (signals or {}).get("automation") is True,
                "remote_access": device_attested and (signals or {}).get("remote_access") is True,
                "screen_sharing": device_attested and (signals or {}).get("screen_sharing") is True,
            }
            shared = 1
            if device_signals["device_token"]:
                shared = int(session.exec(
                    select(func.count(func.distinct(Transaction.sender_id)))
                    .where(Transaction.device_fingerprint == device_signals["device_token"])
                ).one() or 1)
            device = device_consistency(device_signals, profile.get("devices", set()), shared)
            if device.reasons:
                points = min(18, max(4, round(device.score * 0.20)))
                if device_mode == "shadow":
                    points = 0
                out.append(_reason("DEVICE_BEHAVIOUR_RISK", points,
                                   related=list(device.reasons),
                                   detail="Device/session integrity and reuse signals: " + ", ".join(device.reasons),
                                   evidence={"detector": "device_consistency_v1",
                                             "attestation_verified": device_attested,
                                             "distinct_accounts_on_device": shared,
                                             "signals": list(device.reasons)}))

            # Reuse the bank's existing multi-session behavioural baseline. Session SDK sends
            # timing summaries; raw keystrokes or pointer paths are never collected here.
            typing = (signals or {}).get("typing") or {}
            if device_attested and isinstance(typing, dict) and typing.get("mean_interval_ms") is not None:
                from .behavioral_biometrics import behavioral_biometrics
                behavioural = behavioral_biometrics.analyze(
                    txn.sender_id,
                    {"keystroke_flight_ms": [typing["mean_interval_ms"]]},
                )
                if behavioural.get("available") and behavioural.get("risk_score", 0) >= 40:
                    points = min(12, max(5, round(behavioural["risk_score"] * 0.12)))
                    if device_mode == "shadow":
                        points = 0
                    out.append(_reason(
                        "BEHAVIOURAL_BIOMETRIC_ANOMALY", points,
                        related=behavioural.get("flags", []),
                        detail="Session timing deviates from the customer's established multi-session "
                               f"behavioural baseline (risk {behavioural['risk_score']:.1f}/100).",
                        evidence={"detector": "verified_behavioural_timing_v1",
                                  "attestation_verified": True,
                                  "risk_score": float(behavioural["risk_score"]),
                                  "flags": list(behavioural.get("flags", []))},
                    ))
    except Exception as exc:
        logger.warning("Device intelligence unavailable; abstaining: %s", exc)

    # Ordered session flow: event offsets are client supplied, so require a verifier-issued
    # attestation, a tightly bounded schema and a second pressure/coaching signal.
    try:
        if sequence_mode != "off":
            sequence_evidence = detect_coached_payment_sequence(signals or {})
            if sequence_evidence:
                sequence_corroborators = sorted({
                    "SCAM_COACHING_PATTERN", "DICTATED_PAYEE_DETAILS",
                    "HESITATION_ON_PAYMENT", "REMOTE_ACCESS_TOOL", "SCREEN_BEING_SHARED",
                }.intersection(existing_reason_codes))
                points = 8 if sequence_mode == "score" and sequence_corroborators else 0
                sequence_evidence["corroborating_reason_codes"] = sequence_corroborators
                sequence_evidence["corroborated"] = bool(sequence_corroborators)
                out.append(_reason(
                    "SESSION_ATTACK_SEQUENCE", points,
                    related=sequence_corroborators,
                    detail="Verifier-backed event ordering shows a new beneficiary was added, "
                           "details entered, authentication completed and payment submitted "
                           "within five minutes, alongside independent pressure/coaching evidence.",
                    evidence=sequence_evidence,
                ))
    except Exception as exc:
        logger.warning("Session sequence detector unavailable; abstaining: %s", exc)

    # Query only the sender/receiver neighbourhood relevant to this payment. The former
    # full-graph replay rebuilt counters by rescanning every accumulated edge and could
    # approach O(E^2) on every score. These indexed, bounded queries feed an O(E) builder.
    try:
        if graph_mode == "off":
            raise StopIteration
        from .graph_store import GraphEdge
        edge_limit = max(100, min(20_000, int(__import__("os").getenv(
            "STRATEGIC_GRAPH_EDGE_LIMIT", "5000"))))
        graph_cutoff = (now() - timedelta(days=7)).isoformat()
        relevant_edges = session.exec(
            select(GraphEdge).where(
                GraphEdge.created_at >= graph_cutoff,
                or_(
                    GraphEdge.receiver == txn.receiver_id,
                    GraphEdge.sender == txn.sender_id,
                    GraphEdge.receiver == txn.sender_id,
                    GraphEdge.sender == txn.receiver_id,
                ),
            ).order_by(GraphEdge.created_at.desc()).limit(edge_limit)
        ).all()
        graph = TemporalFraudGraph(
            max_edges=edge_limit,
            window_seconds=7 * 86400,
            fan_in_threshold=int(rules.get("strategic_graph_fan_in_threshold", 5)),
            fan_out_threshold=int(rules.get("strategic_graph_fan_out_threshold", 5)),
        )
        graph_truncated = len(relevant_edges) >= edge_limit
        if graph_truncated:
            logger.warning("Strategic graph neighbourhood reached edge cap (%s); motifs may be incomplete",
                           edge_limit)
        graph.add_many(tenant_key, relevant_edges)
        # Use server observation time for the candidate event; client timestamps can be
        # stale or out of order and must not extend or reorder the intelligence window.
        graph_signals = graph.add(tenant_key, txn.sender_id, txn.receiver_id,
                                  now().timestamp(), txn.transaction_id)
        for signal in graph_signals:
            if (signal.code == "TEMPORAL_RAPID_PASS_THROUGH"
                    and float(txn.amount or 0.0) < float(rules.get("pass_through_min_amount", 50_000))):
                continue
            # Topology alone is only a lead. Shops, utilities and payroll hubs naturally
            # produce fan-in; even score mode requires a separate existing fraud signal.
            points, corroborating_codes = graph_motif_score(
                signal.code, graph_mode, existing_reason_codes
            )
            out.append(_reason(signal.code, points,
                               detail=f"Recent transaction neighbourhood found {signal.code.lower()} "
                                      f"({signal.count} distinct linked counterparties/edges).",
                               evidence={"detector": "temporal_graph_v1", "motif": signal.code,
                                         "distinct_counterparties_or_edges": signal.count,
                                         "window_seconds": signal.window_seconds,
                                         "history_edge_cap": edge_limit,
                                         "history_truncated": graph_truncated,
                                         "corroborated": bool(corroborating_codes),
                                         "corroborating_reason_codes": corroborating_codes}))
    except StopIteration:
        pass
    except Exception as exc:
        logger.warning("Persistent temporal graph analysis unavailable; abstaining: %s", exc)
    return out



class DecisionEngine:
    def __init__(self, scorer: Optional[Scorer] = None):
        self.scorer = scorer or Scorer()

    def decide(self, session: Session, txn: Transaction, rules: Dict[str, Any],
               shadow_rules: Optional[Dict[str, Any]] = None, evaluate_policy: bool = True) -> Decision:
        reasons: List[Dict[str, Any]] = []
        txn = _in_reporting_currency(txn, reasons)
        inflow = (getattr(txn, "direction", None) or "outflow") == "inflow"
        lock_customer(session, txn.receiver_id if inflow else txn.sender_id)
        sender = by_account(session, AccountProfile, txn.sender_id)

        # 1. Hard stop: frozen sender (outflows). A credit to a frozen account is suspicious, not blocked.
        if not inflow and sender and sender.status == AccountStatus.FROZEN:
            reasons.append(_reason("ACCOUNT_LOCKED", 100))
            return self._finish(100.0, reasons, rules, txn, shadow_rules, hard_stop=True)
        if inflow:
            receiver = by_account(session, AccountProfile, txn.receiver_id)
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
        # Dormant account moving money again (our customer: the payer, or the payee for an inflow)
        own = txn.receiver_id if inflow else txn.sender_id
        last = last_activity(session, own, txn.transaction_id)
        if last and last < _cutoff(int(rules.get("dormant_account_days", 180)) * 24):
            from .clock import now as clock_now

            try:
                seen = datetime.fromisoformat(str(last).replace("Z", "+00:00"))
                seen = seen if seen.tzinfo else seen.replace(tzinfo=timezone.utc)
                detail = f"No payments in or out for {(clock_now() - seen).days} days"
            except ValueError:
                detail = None
            reasons.append(_reason("DORMANT_ACCOUNT", 20, detail=detail))
        if inflow and rules.get("profile_anomaly_enabled", True):
            ip = inflow_profile(session, txn.receiver_id)
            if ip["count"] >= 5 and txn.amount > max(ip["mean_amount"] + 3 * ip["std_amount"], 3 * ip["mean_amount"]) \
                    and txn.amount > rules["inflow_spike_min_amount"]:
                reasons.append(_reason("INFLOW_SPIKE_VS_PROFILE", 15, detail=
                                       f"Incoming amount is {txn.amount / ip['mean_amount']:.1f}x this account's "
                                       f"average receipt of {ip['mean_amount']:,.0f}"))
        if not inflow and rules.get("profile_anomaly_enabled", True):
            n, mean, std = profile["count"], profile["mean_amount"], profile["std_amount"]
            if n >= 5 and txn.amount > max(mean + 3 * std, 2 * mean) and txn.amount > rules["amount_spike_min_amount"]:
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
            if received >= rules["pass_through_min_amount"] and txn.amount >= 0.7 * received:
                from .fx import money

                reasons.append(_reason("RAPID_PASS_THROUGH", 25 if payers < 3 else 35, detail=
                                       f"{money(received)} received from {payers} account{'s' if payers != 1 else ''} "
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
                # Network score 0-100 (confidence, category, age, reporter track record) -> up to 40 points
                points = round(40 * hit["score"] / 100)
                if points < 5:
                    continue                                   # old or discredited reports alone add nothing
                reasons.append(_reason(
                    "CONSORTIUM_REPORTED", points,
                    detail=f"{hit['role'].capitalize()} reported as {' / '.join(c.replace('_', ' ') for c in hit['categories'])} "
                           f"by {n_banks} other bank{'s' if n_banks != 1 else ''} (latest {hit['latest'][:10]}; "
                           f"network score {hit['score']}/100)"))

        # 6c. Scam typology signals (each needs data the bank may or may not send; skipped when absent)
        if rules.get("scam_signals_enabled", True):
            reasons.extend(scam_signals(session, txn, rules, profile, inflow, receiver_allowed,
                                        {r["code"] for r in reasons}))

        # 7. Screening: payer and payee names against the sanctions lists (account-level PEP / sanctions /
        #    known-fraud screening runs in the base rules, step 3)
        if rules.get("sanctions_screening_enabled", True) and (getattr(txn, "sender_name", None)
                                                              or getattr(txn, "receiver_name", None)):
            reasons.extend(_sanctions_reasons(session, txn, rules))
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

        # 7c. Independent discovery, device intelligence and persistent temporal graph motifs.
        if rules.get("strategic_intelligence_enabled", True):
            reasons.extend(_strategic_discovery_reasons(
                session, txn, profile, signals, inflow, rules,
                existing_reason_codes={reason["code"] for reason in reasons},
            ))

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
            # Only the governed, outcome-trained champion affects decisions (one ML path since 2.10).
            ml_score = None
            if pred:
                model_label, ml_score = f"model {pred[0]}", pred[1]
            weight = float(rules.get("ml_blend_weight", 0.0))
            if ml_score is not None and weight > 0 and not blocked:
                blended = (1 - weight) * score + weight * ml_score * 100
                reasons.append(_reason("ML_MODEL_SIGNAL", blended - score,
                                       detail=f"Fraud probability {ml_score:.0%} from {model_label} (weight {weight:.0%})"))
                score = max(0.0, min(100.0, blended))

        # Degraded mode (app.degraded_mode): live decisions only, never backtests or shadow replays.
        if evaluate_policy:
            from . import degraded_mode

            score, degraded = degraded_mode.adjust(score, txn.amount, txn.currency, rules["review_threshold_score"])
            if degraded:
                reasons.append(_reason(degraded["code"], degraded["points"], related=degraded["related"]))

        decision = self._finish(score, reasons, rules, txn, shadow_rules, hard_stop=bool(blocked))
        decision.ml_score = ml_score
        decision.profile = {k: v for k, v in profile.items()
                            if k not in ("known_receivers", "channels", "devices", "recent", "complete")}
        decision.session_signals = signals
        if not inflow and rules.get("customer_warnings_enabled", True):
            from .payment_controls import PaymentPreference

            pref = by_account(session, PaymentPreference, txn.sender_id)
            language = (pref.language if pref and pref.language else None) or (signals or {}).get("language")
            from .warning_lab import assign

            decision.customer_warning = assign(customer_warning(decision.reasons, decision.action.value, language),
                                               txn.sender_id)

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
        if any(r["code"] in REVIEW_FLOOR_CODES | COMPLIANCE_HOLD_CODES for r in reasons):
            score = max(score, rules["review_threshold_score"])
        level, action = recommend(score, rules)
        level, action = _apply_floors(score, reasons, rules, level, action)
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
