"""Runtime-configurable risk rules.

Rules live in the ``systemrule`` table so analysts can tune the engine from the
console without a deployment. Values are stored as strings and parsed here with
type and range validation. Reads are cached for a few seconds and the cache is
invalidated on every update, so changes apply on the next scored transaction.
"""
import os
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional, Union

from sqlmodel import Session, select

from .models import SystemRule

Number = Union[int, float]


@dataclass(frozen=True)
class RuleSpec:
    key: str
    default: Any
    kind: type
    description: str
    category: str
    minimum: Optional[Number] = None
    maximum: Optional[Number] = None
    unit: str = ""   # "money" = the reporting currency (shown as e.g. EUR in the console)


# Rules whose effect can be recomputed exactly from stored reason codes (backtests replay these).
REPLAYABLE_RULES = {
    "high_amount_threshold", "medium_amount_threshold", "review_threshold_score", "mfa_threshold_score",
    "auto_freeze_score", "auto_freeze_enabled", "alert_publish_score", "auto_alert_score",
    "investigation_sla_minutes", "notification_sms_enabled", "notification_email_enabled", "audit_sample_rate",
    "customer_warnings_enabled",
}

def _env_amount(name: str, default: int) -> Union[int, float]:
    """A market's starting threshold from the environment (whole numbers stay ints, as stored)."""
    try:
        value = float(os.getenv(name, default))
    except ValueError:
        return default
    return int(value) if value.is_integer() else value


# Money rules overridable per deployment through the environment (these win over the pack).
_ENV_OVERRIDES = {"high_amount_threshold": "SCORING_HIGH_VALUE_THRESHOLD",
                  "medium_amount_threshold": "SCORING_SUBSTANTIAL_THRESHOLD"}


# Defaults reproduce the engine's historical hard-coded behaviour exactly.
RULE_SPECS: Dict[str, RuleSpec] = {
    spec.key: spec
    for spec in [
        # Built-in defaults are the Nigerian (NGN) values. Every other market's pack supplies its own
        # starting points (JurisdictionPack.rule_defaults) and analysts tune them live.
        RuleSpec("high_amount_threshold", 1_000_000, float,
                 "Amount at or above which HIGH_VALUE_TRANSACTION (+40) is raised", "scoring", 0, 1e12, "money"),
        RuleSpec("medium_amount_threshold", 500_000, float,
                 "Amount above which SUBSTANTIAL_AMOUNT (+20) is raised", "scoring", 0, 1e12, "money"),
        RuleSpec("review_threshold_score", 30, float,
                 "Score at or above which a transaction is sent to manual review", "scoring", 0, 100, "pts"),
        RuleSpec("mfa_threshold_score", 50, float,
                 "Score at or above which step-up MFA is required", "scoring", 0, 100, "pts"),
        RuleSpec("auto_freeze_score", 80, float,
                 "Score at or above which the action is ACCOUNT_FREEZE", "scoring", 0, 100, "pts"),
        RuleSpec("auto_freeze_enabled", False, bool,
                 "Automatically freeze the sender profile when a transaction reaches the freeze threshold",
                 "scoring"),
        RuleSpec("inbound_restrict_enabled", False, bool,
                 "Restrict debits (Post-No-Debit) on an account receiving money like a mule, so the funds stay "
                 "recoverable while it is investigated", "scoring"),
        RuleSpec("inbound_restrict_score", 60, float,
                 "Score of an incoming payment, with mule signals, at or above which its receiver is restricted",
                 "scoring", 0, 100, "pts"),
        RuleSpec("alert_publish_score", 20, float,
                 "Score above which a risk event is published to the streaming bus", "scoring", 0, 100, "pts"),
        RuleSpec("dormant_account_days", 180, int,
                 "An account with no payments in or out for this long counts as dormant when it moves money again",
                 "velocity", 30, 3650, "days"),
        RuleSpec("velocity_window_hours", 24, int,
                 "Look-back window for per-sender transaction velocity", "velocity", 1, 720, "h"),
        RuleSpec("max_transactions_per_window", 10, int,
                 "Transactions per sender inside the window before VELOCITY_LIMIT_EXCEEDED (+25)",
                 "velocity", 1, 100_000, "txns"),
        RuleSpec("profile_anomaly_enabled", True, bool,
                 "Compare each transaction with the sender's own history (amount spikes, first-time beneficiaries, new channels)",
                 "behaviour"),
        RuleSpec("mule_fan_in_threshold", 8, int,
                 "Distinct senders paying one receiver inside the window before MULE_FAN_IN_PATTERN (+25)",
                 "behaviour", 2, 10_000, "senders"),
        RuleSpec("fan_in_min_amount", 10_000, float,
                 "Only payments of at least this amount count towards fan-in (a corner shop's many small new "
                 "customers are not a collection account)", "behaviour", 0, 1e9, "money"),
        RuleSpec("audit_sample_rate", 0.0, float,
                 "Share of low-risk payments sent to the queue as a random quality-control sample, so analysts "
                 "label fraud the rules miss (recommended 0.005 once analysts have capacity)", "workflow", 0, 0.1, "ratio"),
        RuleSpec("fan_in_window_hours", 24, int,
                 "Look-back window for receiver fan-in (mule collection accounts)", "behaviour", 1, 720, "h"),
        RuleSpec("cbn_ip_controls_enabled", True, bool,
                 "Enforce instant-payment controls: device binding, new-device and new-account caps, customer "
                 "opt-out and instant limits (mandatory CBN rules in Nigeria; good practice elsewhere)", "policy"),
        RuleSpec("new_device_limit_amount", 20_000, float,
                 "Most a new device or new account may move in the cool-down window (Nigeria: CBN sets NGN 20,000)",
                 "policy", 0, 1e9, "money"),
        RuleSpec("new_device_cooldown_hours", 24, int,
                 "Cool-down window after a new device is activated or an account is opened", "policy", 1, 720, "h"),
        RuleSpec("instant_limit_individual", 25_000_000, float,
                 "Default 24-hour instant transfer limit for individual customers", "policy", 0, 1e12, "money"),
        RuleSpec("instant_limit_corporate", 250_000_000, float,
                 "Default 24-hour instant transfer limit for corporate customers", "policy", 0, 1e12, "money"),
        RuleSpec("amount_spike_min_amount", 10_000, float,
                 "Smallest payment that can raise AMOUNT_SPIKE_VS_PROFILE (ignores spikes in pocket money)",
                 "behaviour", 0, 1e12, "money"),
        RuleSpec("inflow_spike_min_amount", 50_000, float,
                 "Smallest incoming payment that can raise INFLOW_SPIKE_VS_PROFILE", "behaviour", 0, 1e12, "money"),
        RuleSpec("pass_through_min_amount", 50_000, float,
                 "Least received in the window before money sent straight on counts as RAPID_PASS_THROUGH",
                 "behaviour", 0, 1e12, "money"),
        RuleSpec("pass_through_window_minutes", 60, int,
                 "Window for RAPID_PASS_THROUGH: money received and sent straight on (mule layering)",
                 "behaviour", 5, 1440, "min"),
        RuleSpec("session_signals_enabled", True, bool,
                 "Use device and session signals from the bank's app (calls, remote-control apps, pasted details)",
                 "session"),
        RuleSpec("session_signals_required", False, bool,
                 "Treat app and web payments that arrive without session signals as riskier (NO_SESSION_SIGNALS, +10)",
                 "session"),
        RuleSpec("attestation_required", False, bool,
                 "Treat native app sessions without a verified Play Integrity / App Attest verdict as riskier "
                 "(UNVERIFIED_APP_SESSION, +15)", "session"),
        RuleSpec("customer_warnings_enabled", True, bool,
                 "Return a scam warning for the bank's app to show the customer before releasing risky payments",
                 "session"),
        RuleSpec("consortium_enabled", True, bool,
                 "Check parties against fraud indicators shared by other banks in the consortium", "consortium"),
        RuleSpec("consortium_sharing_enabled", False, bool,
                 "Share this bank's confirmed mule accounts and block-listed devices with the consortium (hashed)",
                 "consortium"),
        RuleSpec("ml_enabled", False, bool,
                 "Blend the trained ML model's fraud probability into every score", "model"),
        RuleSpec("ml_blend_weight", 0.3, float,
                 "Share of the final score taken from the ML model when it is enabled", "model", 0, 1, "ratio"),
        RuleSpec("auto_alert_score", 50, float,
                 "Score at or above which an investigation is opened in the queue automatically", "workflow", 0, 100, "pts"),
        RuleSpec("investigation_sla_minutes", 30, int,
                 "Time allowed to decide an investigation (CBN expects a response within 30 minutes)",
                 "workflow", 1, 10_080, "min"),
        RuleSpec("dispute_resolution_days", 14, int,
                 "Days allowed to resolve a customer dispute before it is reported overdue (set to your "
                 "regulatory and internal complaint-handling timeline)", "workflow", 1, 365, "days"),
        RuleSpec("scam_signals_enabled", True, bool,
                 "Scam typology signals: scam wording in 16 languages, payee-name mismatch, changed bank details, "
                 "reversal requests, escalating payments, account draining, crypto on-ramps, request-to-pay "
                 "approvals", "behaviour"),
        RuleSpec("night_limit_amount", 0, float,
                 "Most that may leave an account overnight (0 = no night limit; Brazil's Pix default is R$1,000 "
                 "for individuals)", "policy", 0, 1e12, "money"),
        RuleSpec("night_start_hour", 20, int, "Night limit starts at this local hour", "policy", 0, 23, "h"),
        RuleSpec("night_end_hour", 6, int, "Night limit ends at this local hour", "policy", 0, 23, "h"),
        RuleSpec("graph_motifs_enabled", True, bool,
                 "Laundering shapes around each payment: round trips, scatter-gather and fan-out bursts", "behaviour"),
        RuleSpec("strategic_novelty_mode", "shadow", str,
                 "Independent cohort anomaly detector: off, shadow (observe only), or score (after validation)",
                 "behaviour"),
        RuleSpec("strategic_device_mode", "shadow", str,
                 "Attested device and behavioural intelligence: off, shadow (observe only), or score (after validation)",
                 "behaviour"),
        RuleSpec("strategic_graph_mode", "shadow", str,
                 "Temporal graph motifs: off, shadow (observe only), or score (after validation)",
                 "behaviour"),
        RuleSpec("strategic_sequence_mode", "shadow", str,
                 "Attested ordered payment-flow coaching detector: off, shadow, or score after calibration",
                 "behaviour"),
        RuleSpec("strategic_graph_fan_in_threshold", 5, int,
                 "Distinct recent counterparties required for a strategic graph fan-in motif",
                 "behaviour", 2, 10000, "accounts"),
        RuleSpec("strategic_graph_fan_out_threshold", 5, int,
                 "Distinct recent beneficiaries required for a strategic graph fan-out motif",
                 "behaviour", 2, 10000, "accounts"),
        RuleSpec("sim_swap_check_enabled", True, bool,
                 "Ask the mobile operator (CAMARA SIM Swap API, SIM_SWAP_API_URL) whether the customer's SIM was "
                 "changed recently, when the payment carries sender_phone", "behaviour"),
        RuleSpec("sanctions_screening_enabled", True, bool,
                 "Screen payer and payee names against the loaded sanctions lists (UN, OFAC, EU, UK, custom)", "kyc"),
        RuleSpec("sanctions_match_threshold", 88, float,
                 "Name similarity (0-100) at or above which a party is a potential sanctions match and the payment is "
                 "held for compliance review. Lower catches more spelling variants and raises more false positives",
                 "kyc", 70, 100, "pts"),
        RuleSpec("kyc_watchlist_enabled", True, bool,
                 "Enable KYC/AML watchlist screening on all transactions", "kyc"),
        RuleSpec("notification_sms_enabled", True, bool,
                 "Send SMS notifications for high-risk events", "notification"),
        RuleSpec("notification_email_enabled", True, bool,
                 "Send email notifications for high-risk events", "notification"),
    ]
}

def default_for(key: str) -> Any:
    """The starting value of a rule in this deployment: the environment override, else the active
    jurisdiction pack's value (in its currency), else the built-in default."""
    spec = RULE_SPECS[key]
    env = _ENV_OVERRIDES.get(key)
    if env and os.getenv(env):
        return spec.kind(_env_amount(env, spec.default))
    try:
        from .jurisdictions import get_jurisdiction

        pack_value = get_jurisdiction().rule_defaults.get(key)
    except Exception:
        pack_value = None
    return spec.kind(pack_value) if pack_value is not None else spec.default


def default_rules() -> list:
    """Seed rows for every built-in rule, with this deployment's starting values."""
    rows = []
    for spec in RULE_SPECS.values():
        value = default_for(spec.key)
        rows.append({"rule_key": spec.key, "rule_value": serialize_value(value),
                     "description": spec.description, "category": spec.category})
    return rows


class _DefaultRules:
    """Backwards-compatible ``DEFAULT_RULES``: evaluated on use, so it follows the active pack."""

    def __iter__(self):
        return iter(default_rules())

    def __len__(self):
        return len(RULE_SPECS)


DEFAULT_RULES = _DefaultRules()

_TRUE = {"true", "1", "yes", "on"}
_FALSE = {"false", "0", "no", "off"}


def parse_value(key: str, raw: Any) -> Any:
    """Parse and validate ``raw`` for rule ``key``. Raises ``ValueError``."""
    spec = RULE_SPECS.get(key)
    if spec is None:
        # Unknown/custom rules are stored verbatim.
        return str(raw)
    text = str(raw).strip()
    if spec.kind is bool:
        low = text.lower()
        if low in _TRUE:
            return True
        if low in _FALSE:
            return False
        raise ValueError(f"'{key}' expects true/false, got '{raw}'")
    try:
        value = spec.kind(float(text)) if spec.kind is int else spec.kind(text)
    except (TypeError, ValueError):
        raise ValueError(f"'{key}' expects a number, got '{raw}'")
    if spec.kind is int and float(text) != int(float(text)):
        raise ValueError(f"'{key}' expects a whole number, got '{raw}'")
    if spec.minimum is not None and value < spec.minimum:
        raise ValueError(f"'{key}' must be >= {spec.minimum}")
    if spec.maximum is not None and value > spec.maximum:
        raise ValueError(f"'{key}' must be <= {spec.maximum}")
    return value


def serialize_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def defaults() -> Dict[str, Any]:
    return {key: default_for(key) for key in RULE_SPECS}


def validate_cross_field(rules: Dict[str, Any]) -> None:
    """Validate mutually dependent rules and strategic detector activation modes."""
    for key in ("strategic_novelty_mode", "strategic_device_mode", "strategic_graph_mode",
                "strategic_sequence_mode"):
        if rules.get(key, "shadow") not in {"off", "shadow", "score"}:
            raise ValueError(f"{key} must be one of: off, shadow, score")
    if not rules["review_threshold_score"] <= rules["mfa_threshold_score"] <= rules["auto_freeze_score"]:
        raise ValueError(
            "Score thresholds must stay in order: review "
            f"({rules['review_threshold_score']:g}) <= step-up MFA ({rules['mfa_threshold_score']:g}) "
            f"<= freeze ({rules['auto_freeze_score']:g})"
        )
    if rules["medium_amount_threshold"] > rules["high_amount_threshold"]:
        raise ValueError(
            f"Medium amount threshold ({rules['medium_amount_threshold']:,.0f}) cannot be above the "
            f"high amount threshold ({rules['high_amount_threshold']:,.0f})"
        )


class RulesProvider:
    """Thread-safe, TTL-cached view of the active rule set."""

    def __init__(self, ttl_seconds: float = 5.0):
        self.ttl = ttl_seconds
        self._lock = threading.Lock()
        self._cache: Optional[Dict[str, Any]] = None
        self._loaded_at = 0.0

    def invalidate(self) -> None:
        with self._lock:
            self._cache = None
        invalidate_shadow_cache()

    def seed(self, session: Session) -> None:
        """Insert any rule that is missing (never overwrites tuned values)."""
        existing = {r.rule_key for r in session.exec(select(SystemRule)).all()}
        missing = [r for r in DEFAULT_RULES if r["rule_key"] not in existing]
        for rule in missing:
            session.add(SystemRule(**rule))
        if missing:
            session.commit()

    def get(self, session: Optional[Session] = None) -> Dict[str, Any]:
        with self._lock:
            if self._cache is not None and time.monotonic() - self._loaded_at < self.ttl:
                return dict(self._cache)
        rules = defaults()
        if session is not None:
            try:
                for row in session.exec(select(SystemRule)).all():
                    if row.category == SHADOW_CATEGORY:
                        continue
                    try:
                        rules[row.rule_key] = parse_value(row.rule_key, row.rule_value)
                    except ValueError:
                        pass  # Keep the safe default if a stored value is corrupt
            except Exception:
                return rules  # Table missing / DB hiccup: fail safe with defaults
            with self._lock:
                self._cache = dict(rules)
                self._loaded_at = time.monotonic()
        return rules


SHADOW_CATEGORY = "shadow"
SHADOW_KEY = "shadow_ruleset"


_shadow_cache: Dict[str, Any] = {"value": None, "at": 0.0}


def invalidate_shadow_cache() -> None:
    _shadow_cache["value"], _shadow_cache["at"] = None, 0.0


def get_shadow_overrides(session: Session) -> Dict[str, Any]:
    """Candidate rule overrides evaluated silently on live traffic ({} when off). Cached like the rules."""
    import json

    if _shadow_cache["value"] is not None and time.monotonic() - _shadow_cache["at"] < rules_provider.ttl:
        return dict(_shadow_cache["value"])
    row = session.get(SystemRule, SHADOW_KEY)
    value: Dict[str, Any] = {}
    if row and row.rule_value:
        try:
            data = json.loads(row.rule_value)
            value = {k: parse_value(k, v) for k, v in data.items() if k in RULE_SPECS}
        except (ValueError, TypeError):
            value = {}
    _shadow_cache["value"], _shadow_cache["at"] = value, time.monotonic()
    return dict(value)


def set_shadow_overrides(session: Session, overrides: Dict[str, Any], started_by: Optional[str] = None) -> Dict[str, Any]:
    import json
    from datetime import datetime, timezone

    parsed = {k: parse_value(k, v) for k, v in overrides.items()}
    unknown = [k for k in overrides if k not in RULE_SPECS]
    if unknown:
        raise ValueError(f"Unknown rules: {', '.join(unknown)}")
    if parsed:
        candidate = {**defaults(), **rules_provider.get(session), **parsed}
        validate_cross_field(candidate)
    row = session.get(SystemRule, SHADOW_KEY) or SystemRule(
        rule_key=SHADOW_KEY, rule_value="", description="Candidate rules running in shadow mode", category=SHADOW_CATEGORY)
    row.rule_value = json.dumps({k: serialize_value(v) for k, v in parsed.items()}) if parsed else ""
    row.description = (f"Shadow mode started {datetime.now(timezone.utc).isoformat()} by {started_by or 'unknown'}"
                       if parsed else "Shadow mode off")
    session.add(row)
    session.commit()
    invalidate_shadow_cache()
    return parsed


rules_provider = RulesProvider()
