"""Strategic fraud intelligence primitives.

These components are deliberately deterministic, tenant-scoped and evidence-producing.
They do not autonomously freeze accounts: novelty and graph signals are advisory inputs
which must be combined with corroborating evidence by the decision policy.
"""
from __future__ import annotations

import hashlib
import hmac
import math
import secrets
import statistics
import time
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
import json
from sqlalchemy import UniqueConstraint, update, text
from sqlalchemy.exc import IntegrityError
from sqlmodel import Field, Session, SQLModel, select


def _finite(value) -> Optional[float]:
    try:
        x = float(value)
        return x if math.isfinite(x) else None
    except (TypeError, ValueError):
        return None


@dataclass(frozen=True)
class NoveltyResult:
    available: bool
    score: float
    unusual_features: Tuple[str, ...]
    reason: str


class RobustNoveltyDetector:
    """Robust cohort-relative outlier detector; no labels or model fitting required.

    Fit only on a historical training window. Median/MAD limits are resistant to
    contaminated tails. Constant features use a scale-aware floor. Missing and
    non-finite features are ignored, never interpreted as anomalous.
    """
    def __init__(self, min_rows: int = 30, z_threshold: float = 4.0):
        self.min_rows = max(5, int(min_rows))
        self.z_threshold = max(1.0, float(z_threshold))
        self._stats: Dict[str, Tuple[float, float]] = {}
        self._n = 0

    def fit(self, rows: Sequence[Mapping[str, object]]) -> "RobustNoveltyDetector":
        columns: Dict[str, List[float]] = defaultdict(list)
        for row in rows:
            for key, raw in row.items():
                value = _finite(raw)
                if value is not None:
                    columns[str(key)].append(value)
        self._n = max((len(v) for v in columns.values()), default=0)
        self._stats = {}
        if self._n >= self.min_rows:
            for key, values in columns.items():
                if len(values) < self.min_rows:
                    continue
                center = statistics.median(values)
                mad = statistics.median(abs(v - center) for v in values)
                scale = max(1.4826 * mad, abs(center) * 1e-3, 0.05)
                self._stats[key] = (center, scale)
        return self

    def score(self, row: Mapping[str, object]) -> NoveltyResult:
        if self._n < self.min_rows or not self._stats:
            return NoveltyResult(False, 0.0, (), "INSUFFICIENT_REFERENCE_HISTORY")
        zscores = {}
        for key, raw in row.items():
            value = _finite(raw)
            if value is not None and str(key) in self._stats:
                center, scale = self._stats[str(key)]
                zscores[str(key)] = abs(value - center) / scale
        if not zscores:
            return NoveltyResult(False, 0.0, (), "NO_COMPARABLE_FEATURES")
        unusual = tuple(sorted(k for k, z in zscores.items() if z >= self.z_threshold))
        # A single extreme feature must remain discoverable; averaging across ordinary
        # features would dilute a genuine new payment pattern.
        score = min(100.0, 10.0 * max(zscores.values()))
        return NoveltyResult(True, round(score, 2), unusual,
                             "NOVEL_BEHAVIOUR" if unusual else "WITHIN_REFERENCE_ENVELOPE")


@dataclass(frozen=True)
class DeviceRisk:
    score: float
    reasons: Tuple[str, ...]


def device_consistency(signals: Mapping[str, object], known_account_devices: Iterable[str] = (),
                       device_account_count: int = 1) -> DeviceRisk:
    """Server-consumable device/session consistency signals.

    Identifiers should be bank-keyed pseudonyms; this function never stores them.
    """
    reasons: List[str] = []
    score = 0.0
    device = str(signals.get("device_token") or "")
    known = set(known_account_devices)
    if device and known and device not in known:
        score += 15; reasons.append("ACCOUNT_DEVICE_CHANGE")
    if device and device_account_count >= 4:
        score += min(30, 5 * (device_account_count - 2)); reasons.append("DEVICE_SHARED_ACROSS_ACCOUNTS")
    for field, code, points in (
        ("integrity_failed", "DEVICE_INTEGRITY_FAILED", 25),
        ("rooted", "ROOTED_DEVICE", 10),
        ("emulator", "EMULATOR_DEVICE", 15),
        ("automation", "AUTOMATED_CLIENT", 20),
        ("remote_access", "REMOTE_ACCESS_ACTIVE", 20),
        ("screen_sharing", "SCREEN_SHARING_ACTIVE", 10),
    ):
        if signals.get(field) is True:
            score += points; reasons.append(code)
    return DeviceRisk(round(min(score, 100.0), 2), tuple(reasons))


@dataclass(frozen=True)
class GraphSignal:
    code: str
    tenant_id: str
    subject: str
    count: int
    window_seconds: int


class TemporalFraudGraph:
    """Bounded, incremental temporal graph. Counts distinct counterparties, not rows."""
    def __init__(self, max_edges: int = 100_000, window_seconds: int = 7 * 86400,
                 pass_through_seconds: int = 30 * 60,
                 fan_in_threshold: int = 5, fan_out_threshold: int = 5):
        self.max_edges = max(100, int(max_edges))
        self.window_seconds = max(60, int(window_seconds))
        self.pass_through_seconds = max(60, int(pass_through_seconds))
        self.fan_in_threshold = max(2, int(fan_in_threshold))
        self.fan_out_threshold = max(2, int(fan_out_threshold))
        self._edges = deque()
        self._incoming: Dict[Tuple[str, str], Counter] = defaultdict(Counter)
        self._outgoing: Dict[Tuple[str, str], Counter] = defaultdict(Counter)
        self._pairs: Counter = Counter()
        self._tx_ids = set()
        self._recent_inbound: Dict[Tuple[str, str, str], deque] = defaultdict(deque)

    @property
    def edge_count(self) -> int:
        return len(self._edges)

    def _remove_oldest(self) -> None:
        tenant, sender, receiver, timestamp, txid = self._edges.popleft()
        if txid:
            self._tx_ids.discard((tenant, txid))
        ikey, okey, pair = (tenant, receiver), (tenant, sender), (tenant, sender, receiver)
        self._incoming[ikey][sender] -= 1
        self._outgoing[okey][receiver] -= 1
        self._pairs[pair] -= 1
        if self._incoming[ikey][sender] <= 0:
            del self._incoming[ikey][sender]
        if self._outgoing[okey][receiver] <= 0:
            del self._outgoing[okey][receiver]
        if self._pairs[pair] <= 0:
            del self._pairs[pair]
        rkey = (tenant, receiver, sender)
        recent = self._recent_inbound.get(rkey)
        if recent:
            try:
                recent.remove(timestamp)
            except ValueError:
                pass
            if not recent:
                self._recent_inbound.pop(rkey, None)
        if not self._incoming[ikey]:
            self._incoming.pop(ikey, None)
        if not self._outgoing[okey]:
            self._outgoing.pop(okey, None)

    def add_many(self, tenant_id: str, edges: Iterable[object]) -> None:
        prepared = []
        for edge in edges:
            sender = str(getattr(edge, "sender", "") or "")
            receiver = str(getattr(edge, "receiver", "") or "")
            txid = str(getattr(edge, "transaction_id", "") or "")
            raw_ts = getattr(edge, "timestamp", None) or getattr(edge, "created_at", None)
            try:
                stamp = datetime.fromisoformat(str(raw_ts).replace("Z", "+00:00")).timestamp()
            except (TypeError, ValueError, OverflowError):
                continue
            if sender and receiver and sender != receiver and math.isfinite(stamp):
                prepared.append((stamp, sender, receiver, txid))
        prepared.sort(key=lambda item: (item[0], item[3]))
        for stamp, sender, receiver, txid in prepared:
            self.add(tenant_id, sender, receiver, stamp, txid)

    def add(self, tenant_id: str, sender: str, receiver: str, timestamp: float,
            transaction_id: str = "") -> List[GraphSignal]:
        if not tenant_id or not sender or not receiver or sender == receiver:
            return []
        ts = _finite(timestamp)
        if ts is None:
            return []
        tenant, txid = str(tenant_id), str(transaction_id or "")
        if txid and (tenant, txid) in self._tx_ids:
            return []
        cutoff = ts - self.window_seconds
        while self._edges and (self._edges[0][3] < cutoff or len(self._edges) >= self.max_edges):
            self._remove_oldest()
        self._edges.append((tenant, str(sender), str(receiver), ts, txid))
        if txid:
            self._tx_ids.add((tenant, txid))
        self._incoming[(tenant, str(receiver))][str(sender)] += 1
        self._outgoing[(tenant, str(sender))][str(receiver)] += 1
        self._pairs[(tenant, str(sender), str(receiver))] += 1
        self._recent_inbound[(tenant, str(receiver), str(sender))].append(ts)
        inbound = self._incoming.get((tenant, str(receiver)), {})
        outbound = self._outgoing.get((tenant, str(sender)), {})
        signals: List[GraphSignal] = []
        if len(inbound) >= self.fan_in_threshold:
            signals.append(GraphSignal("TEMPORAL_FAN_IN", tenant, str(receiver), len(inbound), self.window_seconds))
        if len(outbound) >= self.fan_out_threshold:
            signals.append(GraphSignal("TEMPORAL_FAN_OUT", tenant, str(sender), len(outbound), self.window_seconds))
        if self._pairs.get((tenant, str(receiver), str(sender)), 0) > 0:
            signals.append(GraphSignal("RECIPROCAL_TRANSFER", tenant, str(sender), 2, self.window_seconds))
        # Close a three-edge directed cycle when receiver -> intermediary -> sender
        # already exists. The bounded neighbourhood makes this degree-proportional,
        # not a full-graph scan.
        cycle_via = [
            intermediary for intermediary in self._outgoing.get((tenant, str(receiver)), {})
            if intermediary not in {str(sender), str(receiver)}
            and self._pairs.get((tenant, intermediary, str(sender)), 0) > 0
        ]
        if cycle_via:
            signals.append(GraphSignal("TEMPORAL_CLOSED_CYCLE", tenant, str(sender),
                                       len(cycle_via), self.window_seconds))
        prior_inbound = self._incoming.get((tenant, str(sender)), {})
        rapid = len(prior_inbound) >= 2 and any(
            peer != str(receiver)
            and (queue := self._recent_inbound.get((tenant, str(sender), peer)))
            and queue[-1] >= ts - self.pass_through_seconds
            for peer in prior_inbound
        )
        if rapid:
            signals.append(GraphSignal("TEMPORAL_RAPID_PASS_THROUGH", tenant, str(sender), 1, self.pass_through_seconds))
        return signals

def privacy_preserving_cohort_release(values: Sequence[float], *, epsilon: float,
                                      min_cohort: int = 20, sensitivity: float = 1.0,
                                      secret: Optional[bytes] = None) -> Dict[str, object]:
    """Release a bounded cohort mean with k-suppression and Laplace DP noise.

    The caller must enforce a privacy budget across releases; this function does not
    pretend that per-call epsilon alone composes safely.
    """
    clean = [min(max(v, 0.0), 1.0) for raw in values if (v := _finite(raw)) is not None]
    if len(clean) < max(2, int(min_cohort)):
        return {"released": False, "reason": "K_ANONYMITY_SUPPRESSION", "minimum_cohort": max(2, int(min_cohort))}
    eps = float(epsilon)
    if not math.isfinite(eps) or eps <= 0 or eps > 10:
        raise ValueError("epsilon must be finite and in (0, 10]")
    if sensitivity <= 0 or not math.isfinite(sensitivity):
        raise ValueError("sensitivity must be positive and finite")
    mean = sum(clean) / len(clean)
    # HMAC-derived uniform variate makes tests reproducible when a test secret is supplied.
    if secret:
        seed = hmac.new(secret, str(len(clean)).encode(), hashlib.sha256).digest()
        u = (int.from_bytes(seed[:8], "big") + 0.5) / 2**64 - 0.5
    else:
        u = (secrets.randbelow(2**53) + 0.5) / 2**53 - 0.5
    scale = sensitivity / (max(2, int(min_cohort)) * eps)
    noise = -scale * math.copysign(math.log1p(-2 * abs(u)), u)
    return {"released": True, "epsilon": eps,
            "noisy_mean": round(min(1.0, max(0.0, mean + noise)), 6),
            "mechanism": "LAPLACE_MEAN"}


class StrategicEvidenceRecord(SQLModel, table=True):
    """Append-only, tenant-scoped evidence emitted by an adjudicated strategic detector."""
    __tablename__ = "strategic_evidence_record"
    __table_args__ = (
        UniqueConstraint("assessment_id", "reason_index",
                         name="uq_strategic_evidence_assessment_reason"),
    )
    id: Optional[int] = Field(default=None, primary_key=True)
    assessment_id: int = Field(foreign_key="riskassessment.id", index=True)
    transaction_id: str = Field(index=True, max_length=128)
    reason_index: int
    reason_code: str = Field(index=True, max_length=64)
    points: float = 0.0
    detector_version: str = Field(default="unknown", max_length=64)
    evidence_json: str = "{}"
    recorded_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)


def install_strategic_evidence_guard(bind) -> None:
    """Install database-level append-only guards for SQLite and PostgreSQL."""
    from sqlalchemy import inspect

    if not inspect(bind).has_table(StrategicEvidenceRecord.__tablename__):
        return
    with bind.begin() as conn:
        dialect = conn.dialect.name
        if dialect == "sqlite":
            conn.execute(text("""
                CREATE TRIGGER IF NOT EXISTS trg_strategic_evidence_no_update
                BEFORE UPDATE ON strategic_evidence_record
                BEGIN
                    SELECT RAISE(ABORT, 'strategic evidence is append-only');
                END
            """))
            conn.execute(text("""
                CREATE TRIGGER IF NOT EXISTS trg_strategic_evidence_no_delete
                BEFORE DELETE ON strategic_evidence_record
                BEGIN
                    SELECT RAISE(ABORT, 'strategic evidence is append-only');
                END
            """))
        elif dialect == "postgresql":
            conn.execute(text("""
                CREATE OR REPLACE FUNCTION sentinel_reject_strategic_evidence_mutation()
                RETURNS trigger AS $BODY$
                BEGIN
                    RAISE EXCEPTION 'strategic evidence is append-only';
                END;
                $BODY$ LANGUAGE plpgsql
            """))
            conn.execute(text("""
                DROP TRIGGER IF EXISTS trg_strategic_evidence_immutable
                ON strategic_evidence_record
            """))
            conn.execute(text("""
                CREATE TRIGGER trg_strategic_evidence_immutable
                BEFORE UPDATE OR DELETE ON strategic_evidence_record
                FOR EACH ROW EXECUTE FUNCTION sentinel_reject_strategic_evidence_mutation()
            """))


class PrivacyBudgetAccount(SQLModel, table=True):
    """Per-bank monthly differential-privacy budget; values are never shared between banks."""
    __tablename__ = "privacy_budget_account"
    __table_args__ = (UniqueConstraint("tenant_id", "period", name="uq_privacy_budget_tenant_period"),)
    id: Optional[int] = Field(default=None, primary_key=True)
    tenant_id: str = Field(index=True, max_length=64)
    period: str = Field(index=True, max_length=7)
    epsilon_spent: float = 0.0
    max_epsilon: float = 2.0
    updated_at: str = ""


class PrivacyBudgetRelease(SQLModel, table=True):
    """Idempotency and audit record for each released aggregate."""
    __tablename__ = "privacy_budget_release"
    __table_args__ = (UniqueConstraint("tenant_id", "release_id", name="uq_privacy_release_tenant_id"),)
    id: Optional[int] = Field(default=None, primary_key=True)
    tenant_id: str = Field(index=True, max_length=64)
    release_id: str = Field(index=True, max_length=128)
    period: str = Field(index=True, max_length=7)
    epsilon: float
    result_json: str = "{}"
    created_at: str = ""


class PrivacyBudgetExceeded(RuntimeError):
    pass


def budgeted_privacy_release(session: Session, tenant_id: str, release_id: str,
                             values: Sequence[float], *, epsilon: float,
                             max_monthly_epsilon: float = 2.0, min_cohort: int = 20) -> Dict[str, object]:
    """Release one DP aggregate only after atomically charging the tenant's monthly budget.

    The exact cohort count is never returned. Repeating a release ID returns the stored
    result without spending budget again. Callers must supply the authenticated tenant ID.
    """
    from datetime import datetime, timezone

    if not tenant_id or not release_id or len(release_id) > 128:
        raise ValueError("tenant_id and a release_id (1..128 chars) are required")
    eps = float(epsilon)
    cap = float(max_monthly_epsilon)
    if not math.isfinite(eps) or eps <= 0 or eps > 10:
        raise ValueError("epsilon must be finite and in (0, 10]")
    if not math.isfinite(cap) or cap <= 0 or cap > 20:
        raise ValueError("max_monthly_epsilon must be finite and in (0, 20]")
    period = datetime.now(timezone.utc).strftime("%Y-%m")
    existing = session.exec(select(PrivacyBudgetRelease).where(
        PrivacyBudgetRelease.tenant_id == tenant_id,
        PrivacyBudgetRelease.release_id == release_id)).first()
    if existing:
        if abs(existing.epsilon - eps) > 1e-12:
            raise ValueError("release_id was already used with a different epsilon")
        return {**json.loads(existing.result_json), "replayed": True}

    # Lock the bank-period row so concurrent releases cannot overspend its budget.
    account = session.exec(select(PrivacyBudgetAccount).where(
        PrivacyBudgetAccount.tenant_id == tenant_id,
        PrivacyBudgetAccount.period == period).with_for_update()).first()
    if account is None:
        account_values = {"tenant_id": tenant_id, "period": period, "epsilon_spent": 0.0,
                          "max_epsilon": cap, "updated_at": datetime.now(timezone.utc).isoformat()}
        dialect = session.get_bind().dialect.name
        if dialect == "postgresql":
            from sqlalchemy.dialects.postgresql import insert as dialect_insert
            session.execute(dialect_insert(PrivacyBudgetAccount).values(**account_values).on_conflict_do_nothing(
                index_elements=["tenant_id", "period"]))
        elif dialect == "sqlite":
            from sqlalchemy.dialects.sqlite import insert as dialect_insert
            session.execute(dialect_insert(PrivacyBudgetAccount).values(**account_values).on_conflict_do_nothing(
                index_elements=["tenant_id", "period"]))
        else:
            session.add(PrivacyBudgetAccount(**account_values))
            session.flush()
        account = session.exec(select(PrivacyBudgetAccount).where(
            PrivacyBudgetAccount.tenant_id == tenant_id,
            PrivacyBudgetAccount.period == period).with_for_update()).first()
        if account is None:
            session.rollback()
            raise RuntimeError("Unable to initialise the monthly privacy budget row")
    # Re-check after acquiring the period-row lock: a concurrent request may have
    # committed the same release while this request waited for the lock.
    existing = session.exec(select(PrivacyBudgetRelease).where(
        PrivacyBudgetRelease.tenant_id == tenant_id,
        PrivacyBudgetRelease.release_id == release_id)).first()
    if existing:
        if abs(existing.epsilon - eps) > 1e-12:
            session.rollback()
            raise ValueError("release_id was already used with a different epsilon")
        result = json.loads(existing.result_json)
        session.rollback()
        return {**result, "replayed": True}
    if account.max_epsilon != cap and account.epsilon_spent > 0:
        cap = min(cap, account.max_epsilon)
    if account.epsilon_spent + eps > cap + 1e-12:
        session.rollback()
        raise PrivacyBudgetExceeded(f"Monthly privacy budget exhausted for tenant {tenant_id}")
    clean = [min(max(v, 0.0), 1.0) for raw in values if (v := _finite(raw)) is not None]
    result = privacy_preserving_cohort_release(clean, epsilon=eps, min_cohort=min_cohort)
    if not result.get("released"):
        session.rollback()
        return result
    # Atomic conditional update prevents concurrent requests from overspending even on
    # databases where SELECT ... FOR UPDATE is advisory or unsupported.
    updated = session.exec(update(PrivacyBudgetAccount).where(
        PrivacyBudgetAccount.id == account.id,
        PrivacyBudgetAccount.epsilon_spent + eps <= cap + 1e-12,
    ).values(
        epsilon_spent=PrivacyBudgetAccount.epsilon_spent + eps,
        max_epsilon=cap,
        updated_at=datetime.now(timezone.utc).isoformat(),
    ))
    if updated.rowcount != 1:
        session.rollback()
        raise PrivacyBudgetExceeded(f"Monthly privacy budget exhausted for tenant {tenant_id}")
    release = PrivacyBudgetRelease(tenant_id=tenant_id, release_id=release_id,
                                   period=period, epsilon=eps,
                                   result_json=json.dumps(result, sort_keys=True),
                                   created_at=datetime.now(timezone.utc).isoformat())
    session.add(release)
    try:
        session.commit()
    except IntegrityError:
        # A concurrent request may have committed the same idempotency key.
        session.rollback()
        existing = session.exec(select(PrivacyBudgetRelease).where(
            PrivacyBudgetRelease.tenant_id == tenant_id,
            PrivacyBudgetRelease.release_id == release_id)).first()
        if existing and abs(existing.epsilon - eps) <= 1e-12:
            return {**json.loads(existing.result_json), "replayed": True}
        raise
    return result




def detect_coached_payment_sequence(
    signals: Mapping[str, object], *, max_flow_ms: int = 5 * 60 * 1000
) -> Optional[Dict[str, object]]:
    """Find an attested, ordered new-beneficiary payment flow with an independent pressure cue.

    Event names and monotonic elapsed offsets are sufficient. Raw input, absolute timestamps,
    content, pointer paths and account/device identifiers are neither expected nor returned.
    The client event sequence is treated as untrusted telemetry until the server-verified
    device/app integrity verdict is present.
    """
    if not isinstance(signals, Mapping):
        return None
    integrity = signals.get("integrity")
    if not isinstance(integrity, Mapping) or integrity.get("verified") is not True:
        return None
    raw_events = signals.get("event_sequence")
    if not isinstance(raw_events, list) or not 1 <= len(raw_events) <= 64:
        return None

    allowed = {
        "PAYMENT_SCREEN_OPENED", "BENEFICIARY_ADDED", "BENEFICIARY_DETAILS_ENTERED",
        "AUTHENTICATION_STARTED", "AUTHENTICATION_FAILED", "AUTHENTICATION_PASSED",
        "APP_HIDDEN", "APP_RESUMED", "PAYMENT_SUBMITTED",
    }
    events = []
    previous_elapsed = -1
    for event in raw_events:
        if not isinstance(event, Mapping):
            return None
        name = event.get("name")
        elapsed = event.get("elapsed_ms")
        if (name not in allowed or isinstance(elapsed, bool)
                or not isinstance(elapsed, int) or elapsed < previous_elapsed
                or elapsed < 0 or elapsed > 86_400_000):
            return None
        previous_elapsed = elapsed
        events.append({"name": name, "elapsed_ms": elapsed})

    required = (
        "BENEFICIARY_ADDED",
        "BENEFICIARY_DETAILS_ENTERED",
        "AUTHENTICATION_STARTED",
        "AUTHENTICATION_PASSED",
        "PAYMENT_SUBMITTED",
    )
    matched = []
    cursor = 0
    for event in events:
        if event["name"] == required[cursor]:
            matched.append(event)
            cursor += 1
            if cursor == len(required):
                break
    if cursor != len(required):
        return None

    elapsed_ms = matched[-1]["elapsed_ms"] - matched[0]["elapsed_ms"]
    if elapsed_ms < 0 or elapsed_ms > max(1_000, min(int(max_flow_ms), 15 * 60 * 1000)):
        return None

    pressure = []
    if signals.get("on_call") is True:
        pressure.append("ON_CALL")
    if signals.get("remote_access") is True:
        pressure.append("REMOTE_ACCESS")
    if signals.get("screen_sharing") is True:
        pressure.append("SCREEN_SHARING")
    pause_ms = _finite(signals.get("longest_pause_ms")) or 0.0
    if pause_ms >= 15_000:
        pressure.append("LONG_PAUSE")
    typing = signals.get("beneficiary_typing")
    if (isinstance(typing, Mapping)
            and (_finite(typing.get("keystrokes")) or 0.0) >= 6
            and (_finite(typing.get("mean_interval_ms")) or 0.0) >= 900):
        pressure.append("DICTATED_ENTRY")
    if not pressure:
        return None

    return {
        "detector": "session_attack_sequence_v1",
        "attestation_verified": True,
        "matched_events": [event["name"] for event in matched],
        "flow_elapsed_ms": elapsed_ms,
        "pressure_indicators": sorted(set(pressure)),
    }


def population_stability_index(reference: Sequence[float], current: Sequence[float],
                               *, bins: int = 10, min_rows: int = 30) -> Dict[str, object]:
    """Local feature-drift monitor; never shares raw values or uses drift as a fraud verdict."""
    ref = [_finite(value) for value in reference]
    cur = [_finite(value) for value in current]
    ref = [value for value in ref if value is not None]
    cur = [value for value in cur if value is not None]
    if bins < 2:
        raise ValueError("bins must be at least 2")
    minimum = max(5, int(min_rows))
    if len(ref) < minimum or len(cur) < minimum:
        return {"available": False, "reason": "INSUFFICIENT_DRIFT_HISTORY",
                "psi": None, "status": "UNRESOLVED"}
    low, high = min(ref), max(ref)
    if math.isclose(low, high):
        width = max(abs(low) * 0.1, 0.05)
        low, high = low - width, high + width
    boundaries = [low + (high - low) * i / bins for i in range(1, bins)]

    def distribution(values: Sequence[float]) -> List[float]:
        counts = [0] * bins
        for value in values:
            bucket = sum(value > boundary for boundary in boundaries)
            counts[min(bins - 1, bucket)] += 1
        total = len(values)
        return [count / total for count in counts]

    expected = distribution(ref)
    actual = distribution(cur)
    smoothing = 1e-6
    psi = sum(
        (observed - baseline) * math.log((observed + smoothing) / (baseline + smoothing))
        for baseline, observed in zip(expected, actual)
    )
    status = "HIGH_DRIFT" if psi >= 0.25 else "WARNING" if psi >= 0.10 else "STABLE"
    return {"available": True, "psi": round(float(psi), 6), "status": status,
            "bins": bins, "reference_rows": len(ref), "current_rows": len(cur)}


def strategic_feature_drift(session: Session, *, reference_days: int = 90,
                            current_days: int = 7, limit: int = 5000) -> Dict[str, object]:
    """On-demand per-bank drift report for the feature family used by cohort novelty.

    Reference and current data are queried through the caller's tenant-scoped session.
    Drift is an operational warning, never a payment decision or an automatic model reset.
    """
    from collections import Counter
    from datetime import timedelta
    from .clock import now
    from .models import Transaction, reporting_amount

    reference_days = max(7, min(365, int(reference_days)))
    current_days = max(1, min(30, int(current_days)))
    limit = max(100, min(20_000, int(limit)))
    current_start = (now() - timedelta(days=current_days)).isoformat()
    reference_start = (now() - timedelta(days=reference_days + current_days)).isoformat()

    reference_rows = session.exec(
        select(reporting_amount(), Transaction.timestamp, Transaction.channel)
        .where(Transaction.scored_at >= reference_start, Transaction.scored_at < current_start)
        .order_by(Transaction.scored_at.desc()).limit(limit)
    ).all()
    current_rows = session.exec(
        select(reporting_amount(), Transaction.timestamp, Transaction.channel)
        .where(Transaction.scored_at >= current_start)
        .order_by(Transaction.scored_at.desc()).limit(limit)
    ).all()

    if len(reference_rows) < 30 or len(current_rows) < 30:
        return {
            "status": "INSUFFICIENT_HISTORY",
            "source": "tenant_scoped_strategic_novelty_features",
            "reference_window_days": reference_days,
            "current_window_days": current_days,
            "reference_rows": len(reference_rows),
            "current_rows": len(current_rows),
            "minimum_rows_per_window": 30,
            "features": [],
        }

    channel_counts = Counter(str(channel or "").strip().lower()
                             for _, _, channel in reference_rows)
    reference_size = len(reference_rows)

    def vectorize(rows):
        vectors = {
            "log_amount": [],
            "hour_sin": [],
            "hour_cos": [],
            "channel_rarity": [],
        }
        for amount, timestamp, channel in rows:
            try:
                stamp = datetime.fromisoformat(str(timestamp or "").replace("Z", "+00:00"))
                hour = stamp.hour + stamp.minute / 60.0
            except (TypeError, ValueError, OverflowError):
                hour = 12.0
            channel_key = str(channel or "").strip().lower()
            vectors["log_amount"].append(math.log1p(max(0.0, float(amount or 0.0))))
            vectors["hour_sin"].append(math.sin(2.0 * math.pi * hour / 24.0))
            vectors["hour_cos"].append(math.cos(2.0 * math.pi * hour / 24.0))
            vectors["channel_rarity"].append(
                math.log((reference_size + 1.0) / (channel_counts.get(channel_key, 0) + 1.0))
            )
        return vectors

    reference_vectors = vectorize(reference_rows)
    current_vectors = vectorize(current_rows)
    features = {
        name: population_stability_index(reference_vectors[name], current_vectors[name])
        for name in reference_vectors
    }
    available = [item for item in features.values() if item.get("available")]
    statuses = {item.get("status") for item in available}
    if not available:
        status = "INSUFFICIENT_HISTORY"
    elif "HIGH_DRIFT" in statuses:
        status = "HIGH_DRIFT"
    elif "WARNING" in statuses:
        status = "WARNING"
    elif len(available) == len(features):
        status = "STABLE"
    else:
        status = "PARTIAL"
    return {
        "status": status,
        "source": "tenant_scoped_strategic_novelty_features",
        "reference_window_days": reference_days,
        "current_window_days": current_days,
        "reference_rows": len(reference_rows),
        "current_rows": len(current_rows),
        "features": [
            {"feature": name, **details}
            for name, details in sorted(features.items())
        ],
        "policy": "DRIFT_IS_ADVISORY_ONLY",
    }


def adversarial_metrics(labels: Sequence[int], scores: Sequence[float],
                        alert_budget: Optional[int] = None,
                        probabilities: Optional[Sequence[float]] = None) -> Dict[str, object]:
    """Evaluate rankings and calibration on a frozen labelled holdout.

    Scores may be probabilities in [0, 1] or risk points in [0, 100]. Alert-budget
    metrics remain threshold-independent; calibration metrics normalise risk points.
    """
    if len(labels) != len(scores) or not labels:
        raise ValueError("labels and scores must be non-empty and equal length")
    if any(y not in (0, 1) for y in labels):
        raise ValueError("labels must be binary")
    clean_scores = [_finite(score) for score in scores]
    if any(score is None for score in clean_scores):
        raise ValueError("scores must be finite numbers")
    k = len(labels) if alert_budget is None else int(alert_budget)
    if k < 0 or k > len(labels):
        raise ValueError("alert_budget must be between zero and dataset size")

    order = sorted(range(len(labels)), key=lambda i: (-clean_scores[i], i))
    alerted = set(order[:k])
    tp = sum(1 for i, label in enumerate(labels) if label and i in alerted)
    fp = k - tp
    positives = sum(labels)
    negatives = len(labels) - positives

    # Average precision is computed by score-tie groups, avoiding arbitrary ordering
    # within equal-score records.
    groups: Dict[float, List[int]] = defaultdict(list)
    for label, score in zip(labels, clean_scores):
        groups[float(score)].append(int(label))
    cumulative_tp = cumulative_fp = 0
    average_precision = 0.0
    for score in sorted(groups, reverse=True):
        group = groups[score]
        group_tp = sum(group)
        group_fp = len(group) - group_tp
        cumulative_tp += group_tp
        cumulative_fp += group_fp
        if positives:
            average_precision += (group_tp / positives) * (
                cumulative_tp / max(1, cumulative_tp + cumulative_fp)
            )

    roc_auc = None
    if positives and negatives:
        ascending = sorted((float(score), int(label)) for score, label in zip(clean_scores, labels))
        positive_rank_sum = 0.0
        index = 0
        while index < len(ascending):
            end = index + 1
            while end < len(ascending) and ascending[end][0] == ascending[index][0]:
                end += 1
            average_rank = ((index + 1) + end) / 2.0
            positive_rank_sum += average_rank * sum(label for _, label in ascending[index:end])
            index = end
        roc_auc = (positive_rank_sum - positives * (positives + 1) / 2.0) / (positives * negatives)

    # Ranking scores are ordinal unless the caller supplies a separately calibrated
    # probability per observation. Never infer probability semantics from a 0-1 range.
    if probabilities is not None:
        if len(probabilities) != len(labels):
            raise ValueError("probabilities must have the same length as labels")
        probability_scores = [_finite(value) for value in probabilities]
        if any(value is None or value < 0.0 or value > 1.0 for value in probability_scores):
            raise ValueError("probabilities must be finite values in [0, 1]")
        brier = sum((probability_scores[i] - labels[i]) ** 2
                    for i in range(len(labels))) / len(labels)
        bins = [[] for _ in range(10)]
        for probability, label in zip(probability_scores, labels):
            bins[min(9, int(probability * 10))].append((probability, label))
        ece = sum(
            len(bucket) / len(labels) *
            abs(sum(p for p, _ in bucket) / len(bucket) - sum(y for _, y in bucket) / len(bucket))
            for bucket in bins if bucket
        )
        calibration_status = "CALIBRATED_PROBABILITIES_SUPPLIED"
    else:
        brier = None
        ece = None
        calibration_status = "NOT_SUPPLIED"

    return {
        "n": len(labels), "alerts": k, "true_positives": tp, "false_positives": fp,
        "false_negatives": positives - tp,
        "precision": tp / k if k else None,
        "recall": tp / positives if positives else None,
        "false_positive_rate": fp / negatives if negatives else None,
        "alert_budget": k,
        "average_precision": average_precision if positives else None,
        "roc_auc": roc_auc,
        "brier_score": brier,
        "expected_calibration_error_10_bins": ece,
        "calibration_status": calibration_status,
    }

