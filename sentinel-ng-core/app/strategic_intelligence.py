"""Evidence-first strategic fraud intelligence.

The module is deliberately conservative:
* discovery uses only transactions scored before the payment being assessed;
* account evidence is represented by tenant-keyed HMAC tokens, never raw IDs;
* unsupervised findings contribute small, explainable reasons, never hard stops;
* temporal graph queries use server-ingestion timestamps and strict row limits;
* federation exchanges only k-anonymous, differentially perturbed pattern aggregates.

This is a discovery layer, not a substitute for analyst confirmation or a calibrated model.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import math
import os
import secrets
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field as PField, field_validator, model_validator
from sqlalchemy import Index, text
from sqlmodel import Field, Session, SQLModel, select

from .database import get_session
from .models import Transaction
from .security import verify_api_key

logger = logging.getLogger("sentinel.strategic_intelligence")

PATTERN_VERSION = "sentinel-pattern-v1"
FEATURE_CODES = {
    "AMOUNT_OUTLIER", "NEW_CHANNEL", "NEW_BENEFICIARY", "DEVICE_ROTATION",
    "TIME_REGIME_CHANGE", "SESSION_TIMING_SHIFT", "SESSION_FOCUS_SHIFT",
    "SESSION_TYPING_SHIFT", "SHARED_DEVICE_NETWORK", "TEMPORAL_FAN_IN",
    "TEMPORAL_FAN_OUT", "TEMPORAL_PASS_THROUGH", "TEMPORAL_LOOP",
}
MIN_HISTORY = max(20, min(1000, int(os.getenv("STRATEGIC_INTEL_MIN_HISTORY", "20"))))
PATTERN_MIN_ACCOUNTS = max(5, min(1000, int(os.getenv("STRATEGIC_INTEL_PATTERN_MIN_ACCOUNTS", "5"))))
PATTERN_MIN_DAYS = max(2, min(365, int(os.getenv("STRATEGIC_INTEL_PATTERN_MIN_DAYS", "2"))))
DEVICE_MIN_ACCOUNTS = max(4, min(1000, int(os.getenv("STRATEGIC_INTEL_DEVICE_MIN_ACCOUNTS", "4"))))
HISTORY_DAYS = max(1, min(3650, int(os.getenv("STRATEGIC_INTEL_HISTORY_DAYS", "90"))))
GRAPH_WINDOW_HOURS = max(1, min(720, int(os.getenv("STRATEGIC_INTEL_GRAPH_WINDOW_HOURS", "24"))))
GRAPH_EDGE_LIMIT = max(50, min(5000, int(os.getenv("STRATEGIC_INTEL_GRAPH_EDGE_LIMIT", "750"))))
SESSION_HISTORY_LIMIT = max(8, min(250, int(os.getenv("STRATEGIC_INTEL_SESSION_HISTORY_LIMIT", "50"))))
RELEASE_MIN_K = max(5, min(100000, int(os.getenv("FEDERATION_INTEL_MIN_K", "5"))))


def _now() -> datetime:
    # Benchmark clock is available only in explicitly enabled non-production replay mode.
    from .clock import now
    value = now()
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _iso(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _pattern_key(features: Iterable[str]) -> str:
    # Bound signatures so a noisy union cannot produce a release that violates the peer schema.
    codes = sorted(set(features))[:8]
    return hashlib.sha256((PATTERN_VERSION + ":" + "|".join(codes)).encode()).hexdigest()


def _tenant_id() -> Optional[str]:
    try:
        from .tenancy import current_tenant, NO_BANK_SCOPE
        tenant = current_tenant()
        return None if tenant is None or tenant is NO_BANK_SCOPE else tenant
    except Exception:
        return None


def _tenant_clause(model):
    # Explicitly keep strategic history bank-local even for a platform credential that can
    # otherwise see every tenant. A no-tenant context selects bankless/single-bank rows only.
    tenant = _tenant_id()
    return model.tenant_id.is_(None) if tenant is None else model.tenant_id == tenant


def _account_token(account_id: str) -> Optional[str]:
    key = os.getenv("STRATEGIC_INTEL_HMAC_KEY", "").strip()
    if len(key) < 32:
        return None
    tenant = _tenant_id() or ""
    raw = (tenant + "\x00" + str(account_id)).encode("utf-8")
    return hmac.new(key.encode("utf-8"), raw, hashlib.sha256).hexdigest()


def _median(values: List[float]) -> float:
    ordered = sorted(values)
    mid = len(ordered) // 2
    return ordered[mid] if len(ordered) % 2 else (ordered[mid - 1] + ordered[mid]) / 2.0


def _robust_z(value: float, history: List[float], floor: float = 0.05) -> Optional[float]:
    vals = [float(v) for v in history if math.isfinite(float(v))]
    if len(vals) < 5 or not math.isfinite(float(value)):
        return None
    med = _median(vals)
    mad = _median([abs(v - med) for v in vals])
    scale = max(1.4826 * mad, floor)
    return abs(float(value) - med) / scale


class DiscoveryPattern(SQLModel, table=True):
    __tablename__ = "strategic_discovery_pattern"
    __table_args__ = (
        Index("uq_strategic_pattern_tenant_key", text("coalesce(tenant_id, '')"), "pattern_key", unique=True),
    )
    id: Optional[int] = Field(default=None, primary_key=True)
    pattern_key: str = Field(max_length=64, index=True)
    feature_codes: str = "[]"
    observations: int = 0
    distinct_accounts: int = 0
    active_days: int = 0
    first_seen: str = Field(default_factory=lambda: _now().isoformat(), max_length=40)
    last_seen: str = Field(default_factory=lambda: _now().isoformat(), max_length=40)
    status: str = Field(default="OBSERVED", max_length=24, index=True)
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)


class DiscoveryEvidence(SQLModel, table=True):
    __tablename__ = "strategic_discovery_evidence"
    __table_args__ = (
        Index("uq_strategic_evidence_tenant_pattern_account_day",
              text("coalesce(tenant_id, '')"), "pattern_key", "account_token", "observed_day", unique=True),
        Index("ix_strategic_evidence_pattern_seen", "pattern_key", "observed_at"),
    )
    id: Optional[int] = Field(default=None, primary_key=True)
    pattern_key: str = Field(max_length=64, index=True)
    account_token: str = Field(max_length=64)
    observed_at: str = Field(default_factory=lambda: _now().isoformat(), max_length=40, index=True)
    observed_day: str = Field(default_factory=lambda: _now().date().isoformat(), max_length=10, index=True)
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)


class PrivacyRelease(SQLModel, table=True):
    __tablename__ = "strategic_privacy_release"
    __table_args__ = (
        Index("uq_strategic_release_tenant_day", text("coalesce(tenant_id, '')"), "release_key", unique=True),
    )
    id: Optional[int] = Field(default=None, primary_key=True)
    release_key: str = Field(max_length=64, index=True)
    generated_at: str = Field(max_length=40)
    epsilon: float
    payload: str
    signature: str = Field(max_length=80)
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)


class PeerPatternRelease(SQLModel, table=True):
    __tablename__ = "strategic_peer_pattern_release"
    __table_args__ = (
        Index("uq_strategic_peer_release", text("coalesce(tenant_id, '')"), "member_id", "release_id", unique=True),
    )
    id: Optional[int] = Field(default=None, primary_key=True)
    member_id: str = Field(max_length=64, index=True)
    release_id: str = Field(max_length=64)
    generated_at: str = Field(max_length=40)
    expires_at: str = Field(max_length=40, index=True)
    payload: str
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)


def _recent_transactions(session: Session, account_id: str, now: datetime) -> List[Transaction]:
    cutoff = (now - timedelta(days=HISTORY_DAYS)).isoformat()
    from sqlalchemy import or_
    return list(session.exec(
        select(Transaction)
        .where(
            Transaction.sender_id == account_id,
            Transaction.scored_at >= cutoff,
            Transaction.scored_at <= now.isoformat(),
            or_(Transaction.direction != "inflow", Transaction.direction.is_(None)),
            _tenant_clause(Transaction),
        )
        .order_by(Transaction.scored_at.desc())
        .limit(250)
    ).all())


def _novelty_features(session: Session, txn: Transaction, now: datetime) -> Tuple[List[str], Dict[str, Any]]:
    history = _recent_transactions(session, txn.sender_id, now)
    if len(history) < MIN_HISTORY:
        return [], {"history_count": len(history), "baseline": "INSUFFICIENT_HISTORY"}

    codes: List[str] = []
    diagnostics: Dict[str, Any] = {"history_count": len(history), "baseline": "ACTIVE"}
    amounts = [math.log1p(max(0.0, float(row.base_amount if row.base_amount is not None else row.amount)))
               for row in history]
    current_amount = math.log1p(max(0.0, float(txn.base_amount if txn.base_amount is not None else txn.amount)))
    amount_z = _robust_z(current_amount, amounts, floor=0.08)
    diagnostics["amount_robust_z"] = round(amount_z, 2) if amount_z is not None else None
    if amount_z is not None and amount_z >= 4.0:
        codes.append("AMOUNT_OUTLIER")

    channels = {str(row.channel or "").upper() for row in history}
    if txn.channel and str(txn.channel).upper() not in channels:
        codes.append("NEW_CHANNEL")

    receivers = {str(row.receiver_id) for row in history}
    if txn.receiver_id and str(txn.receiver_id) not in receivers:
        codes.append("NEW_BENEFICIARY")

    devices = {str(row.device_fingerprint) for row in history if row.device_fingerprint}
    if txn.device_fingerprint and str(txn.device_fingerprint) not in devices and len(devices) >= 2:
        codes.append("DEVICE_ROTATION")

    hours = []
    for row in history:
        dt = _iso(row.scored_at)
        if dt:
            hours.append(float(dt.hour) + float(dt.minute) / 60.0)
    current_dt = now
    if current_dt and len(hours) >= 10:
        # Circular distance handles midnight correctly.
        distances = [min(abs(current_dt.hour + current_dt.minute / 60.0 - h),
                         24.0 - abs(current_dt.hour + current_dt.minute / 60.0 - h)) for h in hours]
        if _median(distances) >= 5.0:
            codes.append("TIME_REGIME_CHANGE")

    return sorted(set(codes)), diagnostics


def _session_features(session: Session, txn: Transaction, signals: Optional[Dict[str, Any]]) -> List[str]:
    if not signals or not getattr(txn, "session_id", None):
        return []
    from .session_intel import SessionSignal

    cutoff = (_now() - timedelta(days=90)).isoformat()
    recent_rows = session.exec(
        select(SessionSignal)
        .where(
            SessionSignal.account_id == txn.sender_id,
            SessionSignal.session_id != txn.session_id,
            SessionSignal.created_at >= cutoff,
            SessionSignal.created_at <= _now().isoformat(),
            _tenant_clause(SessionSignal),
        )
        .order_by(SessionSignal.id.desc())
        .limit(SESSION_HISTORY_LIMIT * 4)
    ).all()
    # Multiple SDK posts in one session count once; keep the latest batch per distinct session.
    by_session = {}
    for row in recent_rows:
        by_session.setdefault(row.session_id, row)
    rows = list(by_session.values())[:SESSION_HISTORY_LIMIT]
    if len(rows) < 8:
        return []

    current = {
        "session_duration_ms": signals.get("session_duration_ms"),
        "focus_changes": signals.get("focus_changes"),
        "hidden_ms": signals.get("hidden_ms"),
        "longest_pause_ms": signals.get("longest_pause_ms"),
    }
    typing = signals.get("beneficiary_typing") or {}
    current["beneficiary_typing_mean_interval_ms"] = typing.get("mean_interval_ms")
    feature_map = {
        "session_duration_ms": "SESSION_TIMING_SHIFT",
        "focus_changes": "SESSION_FOCUS_SHIFT",
        "hidden_ms": "SESSION_FOCUS_SHIFT",
        "longest_pause_ms": "SESSION_TIMING_SHIFT",
        "beneficiary_typing_mean_interval_ms": "SESSION_TYPING_SHIFT",
    }
    found = set()
    for key, value in current.items():
        if value is None:
            continue
        base_key = "beneficiary_typing.mean_interval_ms" if key.startswith("beneficiary_typing") else key
        vals = []
        for row in rows:
            try:
                payload = json.loads(row.signals or "{}")
                v = payload.get("beneficiary_typing", {}).get("mean_interval_ms") if base_key.startswith("beneficiary_typing") else payload.get(base_key)
                if v is not None and math.isfinite(float(v)):
                    vals.append(float(v))
            except (TypeError, ValueError, AttributeError):
                continue
        z = _robust_z(float(value), vals, floor=max(1.0, abs(float(value)) * 0.02))
        if z is not None and z >= 4.0:
            found.add(feature_map[key])
    return sorted(found)


def _device_network_features(
    session: Session, txn: Transaction, now: datetime, signals: Optional[Dict[str, Any]] = None
) -> List[str]:
    device = (txn.device_fingerprint or txn.hardware_imei or (signals or {}).get("_device_id") or "").strip()
    if not device:
        return []
    cutoff = (now - timedelta(hours=24)).isoformat()
    rows = session.exec(
        select(Transaction.sender_id)
        .where(
            Transaction.scored_at >= cutoff,
            Transaction.scored_at <= now.isoformat(),
            (Transaction.device_fingerprint == device) | (Transaction.hardware_imei == device),
            _tenant_clause(Transaction),
        )
        .distinct()
        .limit(max(1, DEVICE_MIN_ACCOUNTS))
    ).all()
    accounts = {str(account) for account in rows if account}
    # The SDK's verified session device ID is also useful when the payment envelope does not
    # repeat a hardware fingerprint. Keep this join tenant-local and bound the result.
    from .session_intel import SessionSignal
    session_accounts = session.exec(
        select(SessionSignal.account_id)
        .where(
            SessionSignal.device_id == device,
            SessionSignal.created_at >= cutoff,
            SessionSignal.created_at <= now.isoformat(),
            _tenant_clause(SessionSignal),
        )
        .distinct()
        .limit(max(1, DEVICE_MIN_ACCOUNTS))
    ).all()
    accounts.update(str(account) for account in session_accounts if account)
    accounts.add(str(txn.sender_id))
    return ["SHARED_DEVICE_NETWORK"] if len(accounts) >= DEVICE_MIN_ACCOUNTS else []


def _temporal_graph_features(session: Session, txn: Transaction, now: datetime) -> List[str]:
    from sqlalchemy import or_
    from .graph_store import GraphEdge

    cutoff = (now - timedelta(hours=GRAPH_WINDOW_HOURS)).isoformat()
    rows = session.exec(
        select(GraphEdge)
        .where(
            GraphEdge.created_at >= cutoff,
            GraphEdge.created_at <= now.isoformat(),
            _tenant_clause(GraphEdge),
            or_(
                GraphEdge.sender == txn.sender_id,
                GraphEdge.receiver == txn.sender_id,
                GraphEdge.sender == txn.receiver_id,
                GraphEdge.receiver == txn.receiver_id,
            ),
        )
        .order_by(GraphEdge.created_at.desc())
        .limit(GRAPH_EDGE_LIMIT)
    ).all()
    if not rows:
        return []

    six_hours = now - timedelta(hours=6)
    thirty_minutes = now - timedelta(minutes=30)
    fan_in = set()
    fan_out = set()
    recent_inflows = 0.0
    direct_reverse = False
    for edge in rows:
        observed = _iso(edge.created_at)
        if not observed or observed > now:
            continue
        if observed >= six_hours:
            if edge.receiver == txn.receiver_id and edge.sender != txn.sender_id:
                fan_in.add(edge.sender)
            if edge.sender == txn.sender_id and edge.receiver != txn.receiver_id:
                fan_out.add(edge.receiver)
        if edge.receiver == txn.sender_id and observed >= thirty_minutes:
            recent_inflows += max(0.0, float(edge.amount or 0.0))
        if edge.sender == txn.receiver_id and edge.receiver == txn.sender_id and observed >= six_hours:
            direct_reverse = True

    motifs = []
    if len(fan_in) >= 4:
        motifs.append("TEMPORAL_FAN_IN")
    if len(fan_out) >= 4:
        motifs.append("TEMPORAL_FAN_OUT")
    if recent_inflows >= float(txn.amount or 0.0) * 0.70 and recent_inflows > 0:
        motifs.append("TEMPORAL_PASS_THROUGH")
    if direct_reverse:
        motifs.append("TEMPORAL_LOOP")
    return motifs


def _upsert_discovery(session: Session, txn: Transaction, features: List[str], now: datetime) -> Optional[DiscoveryPattern]:
    token = _account_token(txn.sender_id)
    if not token:
        return None
    key = _pattern_key(features)
    pattern = session.exec(select(DiscoveryPattern).where(
        DiscoveryPattern.pattern_key == key, _tenant_clause(DiscoveryPattern))).first()
    evidence = session.exec(
        select(DiscoveryEvidence).where(
            DiscoveryEvidence.pattern_key == key, DiscoveryEvidence.account_token == token,
            DiscoveryEvidence.observed_day == now.date().isoformat(),
            _tenant_clause(DiscoveryEvidence),
        )
    ).first()
    if evidence is None:
        evidence = DiscoveryEvidence(pattern_key=key, account_token=token, observed_at=now.isoformat(),
                                     observed_day=now.date().isoformat())
        try:
            # Isolate a duplicate race with a savepoint; never roll back the payment's outer unit of work.
            with session.begin_nested():
                session.add(evidence)
                session.flush()
        except Exception:
            evidence = session.exec(select(DiscoveryEvidence).where(
                DiscoveryEvidence.pattern_key == key, DiscoveryEvidence.account_token == token,
                DiscoveryEvidence.observed_day == now.date().isoformat(),
                _tenant_clause(DiscoveryEvidence),
            )).first()
            if evidence is None:
                logger.warning("Could not persist pseudonymous discovery evidence")
                return None
    # Existing evidence for this account/pattern/day is immutable; further payments that day
    # do not amplify the customer's contribution.
    rows = session.exec(select(DiscoveryEvidence.observed_at).where(
        DiscoveryEvidence.pattern_key == key, _tenant_clause(DiscoveryEvidence))).all()
    accounts = session.exec(
        select(DiscoveryEvidence.account_token).where(
            DiscoveryEvidence.pattern_key == key, _tenant_clause(DiscoveryEvidence))
    ).all()
    days = session.exec(select(DiscoveryEvidence.observed_day).where(
        DiscoveryEvidence.pattern_key == key, _tenant_clause(DiscoveryEvidence))).all()
    distinct_accounts = len(set(accounts))
    active_days = len(set(days))
    if pattern is None:
        candidate = DiscoveryPattern(pattern_key=key, feature_codes=json.dumps(sorted(set(features))[:8]))
        try:
            with session.begin_nested():
                session.add(candidate)
                session.flush()
            pattern = candidate
        except Exception:
            # Concurrent workers may create the same pattern signature. Keep the decision transaction usable.
            pattern = session.exec(select(DiscoveryPattern).where(
                DiscoveryPattern.pattern_key == key, _tenant_clause(DiscoveryPattern))).first()
            if pattern is None:
                logger.warning("Could not persist a concurrent discovery pattern")
                return None
    pattern.observations = len(rows)
    pattern.distinct_accounts = distinct_accounts
    pattern.active_days = active_days
    pattern.last_seen = max([str(v) for v in rows] + [now.isoformat()])
    pattern.first_seen = min([str(v) for v in rows] + [now.isoformat()])
    pattern.status = ("CANDIDATE" if distinct_accounts >= PATTERN_MIN_ACCOUNTS
                      and active_days >= PATTERN_MIN_DAYS else "OBSERVED")
    session.add(pattern)
    session.flush()
    return pattern


def _peer_keys() -> Dict[str, str]:
    try:
        raw = json.loads(os.getenv("FEDERATION_INTEL_PEERS", "{}"))
    except ValueError:
        return {}
    if not isinstance(raw, dict):
        return {}
    return {str(k): str(v) for k, v in raw.items()
            if isinstance(k, str) and isinstance(v, str) and len(v) >= 32}


def _federated_pattern_matches(session: Session, key: str, now: datetime) -> List[str]:
    rows = session.exec(
        select(PeerPatternRelease).where(
            PeerPatternRelease.expires_at >= now.isoformat(), _tenant_clause(PeerPatternRelease))
    ).all()
    reporters = set()
    for row in rows:
        try:
            body = json.loads(row.payload)
            minimum = max(5, int(body.get("privacy", {}).get("minimum_group_size", 0)))
            if any(p.get("pattern_key") == key and float(p.get("noisy_accounts", 0)) >= minimum
                   for p in body.get("patterns", [])):
                reporters.add(row.member_id)
        except (ValueError, TypeError, AttributeError):
            continue
    return sorted(reporters)


def assess_transaction(session: Session, txn: Transaction, signals: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """Return bounded, explainable discovery reasons; all exceptions are fail-open."""
    now = _now()
    try:
        novelty, _diagnostics = _novelty_features(session, txn, now)
        behavioural = _session_features(session, txn, signals)
        device = _device_network_features(session, txn, now, signals)
        temporal = _temporal_graph_features(session, txn, now)
        all_features = sorted(set(novelty + behavioural + device + temporal))
        if not all_features:
            return []
        reasons: List[Dict[str, Any]] = []
        if len(novelty) >= 2:
            reasons.append({
                "code": "NOVEL_BEHAVIOUR_PATTERN", "points": 5.0, "related": [],
                "description": "Unsupervised deviation from this account's prior activity: " + ", ".join(novelty),
            })
        if len(behavioural) >= 2:
            reasons.append({
                "code": "BEHAVIORAL_SESSION_ANOMALY", "points": 7.0, "related": [],
                "description": "Several session timing or focus measures differ from the customer's established baseline",
            })
        if device:
            reasons.append({
                "code": "SHARED_DEVICE_NETWORK", "points": 7.0, "related": [],
                "description": "This device identifier was recently associated with multiple distinct customer accounts",
            })
        if temporal:
            reasons.append({
                "code": "TEMPORAL_GRAPH_MOTIF", "points": min(12.0, 6.0 + 2.0 * len(temporal)), "related": [],
                "description": "Recent transaction graph contains: " + ", ".join(temporal),
            })
        # A pattern is discovered only when independent pseudonymous customer evidence spans accounts and days.
        if len(all_features) >= 2:
            pattern = _upsert_discovery(session, txn, all_features, now)
            if pattern and pattern.status == "CANDIDATE":
                reasons.append({
                    "code": "DISCOVERED_PATTERN_CANDIDATE", "points": 4.0, "related": [],
                    "description": f"Pattern independently observed across {pattern.distinct_accounts} accounts and "
                                   f"{pattern.active_days} days; analyst validation is still required",
                })
            key = _pattern_key(all_features)
            peers = _federated_pattern_matches(session, key, now)
            if len(peers) >= 2:
                reasons.append({
                    "code": "INTERBANK_PATTERN_MATCH", "points": 6.0, "related": [],
                    "description": f"An aggregate pattern was independently reported by {len(peers)} federation members; "
                                   "no peer account identifiers were exchanged",
                })
        return reasons
    except Exception:
        logger.exception("Strategic intelligence failed; continuing with established scoring signals")
        return []


def _laplace(scale: float) -> float:
    u = secrets.randbelow(2_000_000_000) / 2_000_000_000.0 - 0.5
    return -scale * math.copysign(math.log1p(-2.0 * abs(u)), u)


class PeerPatternIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    member: str = PField(min_length=2, max_length=64)
    release_id: str = PField(min_length=8, max_length=64)
    generated_at: str = PField(min_length=20, max_length=40)
    epsilon: float = PField(gt=0, le=1)
    patterns: List[Dict[str, Any]] = PField(max_length=100)
    privacy: Dict[str, Any]

    @model_validator(mode="after")
    def validate_privacy(self):
        if self.privacy is not None:
            allowed_privacy_fields = {"mechanism", "unit", "contribution_cap", "minimum_group_size", "epsilon", "note"}
            if set(self.privacy) - allowed_privacy_fields:
                raise ValueError("peer privacy metadata contains unexpected fields")
            if (self.privacy.get("mechanism") != "Laplace"
                    or self.privacy.get("unit") != "one_pattern_per_pseudonymous_account_per_release"
                    or int(self.privacy.get("contribution_cap", 0)) != 1
                    or int(self.privacy.get("minimum_group_size", 0)) < 5):
                raise ValueError("unsupported federation privacy metadata")
            if not math.isclose(float(self.privacy.get("epsilon", 0)), self.epsilon,
                                rel_tol=0.0, abs_tol=0.000001):
                raise ValueError("privacy metadata epsilon must match the release epsilon")
        return self

    @field_validator("patterns")
    @classmethod
    def validate_patterns(cls, items):
        seen = set()
        for item in items:
            if set(item) != {"pattern_key", "feature_codes", "noisy_accounts"}:
                raise ValueError("peer pattern contains unexpected fields")
            key = item.get("pattern_key")
            codes = item.get("feature_codes")
            count = item.get("noisy_accounts")
            if not isinstance(key, str) or len(key) != 64 or any(c not in "0123456789abcdef" for c in key):
                raise ValueError("invalid pattern key")
            if not isinstance(codes, list) or len(codes) < 2 or len(codes) > 8:
                raise ValueError("invalid feature code list")
            if any(not isinstance(code, str) or code not in FEATURE_CODES for code in codes) or len(set(codes)) != len(codes):
                raise ValueError("unknown or repeated feature code")
            if _pattern_key(codes) != key:
                raise ValueError("pattern key does not match feature codes")
            if (isinstance(count, bool) or not isinstance(count, (int, float))
                    or not math.isfinite(float(count)) or float(count) < 0):
                raise ValueError("invalid noisy count")
            if key in seen:
                raise ValueError("duplicate pattern")
            seen.add(key)
        return items


def _federation_tenant() -> Optional[str]:
    # The platform credential administers federation, but the release is explicitly pinned to one bank.
    # "__single__" is an explicit opt-in for dedicated one-bank installations; shared deployments must
    # configure the concrete tenant ID or the exporter refuses to run.
    raw = os.getenv("FEDERATION_INTEL_TENANT_ID", "").strip()
    if raw == "__single__":
        return None
    if not raw and os.getenv("ENV", "development").lower() == "production":
        raise HTTPException(503, "Set FEDERATION_INTEL_TENANT_ID to a bank ID or __single__ in production")
    return raw or None


def _release_key(tenant_id: Optional[str], day: str) -> str:
    # Tenant IDs may be up to 64 characters; use a fixed-size opaque scope token so the
    # key always fits the 64-character database column and does not expose bank identifiers.
    scope = hashlib.sha256((tenant_id or "__single__").encode("utf-8")).hexdigest()[:16]
    return f"daily:{scope}:{day}"


def _local_signing() -> Tuple[str, str]:
    member = os.getenv("FEDERATION_INTEL_MEMBER_ID", "").strip()
    secret = os.getenv("FEDERATION_INTEL_SIGNING_SECRET", "").strip()
    if not member or len(secret) < 32:
        raise HTTPException(503, "Configure FEDERATION_INTEL_MEMBER_ID and a 32+ character FEDERATION_INTEL_SIGNING_SECRET")
    return member, secret


def export_daily_release(session: Session, now: Optional[datetime] = None) -> Dict[str, Any]:
    now = now or _now()
    member, secret = _local_signing()
    day = now.date().isoformat()
    tenant_id = _federation_tenant()
    release_key = _release_key(tenant_id, day)
    tenant_clause = PrivacyRelease.tenant_id.is_(None) if tenant_id is None else PrivacyRelease.tenant_id == tenant_id
    existing = session.exec(select(PrivacyRelease).where(
        PrivacyRelease.release_key == release_key, tenant_clause)).first()
    if existing:
        return {"body": json.loads(existing.payload), "signature": existing.signature, "reused": True}

    epsilon = float(os.getenv("FEDERATION_INTEL_EPSILON", "0.4"))
    daily_budget = float(os.getenv("FEDERATION_INTEL_DAILY_BUDGET", "1.0"))
    composition_budget = float(os.getenv("FEDERATION_INTEL_COMPOSITION_BUDGET", "5.0"))
    composition_days = max(1, int(os.getenv("FEDERATION_INTEL_COMPOSITION_WINDOW_DAYS", "30")))
    if (not all(math.isfinite(value) for value in (epsilon, daily_budget, composition_budget))
            or epsilon <= 0 or epsilon > 1 or daily_budget <= 0 or epsilon > daily_budget):
        raise HTTPException(409, "Configured epsilon exceeds or invalidates the daily privacy budget")
    if composition_budget <= 0 or composition_days < 1:
        raise HTTPException(503, "Configure a positive federation composition budget and window")
    composition_cutoff = (now - timedelta(days=composition_days)).isoformat()
    recent_releases = session.exec(select(PrivacyRelease).where(
        tenant_clause, PrivacyRelease.generated_at >= composition_cutoff)).all()
    epsilon_spent = sum(float(release.epsilon) for release in recent_releases)
    if epsilon_spent + epsilon > composition_budget + 1e-12:
        raise HTTPException(
            409,
            f"Configured release would exceed the {composition_days}-day cumulative privacy budget "
            f"({epsilon_spent:.3f} spent, {epsilon:.3f} requested, {composition_budget:.3f} allowed)",
        )
    min_k = max(5, RELEASE_MIN_K)
    pattern_tenant_clause = DiscoveryPattern.tenant_id.is_(None) if tenant_id is None else DiscoveryPattern.tenant_id == tenant_id
    candidates = session.exec(select(DiscoveryPattern).where(
        DiscoveryPattern.status == "CANDIDATE", pattern_tenant_clause)).all()
    # Contribution bounding: each pseudonymous account is assigned to at most one pattern in
    # a release. This bounds the released count vector's per-account L1 contribution to one.
    candidate_keys = {p.pattern_key for p in candidates}
    contributions: Dict[str, set] = {}
    if candidate_keys:
        evidence_tenant_clause = (DiscoveryEvidence.tenant_id.is_(None) if tenant_id is None
                                  else DiscoveryEvidence.tenant_id == tenant_id)
        evidence_rows = session.exec(select(DiscoveryEvidence.pattern_key, DiscoveryEvidence.account_token)
                                     .where(DiscoveryEvidence.pattern_key.in_(list(candidate_keys)),
                                            evidence_tenant_clause)).all()
        for pattern_key_value, token in evidence_rows:
            contributions.setdefault(str(token), set()).add(str(pattern_key_value))
    bounded_counts = Counter(min(keys) for keys in contributions.values() if keys)
    released = []
    for pattern in candidates:
        support = int(bounded_counts.get(pattern.pattern_key, 0))
        if support < min_k:
            continue
        noisy = float(support) + _laplace(1.0 / epsilon)
        if noisy < min_k:
            continue
        released.append({
            "pattern_key": pattern.pattern_key,
            "feature_codes": json.loads(pattern.feature_codes or "[]"),
            "noisy_accounts": round(noisy, 2),
        })
    body = {
        "member": member,
        "release_id": secrets.token_hex(16),
        "generated_at": now.isoformat(),
        "epsilon": epsilon,
        "patterns": sorted(released, key=lambda x: x["pattern_key"]),
        "privacy": {"mechanism": "Laplace", "unit": "one_pattern_per_pseudonymous_account_per_release",
                    "contribution_cap": 1, "minimum_group_size": min_k, "epsilon": epsilon,
                    "note": "Laplace-noised bounded aggregates; privacy mechanism requires independent deployment review"},
    }
    signature = "sha256=" + hmac.new(secret.encode(), _canonical(body), hashlib.sha256).hexdigest()
    session.add(PrivacyRelease(release_key=release_key, generated_at=now.isoformat(), epsilon=epsilon,
                               payload=json.dumps(body, sort_keys=True), signature=signature, tenant_id=tenant_id))
    session.flush()
    session.commit()
    return {"body": body, "signature": signature, "reused": False}


def ingest_peer_release(session: Session, body: PeerPatternIn, signature: str, now: Optional[datetime] = None) -> Dict:
    peers = _peer_keys()
    secret = peers.get(body.member)
    if not secret:
        raise HTTPException(403, "Unknown federation intelligence member")
    expected = "sha256=" + hmac.new(secret.encode(), _canonical(body.model_dump(exclude_none=True)), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature or ""):
        raise HTTPException(403, "Invalid federation intelligence signature")
    generated = _iso(body.generated_at)
    now = now or _now()
    if not generated or generated > now + timedelta(minutes=5) or generated < now - timedelta(hours=48):
        raise HTTPException(422, "Federation release timestamp is outside the accepted 48-hour window")
    if body.member == os.getenv("FEDERATION_INTEL_MEMBER_ID", "").strip():
        raise HTTPException(422, "A bank cannot ingest its own release")
    tenant_id = _federation_tenant()
    tenant_clause = PeerPatternRelease.tenant_id.is_(None) if tenant_id is None else PeerPatternRelease.tenant_id == tenant_id
    exists = session.exec(select(PeerPatternRelease).where(
        PeerPatternRelease.member_id == body.member, PeerPatternRelease.release_id == body.release_id,
        tenant_clause
    )).first()
    if exists:
        raise HTTPException(409, "Federation release has already been ingested")
    row = PeerPatternRelease(
        member_id=body.member, release_id=body.release_id, generated_at=generated.isoformat(),
        expires_at=(generated + timedelta(hours=48)).isoformat(),
        payload=json.dumps(body.model_dump(exclude_none=True), sort_keys=True),
        tenant_id=tenant_id,
    )
    session.add(row)
    session.flush()
    session.commit()
    return {"accepted": True, "member": body.member, "release_id": body.release_id,
            "patterns_received": len(body.patterns), "expires_at": row.expires_at}


async def require_federation_platform(request: Request, _key: str = Depends(verify_api_key)):
    principal = getattr(request.state, "principal", None)
    if (not isinstance(principal, dict) or "tenant_id" not in principal
            or principal.get("tenant_id") not in (None, "__none__")):
        raise HTTPException(403, "Federation intelligence administration requires a platform credential")


router = APIRouter(prefix="/v1/admin/intelligence", tags=["Strategic intelligence"],
                   dependencies=[Depends(verify_api_key)])


@router.get("/patterns")
def list_discovered_patterns(limit: int = 100, session: Session = Depends(get_session)):
    """Only aggregate candidates are exposed; individual account evidence is never returned."""
    limit = max(1, min(int(limit), 500))
    rows = session.exec(select(DiscoveryPattern).order_by(DiscoveryPattern.last_seen.desc()).limit(limit)).all()
    return {"patterns": [
        {"pattern_key": p.pattern_key, "feature_codes": json.loads(p.feature_codes or "[]"),
         "observations": p.observations, "distinct_accounts": p.distinct_accounts,
         "active_days": p.active_days, "status": p.status, "first_seen": p.first_seen, "last_seen": p.last_seen}
        for p in rows
    ]}


@router.get("/federation/export", dependencies=[Depends(require_federation_platform)])
def federation_export(session: Session = Depends(get_session)):
    """Create one idempotent, budgeted daily signed Laplace-noised aggregate release."""
    result = export_daily_release(session)
    return JSONResponseCompatible(result)


def JSONResponseCompatible(result: Dict[str, Any]):
    from fastapi.responses import JSONResponse
    return JSONResponse(content=result["body"], headers={"X-Federation-Signature": result["signature"],
                                                         "X-Federation-Release-Reused": str(result["reused"]).lower()})


@router.post("/federation/ingest", status_code=202, dependencies=[Depends(require_federation_platform)])
def federation_ingest(body: PeerPatternIn, x_federation_signature: str = Header(""),
                      session: Session = Depends(get_session)):
    return ingest_peer_release(session, body, x_federation_signature)


@router.get("/federation/status", dependencies=[Depends(require_federation_platform)])
def federation_status(session: Session = Depends(get_session)):
    tenant_id = _federation_tenant()
    tenant_clause = PeerPatternRelease.tenant_id.is_(None) if tenant_id is None else PeerPatternRelease.tenant_id == tenant_id
    rows = session.exec(select(PeerPatternRelease).where(tenant_clause)
                        .order_by(PeerPatternRelease.generated_at.desc()).limit(500)).all()
    return {
        "configured": bool(os.getenv("FEDERATION_INTEL_MEMBER_ID") and os.getenv("FEDERATION_INTEL_SIGNING_SECRET")),
        "member": os.getenv("FEDERATION_INTEL_MEMBER_ID") or None,
        "configured_peers": sorted(_peer_keys()),
        "active_peer_releases": sum(1 for r in rows if r.expires_at >= _now().isoformat()),
        "privacy_release_today": bool(session.exec(select(PrivacyRelease).where(
            PrivacyRelease.release_key == _release_key(_federation_tenant(), _now().date().isoformat()),
            PrivacyRelease.tenant_id.is_(None) if _federation_tenant() is None
            else PrivacyRelease.tenant_id == _federation_tenant())).first()),
        "minimum_group_size": max(5, RELEASE_MIN_K),
        "epsilon_per_release": float(os.getenv("FEDERATION_INTEL_EPSILON", "0.4")),
        "daily_epsilon_budget": float(os.getenv("FEDERATION_INTEL_DAILY_BUDGET", "1.0")),
        "composition_epsilon_budget": float(os.getenv("FEDERATION_INTEL_COMPOSITION_BUDGET", "5.0")),
        "composition_window_days": max(1, int(os.getenv("FEDERATION_INTEL_COMPOSITION_WINDOW_DAYS", "30"))),
    }
