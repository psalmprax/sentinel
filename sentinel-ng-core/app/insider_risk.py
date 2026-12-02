"""Insider risk: staff activity analytics from the bank's own audit trail.

Many large frauds need someone inside: customer data looked up and passed to fraudsters, a customer's
phone number changed just before an account takeover, held payments released, bulk exports. Banks send
their core-banking and back-office audit events to ``POST /v1/staff-activity``; this module scores each
staff member on observed facts only, against their own peers:

- **TOUCHED_THEN_DEFRAUDED**: accounts the staff member viewed or changed that became fraud victims within
  ``INSIDER_VICTIM_DAYS`` (14) days: a confirmed-fraud case or a fraud claim not denied. Changing contact
  details before a takeover weighs more than a lookup.
- **LOOKUP_VOLUME_ANOMALY**: customer lookups at least 5x the median of staff with activity in the window.
- **OVERRIDE_ANOMALY**: overrides (releasing held or declined payments, approving alerts) at least 3x the
  peer median.
- **BULK_EXPORT**: an export of ``INSIDER_BULK_EXPORT_RECORDS`` (500) records or more.
- **OFF_HOURS_ACCESS**: at least 20% of activity between 22:00 and 05:00 in the jurisdiction's time zone.
- **SELF_DEALING**: activity on an account the staff member is linked to (their own or a relative's, as
  registered in their staff profile).
- **STAFF_WATCHLIST**: staff the bank placed on its watch list.

Each finding lists the evidence (event ids, accounts), so investigators can check it. Scores never use
random or inferred data, and nothing here acts against an employee: it produces leads for a human.
"""
from __future__ import annotations

import bisect
import os
import statistics
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from zoneinfo import ZoneInfo

from pydantic import BaseModel, Field as PField, field_validator
from sqlalchemy import UniqueConstraint
from sqlmodel import Field, Session, SQLModel, select

from .models import utc_now_iso

STAFF_EVENT_TYPES = ("customer_lookup", "contact_change", "account_change", "override", "export", "login")
POINTS = {
    "TOUCHED_THEN_DEFRAUDED": 40,
    "CHANGED_THEN_DEFRAUDED": 50,
    "LOOKUP_VOLUME_ANOMALY": 20,
    "OVERRIDE_ANOMALY": 25,
    "BULK_EXPORT": 30,
    "OFF_HOURS_ACCESS": 15,
    "SELF_DEALING": 40,
    "STAFF_WATCHLIST": 30,
}


class StaffEvent(SQLModel, table=True):
    __tablename__ = "staff_event"

    id: Optional[int] = Field(default=None, primary_key=True)
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)
    staff_id: str = Field(index=True, max_length=64)
    event_type: str = Field(max_length=24)
    account_id: Optional[str] = Field(default=None, index=True, max_length=128)
    branch_id: Optional[str] = Field(default=None, max_length=32)
    record_count: Optional[int] = None
    detail: Optional[str] = Field(default=None, max_length=200)
    occurred_at: str = Field(index=True, max_length=40)
    created_at: str = Field(default_factory=utc_now_iso)


class StaffProfile(SQLModel, table=True):
    """What the bank tells us about a staff member: linked accounts and watch-list status."""
    __tablename__ = "staff_profile"
    __table_args__ = (UniqueConstraint("tenant_id", "staff_id", name="uq_staff_profile_tenant_staff"),)

    id: Optional[int] = Field(default=None, primary_key=True)
    staff_id: str = Field(index=True, max_length=64)      # unique per bank, not across banks
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)
    linked_accounts: Optional[str] = Field(default=None, max_length=2000)   # comma-separated account ids
    watchlisted: bool = False
    updated_at: str = Field(default_factory=utc_now_iso)


class StaffEventIn(BaseModel):
    staff_id: str = PField(min_length=1, max_length=64)
    event_type: str
    account_id: Optional[str] = PField(None, max_length=128)
    branch_id: Optional[str] = PField(None, max_length=32)
    record_count: Optional[int] = PField(None, ge=0)
    detail: Optional[str] = PField(None, max_length=200)
    occurred_at: str

    @field_validator("event_type")
    @classmethod
    def _type(cls, value: str) -> str:
        value = (value or "").lower()
        if value not in STAFF_EVENT_TYPES:
            raise ValueError(f"event_type must be one of {', '.join(STAFF_EVENT_TYPES)}")
        return value

    @field_validator("occurred_at")
    @classmethod
    def _when(cls, value: str) -> str:
        return _iso(value)


class StaffActivityBatch(BaseModel):
    events: List[StaffEventIn] = PField(min_length=1, max_length=5000)


class StaffProfileIn(BaseModel):
    linked_accounts: List[str] = PField(default_factory=list, max_length=200)
    watchlisted: bool = False


def _iso(value: Any) -> str:
    try:
        when = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("occurred_at must be an ISO 8601 timestamp")
    when = when if when.tzinfo else when.replace(tzinfo=timezone.utc)
    return when.astimezone(timezone.utc).isoformat()


def ingest(session: Session, batch: StaffActivityBatch) -> int:
    for e in batch.events:
        session.add(StaffEvent(**e.model_dump()))
    session.commit()
    return len(batch.events)


def upsert_profile(session: Session, staff_id: str, body: StaffProfileIn) -> StaffProfile:
    profile = _profile(session, staff_id) or StaffProfile(staff_id=staff_id)
    profile.linked_accounts = ",".join(sorted({a.strip() for a in body.linked_accounts if a.strip()})) or None
    profile.watchlisted = body.watchlisted
    profile.updated_at = utc_now_iso()
    session.add(profile)
    session.commit()
    session.refresh(profile)
    return profile


def _profile(session: Session, staff_id: str) -> Optional[StaffProfile]:
    """This bank's profile for ``staff_id`` (queries are tenant-scoped)."""
    return session.exec(select(StaffProfile).where(StaffProfile.staff_id == staff_id)).first()


def _victims(session: Session, accounts: List[str], since: str) -> Dict[str, str]:
    """account -> earliest fraud date (confirmed-fraud case or a claim not denied) since ``since``."""
    from .case_management import FraudCase
    from .claims import FraudClaim

    first: Dict[str, str] = {}
    if not accounts:
        return first
    for chunk in (accounts[i:i + 500] for i in range(0, len(accounts), 500)):
        for acct, when in session.exec(select(FraudCase.related_account_id, FraudCase.created_at).where(
                FraudCase.related_account_id.in_(chunk), FraudCase.outcome == "fraud_confirmed",
                FraudCase.created_at >= since)).all():
            first[acct] = min(first.get(acct, when), when)
        for acct, when in session.exec(select(FraudClaim.claimant_account_id, FraudClaim.submitted_at).where(
                FraudClaim.claimant_account_id.in_(chunk), FraudClaim.status != "DENIED",
                FraudClaim.submitted_at >= since)).all():
            first[acct] = min(first.get(acct, when), when)
    return first


def _local_hour(ts: str, zone: ZoneInfo) -> int:
    return datetime.fromisoformat(ts).astimezone(zone).hour


class _Window:
    """The window's events grouped by staff member, with the peer counts every score compares against:
    built once, so listing every staff member costs one pass rather than one per person."""

    def __init__(self, events: List[StaffEvent]):
        self.by_staff: Dict[str, List[StaffEvent]] = defaultdict(list)
        for e in events:
            self.by_staff[e.staff_id].append(e)
        self.lookups = Counter(e.staff_id for e in events if e.event_type == "customer_lookup")
        self.overrides = Counter(e.staff_id for e in events if e.event_type == "override")
        self.active = set(self.by_staff)
        self.victims: Optional[Dict[str, str]] = None   # set by leads(): one lookup for every staff member
        self._sorted: Dict[str, List[int]] = {}

    def load_victims(self, session: Session, since: str) -> None:
        touched = {e.account_id for e in self.events_touching_accounts()}
        self.victims = _victims(session, sorted(touched), since)

    def events_touching_accounts(self):
        for events in self.by_staff.values():
            for e in events:
                if e.account_id and e.event_type in ("customer_lookup", "contact_change", "account_change"):
                    yield e

    def peer_median(self, counter: Counter, kind: str, staff_id: str) -> float:
        """Median over active staff other than this one: sorted once per kind, then this person's value is
        left out by index."""
        values = self._sorted.get(kind)
        if values is None:
            values = self._sorted[kind] = sorted(counter.get(s, 0) for s in self.active)
        skip = bisect.bisect_left(values, counter.get(staff_id, 0)) if staff_id in self.active else None
        n = len(values) - (skip is not None)
        if n <= 0:
            return 0.0

        def at(i: int) -> int:   # i-th value with `skip` removed
            return values[i + 1] if skip is not None and i >= skip else values[i]

        return float(at(n // 2)) if n % 2 else (at(n // 2 - 1) + at(n // 2)) / 2


def leads(session: Session, days: int = 30, limit: int = 100) -> Dict[str, Any]:
    """Staff with findings in the window, highest score first (one pass over the window's events).

    Staff ids are unique only within a bank: a request without a bank (a platform operator) scores each bank
    separately, in that bank's context, so profiles, peers and victims never mix banks."""
    from .tenancy import NO_BANK, NO_BANK_SCOPE, current_tenant, reset_current_tenant, set_current_tenant

    since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    events = session.exec(select(StaffEvent).where(StaffEvent.occurred_at >= since)).all()
    profiles = session.exec(select(StaffProfile)).all()
    banks = {e.tenant_id for e in events} | {p.tenant_id for p in profiles}
    platform = current_tenant() is None
    if not platform:
        groups = {current_tenant(): (events, profiles)}
    else:
        # Every bank on its own, including staff with no bank, each in its own scope; every lead names its
        # bank so a case can be opened for exactly that person.
        groups = {b: ([e for e in events if e.tenant_id == b], [p for p in profiles if p.tenant_id == b])
                  for b in banks}
    scored, active = [], 0
    for bank, (bank_events, bank_profiles) in groups.items():
        token = set_current_tenant(bank if bank is not None else NO_BANK_SCOPE) if platform else None
        try:
            window = _Window(bank_events)
            window.load_victims(session, since)
            by_staff = {p.staff_id: p for p in bank_profiles}
            staff = window.active | {s for s, p in by_staff.items() if p.watchlisted}
            active += len(staff)
            for s in sorted(staff):
                result = score_staff(session, s, days, window=window, profile=by_staff.get(s))
                if platform:
                    result["tenant_id"] = bank or NO_BANK
                scored.append(result)
        finally:
            if token is not None:
                reset_current_tenant(token)
    flagged = sorted((r for r in scored if r["risk_score"] > 0), key=lambda r: (-r["risk_score"], r["staff_id"]))
    return {"window_days": days, "staff_with_activity": active, "leads": flagged[:limit]}


_NO_PROFILE = object()


def score_staff(session: Session, staff_id: str, days: int = 30, window: Optional[_Window] = None,
                profile: Any = _NO_PROFILE) -> Dict[str, Any]:
    now = datetime.now(timezone.utc)
    since = (now - timedelta(days=days)).isoformat()
    victim_days = int(os.getenv("INSIDER_VICTIM_DAYS", "14"))
    bulk = int(os.getenv("INSIDER_BULK_EXPORT_RECORDS", "500"))

    if window is None:
        window = _Window(session.exec(select(StaffEvent).where(StaffEvent.occurred_at >= since)).all())
    mine = window.by_staff.get(staff_id, [])
    findings: List[Dict[str, Any]] = []

    def add(code: str, **evidence):
        findings.append({"code": code, "points": POINTS[code], "evidence": evidence})

    # Touched, then defrauded
    touched = defaultdict(list)
    for e in mine:
        if e.account_id and e.event_type in ("customer_lookup", "contact_change", "account_change"):
            touched[e.account_id].append(e)
    if window.victims is not None:      # looked up once for everyone (leads)
        victims = {a: window.victims[a] for a in touched if a in window.victims}
    else:
        victims = _victims(session, list(touched), since)
    hits, changed_hits = [], []
    for acct, fraud_at in victims.items():
        for e in touched[acct]:
            gap = datetime.fromisoformat(fraud_at) - datetime.fromisoformat(e.occurred_at)
            if timedelta(0) <= gap <= timedelta(days=victim_days):
                (changed_hits if e.event_type == "contact_change" else hits).append(
                    {"account_id": acct, "event_id": e.id, "event_type": e.event_type,
                     "days_before_fraud": round(gap.total_seconds() / 86400, 1)})
                break
    if changed_hits:
        add("CHANGED_THEN_DEFRAUDED", accounts=changed_hits)
    if len(hits) >= 2:
        add("TOUCHED_THEN_DEFRAUDED", accounts=hits)

    # Peer comparisons (staff with any activity in the window)
    lookups, overrides = window.lookups, window.overrides
    med = window.peer_median(lookups, "lookups", staff_id)
    if lookups[staff_id] >= 50 and med > 0 and lookups[staff_id] >= 5 * med:
        add("LOOKUP_VOLUME_ANOMALY", lookups=lookups[staff_id], peer_median=med)
    med = window.peer_median(overrides, "overrides", staff_id)
    if overrides[staff_id] >= 5 and overrides[staff_id] >= 3 * max(med, 1):
        add("OVERRIDE_ANOMALY", overrides=overrides[staff_id], peer_median=med)

    exports = [e for e in mine if e.event_type == "export" and (e.record_count or 0) >= bulk]
    if exports:
        add("BULK_EXPORT", events=[{"event_id": e.id, "records": e.record_count} for e in exports[:20]])

    from .jurisdictions import get_jurisdiction

    zone = ZoneInfo(get_jurisdiction().timezone or "UTC")
    off = [e for e in mine if _local_hour(e.occurred_at, zone) >= 22 or _local_hour(e.occurred_at, zone) < 5]
    if len(mine) >= 5 and len(off) / len(mine) >= 0.2:
        add("OFF_HOURS_ACCESS", off_hours=len(off), total=len(mine), timezone=str(zone))

    if profile is _NO_PROFILE:
        profile = _profile(session, staff_id)
    linked = set((profile.linked_accounts or "").split(",")) - {""} if profile else set()
    own = [e for e in mine if e.account_id in linked]
    if own:
        add("SELF_DEALING", events=[{"event_id": e.id, "account_id": e.account_id, "event_type": e.event_type}
                                    for e in own[:20]])
    if profile and profile.watchlisted:
        add("STAFF_WATCHLIST")

    score = min(sum(f["points"] for f in findings), 100)
    return {
        "staff_id": staff_id,
        "window_days": days,
        "events": len(mine),
        "risk_score": score,
        "status": "FLAGGED" if score >= 40 else "WATCH" if score > 0 else "CLEAN",
        "findings": findings,
        "alerts": [f["code"] for f in findings],
    }


def banks_of_staff(session: Session, staff_id: str) -> List[Optional[str]]:
    """The banks that have a staff member with this id (ids are unique only within a bank)."""
    banks = set(session.exec(select(StaffEvent.tenant_id).where(StaffEvent.staff_id == staff_id).distinct()).all())
    banks |= set(session.exec(select(StaffProfile.tenant_id).where(StaffProfile.staff_id == staff_id)).all())
    return sorted(banks, key=lambda b: b or "")


def open_case(session: Session, staff_id: str, days: int = 30, actor: Optional[str] = None) -> Dict[str, Any]:
    """Turn a staff member's findings into an investigation case (one open case per staff member).

    The case carries every finding and its evidence, so it goes through the same queue, assignment and
    resolution as fraud alerts. Refused when there is nothing to investigate.
    """
    import json
    import secrets

    from .case_management import CasePriority, CaseStatus, FraudCase

    result = score_staff(session, staff_id, days)
    if not result["findings"]:
        raise ValueError(f"no insider-risk findings for {staff_id} in the last {days} days")
    marker = f"insider:{staff_id}"
    existing = session.exec(select(FraudCase).where(
        FraudCase.title == f"Insider risk: staff {staff_id}",
        FraudCase.status.in_([CaseStatus.OPEN.value, CaseStatus.IN_PROGRESS.value, CaseStatus.PENDING.value]))).first()
    if existing:
        return {"case_id": existing.case_id, "created": False, "staff_id": staff_id}
    lines = [f"{marker} | score {result['risk_score']} ({result['status']}) over {days} days, {result['events']} events"]
    for f in result["findings"]:
        lines.append(f"- {f['code']} (+{f['points']}): {json.dumps(f['evidence'], default=str)[:1500]}")
    case = FraudCase(
        case_id=f"CASE_{secrets.token_hex(6).upper()}",
        title=f"Insider risk: staff {staff_id}",
        description="\n".join(lines)[:8000],
        priority=(CasePriority.HIGH if result["status"] == "FLAGGED" else CasePriority.MEDIUM).value,
        created_by=actor,
        restricted=True,     # names an employee: admins only, like the leads themselves
    )
    session.add(case)
    session.commit()
    return {"case_id": case.case_id, "created": True, "staff_id": staff_id}
