"""Mule defences at account opening.

Most scam money lands in accounts opened for the purpose: by recruits paid for their identity, or in batches
from one phone or agent. The signs are visible on the day the account is opened, long before the first scam
payment arrives:

* IDENTITY_REPEAT_OPENINGS   the same identity (BVN, Ghana Card, SA ID, CPF... see national_ids) opening account
                             after account (default 3+ in 30 days)
* DEVICE_SHARED_IDENTITIES   one device used to open accounts for several different identities (default 3+ in 30 days)
* PHONE_SHARED_IDENTITIES    one phone number registered by several different identities (default 2+ in 30 days)
* DEVICE_OPENING_BURST       one device opening many accounts within a day (default 4+ in 24 hours)
* CONSORTIUM_REPORTED_DEVICE / CONSORTIUM_REPORTED_PHONE
                             the device or phone was reported for fraud by other member banks

Every opening is recorded (OnboardingRecord). Identity numbers and phone numbers are stored only as keyed hashes
(ONBOARDING_HASH_KEY, falling back to SENTINEL_API_KEY), enough to recognise a repeat without keeping the
number. When the opening names the account, the account's opening date and risk are kept, and inbound scoring
uses them: a risky opening that starts collecting money from strangers is the clearest mule pattern there is.
"""
from __future__ import annotations

from .tenancy import by_account
import hashlib
import hmac
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple

from sqlmodel import Field, Session, SQLModel, func, select


def _now() -> datetime:
    return datetime.now(timezone.utc)


class OnboardingRecord(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    account_id: Optional[str] = Field(default=None, index=True, max_length=128)
    id_type: str = Field(default="NG_BVN", max_length=32, sa_column_kwargs={"server_default": "NG_BVN"})
    identity_hash: str = Field(index=True, max_length=64)
    phone_hash: Optional[str] = Field(default=None, index=True, max_length=64)
    device_id: Optional[str] = Field(default=None, index=True, max_length=256)
    ip_address: Optional[str] = Field(default=None, max_length=64)
    score: float = 0.0
    flags: str = Field(default="", max_length=1000)
    created_at: str = Field(default_factory=lambda: _now().isoformat(), index=True)
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)
    # During an ONBOARDING_HASH_KEY rotation, the identity's hash under the previous key too: it ties this
    # person's old and new hashes together, so they count as one identity across the rotation.
    identity_hash_previous: Optional[str] = Field(default=None, index=True, max_length=64)


def _distinct_people(pairs, own) -> int:
    """Distinct identities among (identity_hash, identity_hash_previous) rows, excluding the applicant
    (whose hashes under every key are ``own``): hashes tied by an alias are one person."""
    parent: Dict[str, str] = {}

    def find(x: str) -> str:
        while parent.setdefault(x, x) != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        parent[find(a)] = find(b)

    own = [h for h in own if h]
    for h in own[1:]:
        union(own[0], h)
    for identity, previous in pairs:
        find(identity)
        if previous:
            union(identity, previous)
    excluded = {find(h) for h in own}
    return len({find(identity) for identity, _ in pairs} - excluded)


THRESHOLDS = {
    "identity_openings": int(os.getenv("ONBOARD_IDENTITY_REPEAT_MAX", os.getenv("ONBOARD_BVN_REPEAT_MAX", "2"))),
    "device_identities": int(os.getenv("ONBOARD_DEVICE_IDENTITIES_MAX", "2")),
    "phone_identities": int(os.getenv("ONBOARD_PHONE_IDENTITIES_MAX", "1")),
    "device_burst": int(os.getenv("ONBOARD_DEVICE_BURST_MAX", "3")),        # more than this in 24 hours
}
POINTS = {
    "IDENTITY_REPEAT_OPENINGS": 25, "DEVICE_SHARED_IDENTITIES": 40, "PHONE_SHARED_IDENTITIES": 30,
    "DEVICE_OPENING_BURST": 25, "CONSORTIUM_REPORTED_DEVICE": 40, "CONSORTIUM_REPORTED_PHONE": 30,
}
RISKY_OPENING_SCORE = 50.0


def _key() -> bytes:
    from .config import hashing_key

    return hashing_key("ONBOARDING_HASH_KEY")


def pseudonym(kind: str, value: Optional[str]) -> Optional[str]:
    """Keyed hash. kind "phone" hashes the E.164 form; an identity kind is its id_type (NG_BVN, ZA_ID...),
    and the value must already be normalised (national_ids.validate)."""
    if kind == "phone":
        from .phones import e164

        value = e164(value)                          # 0803... at home and +234 803... are the same number
    value = re.sub(r"\s", "", value or "")
    if not value:
        return None
    label = "bvn" if kind == "NG_BVN" else kind         # BVNs keep the label they were hashed with in 2.7.3
    return hmac.new(_key(), f"{label}:{value}".encode(), hashlib.sha256).hexdigest()


def pseudonyms(kind: str, value: Optional[str]) -> List[str]:
    """The value's hash under the current key and every previous key (ONBOARDING_HASH_KEY_PREVIOUS), so
    openings recorded before a key rotation still match."""
    from .config import hashing_keys

    current = pseudonym(kind, value)
    if current is None:
        return []
    if kind == "phone":
        from .phones import e164

        value = e164(value)
    value = re.sub(r"\s", "", value or "")
    label = "bvn" if kind == "NG_BVN" else kind
    out = [current]
    for key in hashing_keys("ONBOARDING_HASH_KEY")[1:]:
        h = hmac.new(key, f"{label}:{value}".encode(), hashlib.sha256).hexdigest()
        if h not in out:
            out.append(h)
    return out


def assess(session: Session, id_type: str, id_number: str, phone: Optional[str],
           device_id: Optional[str]) -> Tuple[float, List[str]]:
    """Identity-reuse points and flags for one opening, from earlier openings (not counting this one)."""
    from .consortium import consortium

    month = (_now() - timedelta(days=30)).isoformat()
    day = (_now() - timedelta(days=1)).isoformat()
    ident_hs, phone_hs = pseudonyms(id_type, id_number), pseudonyms("phone", phone)
    ident_h, phone_h = (ident_hs or [None])[0], (phone_hs or [None])[0]
    flags: List[str] = []

    if ident_h:
        openings = session.exec(select(func.count()).select_from(OnboardingRecord).where(
            OnboardingRecord.identity_hash.in_(ident_hs), OnboardingRecord.created_at >= month)).one()
        if openings >= THRESHOLDS["identity_openings"]:
            flags.append("IDENTITY_REPEAT_OPENINGS")
    if device_id:
        pairs = session.exec(select(OnboardingRecord.identity_hash, OnboardingRecord.identity_hash_previous).where(
            OnboardingRecord.device_id == device_id, OnboardingRecord.created_at >= month)).all()
        if _distinct_people(pairs, ident_hs) >= THRESHOLDS["device_identities"]:
            flags.append("DEVICE_SHARED_IDENTITIES")
        burst = session.exec(select(func.count()).select_from(OnboardingRecord).where(
            OnboardingRecord.device_id == device_id, OnboardingRecord.created_at >= day)).one()
        if burst >= THRESHOLDS["device_burst"]:
            flags.append("DEVICE_OPENING_BURST")
    if phone_h:
        pairs = session.exec(select(OnboardingRecord.identity_hash, OnboardingRecord.identity_hash_previous).where(
            OnboardingRecord.phone_hash.in_(phone_hs), OnboardingRecord.created_at >= month)).all()
        if _distinct_people(pairs, ident_hs) >= THRESHOLDS["phone_identities"]:
            flags.append("PHONE_SHARED_IDENTITIES")
    for hit in consortium.lookup([("device", device_id, "device"), ("phone", phone, "phone")]):
        if hit["score"] >= 25:
            flags.append("CONSORTIUM_REPORTED_DEVICE" if hit["entity_type"] == "device" else "CONSORTIUM_REPORTED_PHONE")
    return float(sum(POINTS[f] for f in flags)), flags


def record(session: Session, id_type: str, id_number: str, phone: Optional[str], device_id: Optional[str], ip_address: Optional[str],
           score: float, flags: List[str], account_id: Optional[str] = None) -> OnboardingRecord:
    """Store the opening; with an account, also its opening date for the inbound mule checks."""
    from .payment_controls import PaymentPreference

    hashes = pseudonyms(id_type, id_number)
    row = OnboardingRecord(account_id=account_id, id_type=id_type, identity_hash=(hashes or [""])[0],
                           identity_hash_previous=hashes[1] if len(hashes) > 1 else None,
                           phone_hash=pseudonym("phone", phone),
                           device_id=device_id, ip_address=ip_address, score=score, flags=",".join(flags)[:1000])
    session.add(row)
    if account_id:
        pref = by_account(session, PaymentPreference, account_id) or PaymentPreference(account_id=account_id)
        if not pref.opened_at:
            pref.opened_at = row.created_at
            session.add(pref)
    session.commit()
    session.refresh(row)
    return row


def opening_risk(session: Session, account_id: str) -> Optional[Dict]:
    """The account's most recent opening record, if SentinelNG scored it."""
    row = session.exec(select(OnboardingRecord).where(OnboardingRecord.account_id == account_id)
                       .order_by(OnboardingRecord.id.desc())).first()
    if not row:
        return None
    return {"score": row.score, "flags": [f for f in row.flags.split(",") if f], "opened_at": row.created_at}
