"""Mule defences at account opening.

Most scam money lands in accounts opened for the purpose: by recruits paid for their identity, or in batches
from one phone or agent. The signs are visible on the day the account is opened, long before the first scam
payment arrives:

* BVN_REPEAT_OPENINGS        the same BVN opening account after account (default 3+ in 30 days)
* DEVICE_SHARED_IDENTITIES   one device used to open accounts for several different BVNs (default 3+ in 30 days)
* PHONE_SHARED_IDENTITIES    one phone number registered by several different BVNs (default 2+ in 30 days)
* DEVICE_OPENING_BURST       one device opening many accounts within a day (default 4+ in 24 hours)
* CONSORTIUM_REPORTED_DEVICE / CONSORTIUM_REPORTED_PHONE
                             the device or phone was reported for fraud by other member banks

Every opening is recorded (OnboardingRecord). BVNs and phone numbers are stored only as keyed hashes
(ONBOARDING_HASH_KEY, falling back to SENTINEL_API_KEY), enough to recognise a repeat without keeping the
number. When the opening names the account, the account's opening date and risk are kept, and inbound scoring
uses them: a risky opening that starts collecting money from strangers is the clearest mule pattern there is.
"""
from __future__ import annotations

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
    bvn_hash: str = Field(index=True, max_length=64)
    phone_hash: Optional[str] = Field(default=None, index=True, max_length=64)
    device_id: Optional[str] = Field(default=None, index=True, max_length=256)
    ip_address: Optional[str] = Field(default=None, max_length=64)
    score: float = 0.0
    flags: str = Field(default="", max_length=1000)
    created_at: str = Field(default_factory=lambda: _now().isoformat(), index=True)
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)


THRESHOLDS = {
    "bvn_openings": int(os.getenv("ONBOARD_BVN_REPEAT_MAX", "2")),          # more than this in 30 days
    "device_identities": int(os.getenv("ONBOARD_DEVICE_IDENTITIES_MAX", "2")),
    "phone_identities": int(os.getenv("ONBOARD_PHONE_IDENTITIES_MAX", "1")),
    "device_burst": int(os.getenv("ONBOARD_DEVICE_BURST_MAX", "3")),        # more than this in 24 hours
}
POINTS = {
    "BVN_REPEAT_OPENINGS": 25, "DEVICE_SHARED_IDENTITIES": 40, "PHONE_SHARED_IDENTITIES": 30,
    "DEVICE_OPENING_BURST": 25, "CONSORTIUM_REPORTED_DEVICE": 40, "CONSORTIUM_REPORTED_PHONE": 30,
}
RISKY_OPENING_SCORE = 50.0


def _key() -> bytes:
    return (os.getenv("ONBOARDING_HASH_KEY") or os.getenv("SENTINEL_API_KEY") or "sentinel-onboarding").encode()


def pseudonym(kind: str, value: Optional[str]) -> Optional[str]:
    digits = re.sub(r"\D", "", value or "")
    if kind == "phone" and digits.startswith("234"):
        digits = "0" + digits[3:]                    # +234 803... and 0803... are the same number
    if not digits:
        return None
    return hmac.new(_key(), f"{kind}:{digits}".encode(), hashlib.sha256).hexdigest()


def assess(session: Session, bvn: str, phone: Optional[str], device_id: Optional[str]) -> Tuple[float, List[str]]:
    """Identity-reuse points and flags for one opening, from earlier openings (not counting this one)."""
    from .consortium import consortium

    month = (_now() - timedelta(days=30)).isoformat()
    day = (_now() - timedelta(days=1)).isoformat()
    bvn_h, phone_h = pseudonym("bvn", bvn), pseudonym("phone", phone)
    flags: List[str] = []

    if bvn_h:
        openings = session.exec(select(func.count()).select_from(OnboardingRecord).where(
            OnboardingRecord.bvn_hash == bvn_h, OnboardingRecord.created_at >= month)).one()
        if openings >= THRESHOLDS["bvn_openings"]:
            flags.append("BVN_REPEAT_OPENINGS")
    if device_id:
        identities = set(session.exec(select(OnboardingRecord.bvn_hash).where(
            OnboardingRecord.device_id == device_id, OnboardingRecord.created_at >= month)).all())
        if len(identities - {bvn_h}) >= THRESHOLDS["device_identities"]:
            flags.append("DEVICE_SHARED_IDENTITIES")
        burst = session.exec(select(func.count()).select_from(OnboardingRecord).where(
            OnboardingRecord.device_id == device_id, OnboardingRecord.created_at >= day)).one()
        if burst >= THRESHOLDS["device_burst"]:
            flags.append("DEVICE_OPENING_BURST")
    if phone_h:
        identities = set(session.exec(select(OnboardingRecord.bvn_hash).where(
            OnboardingRecord.phone_hash == phone_h, OnboardingRecord.created_at >= month)).all())
        if len(identities - {bvn_h}) >= THRESHOLDS["phone_identities"]:
            flags.append("PHONE_SHARED_IDENTITIES")
    for hit in consortium.lookup([("device", device_id, "device"), ("phone", phone, "phone")]):
        if hit["score"] >= 25:
            flags.append("CONSORTIUM_REPORTED_DEVICE" if hit["entity_type"] == "device" else "CONSORTIUM_REPORTED_PHONE")
    return float(sum(POINTS[f] for f in flags)), flags


def record(session: Session, bvn: str, phone: Optional[str], device_id: Optional[str], ip_address: Optional[str],
           score: float, flags: List[str], account_id: Optional[str] = None) -> OnboardingRecord:
    """Store the opening; with an account, also its opening date for the inbound mule checks."""
    from .payment_controls import PaymentPreference

    row = OnboardingRecord(account_id=account_id, bvn_hash=pseudonym("bvn", bvn) or "", phone_hash=pseudonym("phone", phone),
                           device_id=device_id, ip_address=ip_address, score=score, flags=",".join(flags)[:1000])
    session.add(row)
    if account_id:
        pref = session.get(PaymentPreference, account_id) or PaymentPreference(account_id=account_id)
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
