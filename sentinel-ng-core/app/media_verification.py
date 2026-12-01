"""Vendor verdicts on faces and voices, recorded so payment scoring can use them.

Only results the platform obtained itself count: a liveness attestation signed by the liveness vendor
(/v1/identity/liveness/verify) and deepfake checks run by the configured provider
(/v1/identity/video/deepfake-check, /v1/voice/deepfake-check). Signals a client reports about its own
capture (voice_sample_hash, video_* fields on /v1/score) are not trusted for scoring: they stay
experimental.

A payment by an account whose recent verification failed (within MEDIA_VERIFICATION_WINDOW_MINUTES, 30)
carries DEEPFAKE_MEDIA_DETECTED or LIVENESS_FAILED. A passed verification adds nothing.
"""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from typing import List, Optional, Tuple

from sqlmodel import Field, Session, SQLModel, select

from .models import utc_now_iso

POINTS = {"DEEPFAKE_MEDIA_DETECTED": 70, "LIVENESS_FAILED": 40}


class MediaVerification(SQLModel, table=True):
    __tablename__ = "media_verification"

    id: Optional[int] = Field(default=None, primary_key=True)
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)
    account_id: Optional[str] = Field(default=None, index=True, max_length=128)
    session_id: Optional[str] = Field(default=None, index=True, max_length=128)
    kind: str = Field(max_length=24)            # liveness | video_deepfake | voice_deepfake
    provider: Optional[str] = Field(default=None, max_length=32)
    passed: bool
    risk: Optional[float] = None
    created_at: str = Field(default_factory=utc_now_iso, index=True)


def record(session: Session, kind: str, passed: bool, *, account_id: Optional[str] = None,
           session_id: Optional[str] = None, provider: Optional[str] = None, risk: Optional[float] = None) -> None:
    if not (account_id or session_id):
        return   # nothing to tie it to a payment
    session.add(MediaVerification(kind=kind, passed=passed, account_id=account_id, session_id=session_id,
                                  provider=provider, risk=risk))
    session.commit()


def recent_failures(session: Session, account_id: Optional[str], session_id: Optional[str] = None,
                    now: Optional[datetime] = None) -> List[Tuple[str, int]]:
    """(reason code, points) for failed verifications of this account or session in the window."""
    if not (account_id or session_id):
        return []
    minutes = int(os.getenv("MEDIA_VERIFICATION_WINDOW_MINUTES", "30"))
    since = ((now or datetime.now(timezone.utc)) - timedelta(minutes=minutes)).isoformat()
    # Distinct kinds (three at most): a limit on rows could drop a rarer, heavier verdict.
    query = select(MediaVerification.kind).distinct().where(MediaVerification.passed == False,  # noqa: E712
                                                            MediaVerification.created_at >= since)
    if account_id and session_id:
        from sqlalchemy import or_

        query = query.where(or_(MediaVerification.account_id == account_id, MediaVerification.session_id == session_id))
    elif account_id:
        query = query.where(MediaVerification.account_id == account_id)
    else:
        query = query.where(MediaVerification.session_id == session_id)
    kinds = set(session.exec(query).all())
    out = []
    if kinds & {"video_deepfake", "voice_deepfake"}:
        out.append(("DEEPFAKE_MEDIA_DETECTED", POINTS["DEEPFAKE_MEDIA_DETECTED"]))
    if "liveness" in kinds:
        out.append(("LIVENESS_FAILED", POINTS["LIVENESS_FAILED"]))
    return out
