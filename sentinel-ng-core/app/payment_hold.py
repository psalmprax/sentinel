"""
Score-Before-Settlement Payment Hold
====================================
Scoring a transaction after it settles is detection; holding it before
settlement is prevention. This module implements the review-hold workflow:

  1. Caller submits the transaction for scoring with hold intent
  2. Scores in the configurable review band create a PaymentHold and return
     HELD — funds do not move until an analyst decides or the TTL expires
  3. Expiry policy is operator-controlled (auto-release vs auto-decline)

The expiry sweeper runs as a lifespan background task.
"""
import asyncio
import logging
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from sqlmodel import Field, SQLModel, Session, select

from .database import engine

logger = logging.getLogger("sentinel.holds")

HOLD_ENABLED = os.getenv("PAYMENT_HOLDS_ENABLED", "true").lower() == "true"
HOLD_MIN_SCORE = float(os.getenv("HOLD_MIN_SCORE", "50"))
HOLD_MAX_SCORE = float(os.getenv("HOLD_MAX_SCORE", "80"))  # >= this goes to freeze path, not review
HOLD_TTL_SECONDS = int(os.getenv("HOLD_TTL_SECONDS", "900"))
# What happens when review times out: fail-open (release) or fail-closed (decline).
HOLD_EXPIRY_ACTION = os.getenv("HOLD_EXPIRY_ACTION", "auto_release")  # auto_release | auto_decline
SWEEP_INTERVAL_SECONDS = int(os.getenv("HOLD_SWEEP_INTERVAL_SECONDS", "30"))

VALID_STATES = {"PENDING_HELD", "RELEASED", "DECLINED", "AUTO_RELEASED_TIMEOUT", "AUTO_DECLINED_TIMEOUT"}
TERMINAL_STATES = {"RELEASED", "DECLINED", "AUTO_RELEASED_TIMEOUT", "AUTO_DECLINED_TIMEOUT"}


class PaymentHold(SQLModel, table=True):
    """A settlement-blocking review hold."""
    __tablename__ = "payment_hold"

    hold_id: str = Field(primary_key=True)
    transaction_id: str = Field(index=True)
    sender_id: str = Field(index=True)
    receiver_id: str = Field(index=True)
    amount: float
    currency: str = "NGN"
    risk_score: float
    state: str = "PENDING_HELD"
    reason: str = ""
    decided_by: Optional[str] = None
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    expires_at: str
    decided_at: Optional[str] = None


class HoldDecisionError(Exception):
    pass


class PaymentHoldService:
    def __init__(self, engine=engine):
        self.engine = engine

    @staticmethod
    def should_hold(score: float) -> bool:
        if not HOLD_ENABLED:
            return False
        return HOLD_MIN_SCORE <= score < HOLD_MAX_SCORE

    def create_hold(self, txn, score: float) -> Dict:
        now = datetime.now(timezone.utc)
        hold = PaymentHold(
            hold_id=f"hold_{secrets.token_hex(10)}",
            transaction_id=txn.transaction_id,
            sender_id=txn.sender_id,
            receiver_id=txn.receiver_id,
            amount=float(txn.amount),
            currency=txn.currency or "NGN",
            risk_score=score,
            expires_at=(now + timedelta(seconds=HOLD_TTL_SECONDS)).isoformat(),
        )
        with Session(self.engine) as session:
            # One live hold per transaction (score retries reuse it).
            existing = session.exec(
                select(PaymentHold)
                .where(PaymentHold.transaction_id == txn.transaction_id)
                .where(PaymentHold.state == "PENDING_HELD")
            ).first()
            if existing:
                return self._to_dict(existing)
            session.add(hold)
            session.commit()
            session.refresh(hold)
        logger.info("[HOLDS] Created %s for txn %s (score %.0f)", hold.hold_id, txn.transaction_id, score)
        return self._to_dict(hold)

    def get_hold(self, hold_id: str) -> Optional[Dict]:
        with Session(self.engine) as session:
            hold = session.get(PaymentHold, hold_id)
            return self._to_dict(hold) if hold else None

    def pending_holds(self, limit: int = 100) -> List[Dict]:
        with Session(self.engine) as session:
            holds = session.exec(
                select(PaymentHold)
                .where(PaymentHold.state == "PENDING_HELD")
                .order_by(PaymentHold.created_at.desc())
                .limit(min(limit, 500))
            ).all()
            return [self._to_dict(h) for h in holds]

    def decide(self, hold_id: str, action: str, analyst: str, notes: str = "") -> Dict:
        action = action.strip().upper()
        if action not in ("RELEASE", "DECLINE"):
            raise HoldDecisionError("action must be RELEASE or DECLINE")
        now = datetime.now(timezone.utc).isoformat()
        with Session(self.engine) as session:
            hold = session.get(PaymentHold, hold_id)
            if hold is None:
                raise HoldDecisionError(f"hold {hold_id} not found")
            if hold.state != "PENDING_HELD":
                raise HoldDecisionError(f"hold already in terminal state {hold.state}")
            hold.state = "RELEASED" if action == "RELEASE" else "DECLINED"
            hold.decided_by = analyst or "unknown_analyst"
            hold.decided_at = now
            hold.reason = notes or f"ANALYST_{action}"
            session.add(hold)
            session.commit()
            session.refresh(hold)
            result = self._to_dict(hold)
        logger.info("[HOLDS] %s %s by %s", action, hold_id, analyst)
        return result

    def sweep_expired(self) -> Dict[str, int]:
        """
        Expire stale PENDING holds according to HOLD_EXPIRY_ACTION.
        Returns counts; safe to run concurrently (state check inside txn).
        """
        now_iso = datetime.now(timezone.utc).isoformat()
        expired_released = expired_declined = 0
        terminal_state = (
            "AUTO_RELEASED_TIMEOUT" if HOLD_EXPIRY_ACTION == "auto_release" else "AUTO_DECLINED_TIMEOUT"
        )
        with Session(self.engine) as session:
            stale = session.exec(
                select(PaymentHold)
                .where(PaymentHold.state == "PENDING_HELD")
                .where(PaymentHold.expires_at < now_iso)
            ).all()
            for hold in stale:
                hold.state = terminal_state
                hold.reason = f"REVIEW_TIMEOUT_{'RELEASE' if terminal_state.startswith('AUTO_RELEASED') else 'DECLINE'}"
                hold.decided_at = now_iso
                hold.decided_by = "system_sweeper"
                session.add(hold)
                if terminal_state == "AUTO_RELEASED_TIMEOUT":
                    expired_released += 1
                else:
                    expired_declined += 1
            session.commit()
        if expired_released or expired_declined:
            logger.warning("[HOLDS] Sweeper expired %d holds (%d released / %d declined)",
                           expired_released + expired_declined, expired_released, expired_declined)
        return {"expired": expired_released + expired_declined,
                "released": expired_released, "declined": expired_declined}

    async def run_sweeper_forever(self):
        """Lifespan background task; exits on cancellation at shutdown."""
        while True:
            try:
                await asyncio.sleep(SWEEP_INTERVAL_SECONDS)
                self.sweep_expired()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.error("[HOLDS] Sweeper iteration failed: %s", exc)

    @staticmethod
    def _to_dict(hold: PaymentHold) -> Dict:
        return {
            "hold_id": hold.hold_id,
            "transaction_id": hold.transaction_id,
            "sender_id": hold.sender_id,
            "receiver_id": hold.receiver_id,
            "amount": hold.amount,
            "currency": hold.currency,
            "risk_score": hold.risk_score,
            "state": hold.state,
            "reason": hold.reason,
            "decided_by": hold.decided_by,
            "created_at": hold.created_at,
            "expires_at": hold.expires_at,
            "decided_at": hold.decided_at,
        }


payment_hold_service = PaymentHoldService()
