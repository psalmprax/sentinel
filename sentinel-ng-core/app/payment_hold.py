"""
Score-Before-Settlement Payment Hold
====================================
Scoring a transaction after it settles is detection; holding it before
settlement is prevention. This module implements the review-hold workflow:

  1. A payment scored as MANUAL_REVIEW gets a PaymentHold, stored with the decision and
     returned in the /v1/score response (``hold``): the bank keeps the funds until the
     hold is decided or expires.
  2. An analyst releases or declines it (POST /v1/holds/{id}/decision). The decision is
     recorded against the authenticated analyst, audited, and published on
     ``sentinel.hold.decided`` so the bank's settlement system can act on it.
  3. Holds nobody decided in time expire per HOLD_EXPIRY_ACTION (auto_release or
     auto_decline), with the same event.

State changes are conditional updates (``WHERE state = 'PENDING_HELD'``), so two analysts,
or an analyst and the sweeper, can never both decide one hold.
"""
import asyncio
import logging
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from sqlalchemy import update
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
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)


class HoldDecisionError(Exception):
    pass


class PaymentHoldService:
    def __init__(self, engine=engine):
        self.engine = engine

    @staticmethod
    def should_hold(score: float) -> bool:
        """Score-band check for callers without a full decision (HOLD_MIN_SCORE..HOLD_MAX_SCORE)."""
        if not HOLD_ENABLED:
            return False
        return HOLD_MIN_SCORE <= score < HOLD_MAX_SCORE

    @staticmethod
    def should_hold_decision(action) -> bool:
        """Live scoring holds exactly the payments the decision sends to manual review."""
        return HOLD_ENABLED and str(getattr(action, "value", action)) == "MANUAL_REVIEW"

    def hold_for_transaction(self, session: Session, transaction_id: str) -> Optional[Dict]:
        hold = session.exec(select(PaymentHold).where(PaymentHold.transaction_id == transaction_id)
                            .order_by(PaymentHold.created_at.desc())).first()
        return self._to_dict(hold) if hold else None

    def add_hold(self, session: Session, txn, score: float, reason: str = "") -> PaymentHold:
        """Stage a hold in the caller's session, so it commits (or not) with the decision."""
        now = datetime.now(timezone.utc)
        hold = PaymentHold(
            hold_id=f"hold_{secrets.token_hex(10)}", transaction_id=txn.transaction_id,
            sender_id=txn.sender_id, receiver_id=txn.receiver_id, amount=float(txn.amount),
            currency=txn.currency or "NGN", risk_score=score, reason=reason[:500],
            expires_at=(now + timedelta(seconds=HOLD_TTL_SECONDS)).isoformat(),
        )
        session.add(hold)
        return hold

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
        if not analyst:
            raise HoldDecisionError("an identified analyst is required")
        now = datetime.now(timezone.utc).isoformat()
        with Session(self.engine) as session:
            hold = session.get(PaymentHold, hold_id)
            if hold is None:
                raise HoldDecisionError(f"hold {hold_id} not found")
            # Conditional update: only one decision can ever win.
            changed = session.execute(
                update(PaymentHold)
                .where(PaymentHold.hold_id == hold_id, PaymentHold.state == "PENDING_HELD")
                .values(state="RELEASED" if action == "RELEASE" else "DECLINED", decided_by=analyst,
                        decided_at=now, reason=(notes or f"ANALYST_{action}")[:500])
            ).rowcount
            session.commit()
            session.refresh(hold)
            if not changed:
                raise HoldDecisionError(f"hold already in terminal state {hold.state}")
            result = self._to_dict(hold)
        logger.info("[HOLDS] %s %s by %s", action, hold_id, analyst)
        self._announce(result)
        return result

    @staticmethod
    def _announce(hold: Dict) -> None:
        """Publish the outcome for the bank's settlement system (outbox-backed, never raises)."""
        try:
            from .main import broker

            loop = asyncio.get_running_loop()
            loop.create_task(broker.publish_event("sentinel.hold.decided", hold))
        except RuntimeError:  # no running loop (sweeper thread / sync caller): spool directly
            try:
                from .main import broker

                broker._spool("sentinel.hold.decided", hold, "published from a worker thread")
            except Exception as exc:
                logger.error("[HOLDS] Could not announce %s: %s", hold.get("hold_id"), exc)
        except Exception as exc:
            logger.error("[HOLDS] Could not announce %s: %s", hold.get("hold_id"), exc)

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
        decided: List[Dict] = []
        with Session(self.engine) as session:
            stale = session.exec(
                select(PaymentHold)
                .where(PaymentHold.state == "PENDING_HELD")
                .where(PaymentHold.expires_at < now_iso)
            ).all()
            for hold in stale:
                won = session.execute(
                    update(PaymentHold)
                    .where(PaymentHold.hold_id == hold.hold_id, PaymentHold.state == "PENDING_HELD")
                    .values(state=terminal_state, decided_at=now_iso, decided_by="system_sweeper",
                            reason=f"REVIEW_TIMEOUT_{'RELEASE' if terminal_state.startswith('AUTO_RELEASED') else 'DECLINE'}")
                ).rowcount
                if not won:
                    continue  # an analyst (or another worker's sweeper) got there first
                if terminal_state == "AUTO_RELEASED_TIMEOUT":
                    expired_released += 1
                else:
                    expired_declined += 1
                session.refresh(hold)
                decided.append(self._to_dict(hold))
            session.commit()
        for hold in decided:
            self._announce(hold)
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
            "tenant_id": hold.tenant_id,
            "expiry_action": HOLD_EXPIRY_ACTION,
        }


payment_hold_service = PaymentHoldService()
