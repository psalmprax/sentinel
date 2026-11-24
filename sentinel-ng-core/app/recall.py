"""Inter-bank recall: follow stolen money into other member banks and hold it there.

Inside one bank, the funds tracer follows money hop by hop and places recovery holds (funds_tracer.py). A scam
payment, though, almost always leaves for another bank within seconds, and the trail ends there. Recall
carries it on across the consortium:

1. The victim's bank recalls a payment (one transaction, or every transfer to another member bank found by a
   trace). Each becomes a signed RecallRequest to the receiving member: account, amount, payment time and the
   payment's inter-bank session ID (NIP session ID in Nigeria), which both banks hold for the same transfer.
2. The receiving bank matches the incoming payment (by session ID, otherwise account + amount + time), traces
   onward through its own books, and holds the traced money still there (recovery holds, never more than was
   asked). Where the money has already moved to a third member bank, it forwards the recall, up to
   RECALL_MAX_HOPS banks in all.
3. Every status change goes back to the requester (HELD, PARTIALLY_HELD, FUNDS_GONE, NOT_FOUND, then
   RETURNED or RELEASED when the hold is closed), so the victim's bank knows what will come back.

Members, URLs and secrets are the consortium's (CONSORTIUM_PEERS); messages are signed like its feeds.
Recovery metrics (GET /v1/admin/recovery/metrics) report confirmed fraud losses against money held and
returned, locally and through recalls: the recovery rate.
"""
from __future__ import annotations

import logging
import os
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from fastapi import APIRouter, Body, Depends, Header, HTTPException, Query, Request
from pydantic import BaseModel, Field as PField
from sqlmodel import Field, Session, SQLModel, func, select

from .consortium import consortium, sign, verify_signature
from .database import engine, get_session
from .security import current_actor, verify_api_key

logger = logging.getLogger("sentinel.recall")

MAX_HOPS = int(os.getenv("RECALL_MAX_HOPS", "4"))
FINAL = {"RETURNED", "RELEASED", "NOT_FOUND", "FUNDS_GONE", "DELIVERY_FAILED"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


class RecallRequest(SQLModel, table=True):
    __tablename__ = "recall_request"
    id: Optional[int] = Field(default=None, primary_key=True)
    message_id: str = Field(index=True, max_length=64)
    direction: str = Field(index=True, max_length=8)                  # outgoing | incoming
    counterpart: str = Field(index=True, max_length=32)               # the other member bank
    transaction_id: Optional[str] = Field(default=None, index=True, max_length=128)   # the payment in our books
    session_id: Optional[str] = Field(default=None, max_length=128)
    account_id: str = Field(max_length=128)                           # receiving account, at the receiving bank
    amount: float                                                     # asked for, reporting currency
    paid_at: Optional[str] = Field(default=None, max_length=40)
    reason: str = Field(default="", max_length=500)
    case_reference: Optional[str] = Field(default=None, max_length=128)
    hops_left: int = 0
    parent_message_id: Optional[str] = Field(default=None, max_length=64)   # the recall this one continues
    status: str = Field(default="SENT", index=True, max_length=16)
    held_amount: float = 0.0
    returned_amount: float = 0.0
    detail: Optional[str] = Field(default=None, max_length=500)
    created_at: str = Field(default_factory=lambda: _now().isoformat(), index=True)
    updated_at: str = Field(default_factory=lambda: _now().isoformat())
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)


# ─────────────────────────────── transport ───────────────────────────────

def _peer_base(member: str) -> Optional[Tuple[Dict[str, Any], str]]:
    peer = next((p for p in consortium.peers() if str(p["id"]) == member), None)
    if not peer:
        return None
    return peer, peer.get("recall_url") or str(peer["url"]).rsplit("/feed", 1)[0] + "/recalls"


async def _post(member: str, path: str, body: Dict[str, Any]) -> Optional[str]:
    """Signed POST to a member; returns an error message, or None when delivered."""
    import httpx

    target = _peer_base(member)
    if not target:
        return "not a configured consortium member"
    peer, base = target
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.post(base + path, json=body, headers={
                "X-Sentinel-Key": peer.get("api_key", ""),
                "X-Consortium-Signature": sign(body, consortium.signing_secret)})
        resp.raise_for_status()
        return None
    except Exception as exc:
        logger.warning("Recall message to %s failed: %s", member, exc)
        return str(exc)[:300]


def request_message(recall: RecallRequest) -> Dict[str, Any]:
    return {"member": consortium.member_id, "message_id": recall.message_id, "account": recall.account_id,
            "amount": round(recall.amount, 2), "paid_at": recall.paid_at, "session_id": recall.session_id,
            "reason": recall.reason, "case_reference": recall.case_reference, "hops_left": recall.hops_left}


def status_message(recall: RecallRequest) -> Dict[str, Any]:
    return {"member": consortium.member_id, "message_id": recall.message_id, "status": recall.status,
            "held_amount": round(recall.held_amount, 2), "returned_amount": round(recall.returned_amount, 2),
            "detail": recall.detail, "sent_at": _now().isoformat()}


async def deliver(recall: RecallRequest) -> None:
    error = await _post(recall.counterpart, "", request_message(recall))
    if error:
        with Session(engine) as s:
            row = s.get(RecallRequest, recall.id)
            row.status, row.detail, row.updated_at = "DELIVERY_FAILED", error, _now().isoformat()
            s.add(row)
            s.commit()


async def report_status(recall: RecallRequest) -> None:
    await _post(recall.counterpart, f"/{recall.message_id}/status", status_message(recall))


# ─────────────────────────────── outgoing ───────────────────────────────

def _foreign_member(txn) -> Optional[str]:
    bank = (txn.receiver_bank_code or "").strip()
    if not bank or bank == consortium.member_id:
        return None
    return bank if _peer_base(bank) else None


def create_recall(session: Session, txn, amount: float, reason: str, case_reference: Optional[str] = None,
                  hops_left: int = MAX_HOPS - 1, parent: Optional[str] = None) -> Optional[RecallRequest]:
    """Outgoing recall for one payment that went to another member bank. None if it did not."""
    member = _foreign_member(txn)
    if not member or amount <= 0:
        return None
    existing = session.exec(select(RecallRequest).where(
        RecallRequest.direction == "outgoing", RecallRequest.transaction_id == txn.transaction_id,
        RecallRequest.status.not_in(list(FINAL)))).first()
    if existing:
        return existing
    recall = RecallRequest(message_id=uuid.uuid4().hex, direction="outgoing", counterpart=member,
                           transaction_id=txn.transaction_id, session_id=txn.session_id, account_id=txn.receiver_id,
                           amount=round(amount, 2), paid_at=txn.timestamp, reason=reason[:500],
                           case_reference=case_reference, hops_left=max(0, hops_left), parent_message_id=parent)
    session.add(recall)
    session.commit()
    session.refresh(recall)
    return recall


def recalls_for_trace(session: Session, trace: Dict[str, Any], reason: str,
                      case_reference: Optional[str] = None, hops_left: int = MAX_HOPS - 1,
                      parent: Optional[str] = None) -> List[RecallRequest]:
    """A recall for every traced transfer that left for another member bank (including the origin)."""
    from .models import Transaction

    carried: Dict[str, float] = {}
    origin = trace.get("origin_transaction_id")
    if origin:
        carried[origin] = float(trace.get("origin_amount") or 0)
    for path in trace.get("layering_paths", []):
        if path.get("txn_ids"):
            last = path["txn_ids"][-1]
            carried[last] = max(carried.get(last, 0.0), float(path.get("final_amount") or 0))
    out = []
    for txn_id, amount in carried.items():
        txn = session.get(Transaction, txn_id)
        recall = create_recall(session, txn, amount, reason, case_reference, hops_left, parent) if txn else None
        if recall:
            out.append(recall)
    return out


# ─────────────────────────────── incoming ───────────────────────────────

def _verify(body: Dict[str, Any], signature: str) -> str:
    member = str(body.get("member") or "")
    peer = next((p for p in consortium.peers() if str(p["id"]) == member), None)
    if not peer or member == consortium.member_id:
        raise PermissionError(f"Unknown consortium member '{member}'")
    if not verify_signature(body, signature, str(peer.get("secret", ""))):
        raise PermissionError(f"Signature check failed for member '{member}'")
    return member


def _match_incoming(session: Session, body: Dict[str, Any]):
    """The incoming payment the recall is about: by session ID, otherwise account + amount + time."""
    from .models import Transaction

    account = str(body.get("account") or "")
    if body.get("session_id"):
        txn = session.exec(select(Transaction).where(Transaction.receiver_id == account,
                                                     Transaction.session_id == str(body["session_id"]))).first()
        if txn:
            return txn
    amount = float(body.get("amount") or 0)
    candidates = session.exec(select(Transaction).where(
        Transaction.receiver_id == account, Transaction.amount >= amount * 0.99,
        Transaction.amount <= amount * 1.01)).all()
    try:
        paid = datetime.fromisoformat(str(body.get("paid_at")).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return candidates[0] if len(candidates) == 1 else None

    def gap(txn) -> float:
        try:
            when = datetime.fromisoformat(str(txn.timestamp).replace("Z", "+00:00"))
            return abs((when - paid).total_seconds())
        except (TypeError, ValueError):
            return float("inf")
    near = [t for t in candidates if gap(t) <= 2 * 3600]
    return min(near, key=gap) if near else None


def handle_incoming(session: Session, body: Dict[str, Any], signature: str) -> Tuple[RecallRequest, List[RecallRequest]]:
    """Record a member's recall, hold what is still here, and prepare onward recalls."""
    from .funds_tracer import funds_tracer

    member = _verify(body, signature)
    message_id = str(body.get("message_id") or "")
    if not message_id or len(message_id) > 64:
        raise ValueError("message_id is required")
    existing = session.exec(select(RecallRequest).where(RecallRequest.direction == "incoming",
                                                        RecallRequest.message_id == message_id,
                                                        RecallRequest.counterpart == member)).first()
    if existing:                                    # retried delivery: same answer
        return existing, []
    amount = float(body.get("amount") or 0)
    if amount <= 0:
        raise ValueError("amount must be positive")
    recall = RecallRequest(message_id=message_id, direction="incoming", counterpart=member,
                           session_id=body.get("session_id"), account_id=str(body.get("account") or "")[:128],
                           amount=round(amount, 2), paid_at=body.get("paid_at"),
                           reason=str(body.get("reason") or "")[:500], case_reference=body.get("case_reference"),
                           hops_left=max(0, min(int(body.get("hops_left") or 0), MAX_HOPS - 1)), status="RECEIVED")
    txn = _match_incoming(session, body)
    onward: List[RecallRequest] = []
    if txn is None:
        recall.status, recall.detail = "NOT_FOUND", "No matching incoming payment"
    else:
        recall.transaction_id = txn.transaction_id
        trace = funds_tracer.trace(txn.transaction_id, max_hops=3)
        external = funds_tracer.external_accounts(trace)
        trace["still_held"] = [a for a in trace.get("still_held", []) if a["account"] not in external]
        # Never hold more than was asked for: scale the traced balances down if needed
        held_total = sum(a["retained"] for a in trace["still_held"])
        if held_total > amount:
            factor = amount / held_total
            for entry in trace["still_held"]:
                entry["retained"] = round(entry["retained"] * factor, 2)
        holds = funds_tracer.hold_traced_amounts(trace, case_reference=f"recall:{message_id}",
                                                 actor=f"recall:{member}")
        recall.held_amount = round(sum(h["amount"] for h in holds), 2)
        recall.status = ("HELD" if recall.held_amount >= amount * 0.99 else
                         "PARTIALLY_HELD" if recall.held_amount > 0 else "FUNDS_GONE")
        if recall.hops_left > 0:
            session.add(recall)
            session.commit()
            onward = recalls_for_trace(session, {**trace, "origin_transaction_id": None}, recall.reason,
                                       recall.case_reference, recall.hops_left - 1, parent=message_id)
            if onward:
                recall.detail = f"Forwarded to {', '.join(sorted({o.counterpart for o in onward}))}"
    recall.updated_at = _now().isoformat()
    session.add(recall)
    session.commit()
    session.refresh(recall)
    return recall, onward


def handle_status(session: Session, message_id: str, body: Dict[str, Any], signature: str) -> RecallRequest:
    member = _verify(body, signature)
    recall = session.exec(select(RecallRequest).where(RecallRequest.direction == "outgoing",
                                                      RecallRequest.message_id == message_id,
                                                      RecallRequest.counterpart == member)).first()
    if not recall:
        raise LookupError("No such recall")
    status = str(body.get("status") or "")
    if status not in {"RECEIVED", "HELD", "PARTIALLY_HELD", "FUNDS_GONE", "NOT_FOUND", "RETURNED", "RELEASED"}:
        raise ValueError("Unknown status")
    recall.status = status
    recall.held_amount = max(0.0, float(body.get("held_amount") or 0))
    recall.returned_amount = max(0.0, min(recall.amount, float(body.get("returned_amount") or 0)))
    recall.detail = str(body.get("detail") or "")[:500] or None
    recall.updated_at = _now().isoformat()
    session.add(recall)
    session.commit()
    session.refresh(recall)
    return recall


def hold_closed(session: Session, hold) -> Optional[RecallRequest]:
    """A recovery hold placed for a member's recall was closed: update the recall for the requester."""
    from .funds_tracer import RecoveryHold

    reference = hold.case_reference or ""
    if not reference.startswith("recall:"):
        return None
    recall = session.exec(select(RecallRequest).where(RecallRequest.direction == "incoming",
                                                      RecallRequest.message_id == reference[7:])).first()
    if not recall:
        return None
    holds = session.exec(select(RecoveryHold).where(RecoveryHold.case_reference == reference)).all()
    recall.returned_amount = round(sum(h.amount for h in holds if h.status == "RETURNED"), 2)
    if all(h.status != "ACTIVE" for h in holds):
        recall.status = "RETURNED" if recall.returned_amount > 0 else "RELEASED"
    recall.updated_at = _now().isoformat()
    session.add(recall)
    session.commit()
    session.refresh(recall)
    return recall


# ─────────────────────────────── metrics ───────────────────────────────

def recovery_metrics(session: Session, days: int) -> Dict[str, Any]:
    """Confirmed fraud losses in the period, and how much of them was held and returned."""
    from .funds_tracer import RecoveryHold
    from .models import InvestigationReport, Transaction, reporting_amount

    since = (_now() - timedelta(days=days)).isoformat()
    confirmed = session.exec(
        select(Transaction.transaction_id, reporting_amount())
        .join(InvestigationReport, InvestigationReport.transaction_id == Transaction.transaction_id)
        .where(InvestigationReport.status == "REVERSED_BY_ANALYST", InvestigationReport.created_at >= since,
               Transaction.direction == "outflow")).all()
    ids = {t for t, _ in confirmed}
    losses = round(sum(float(a or 0) for _, a in confirmed), 2)

    holds = session.exec(select(RecoveryHold).where(RecoveryHold.origin_transaction_id.in_(list(ids)))).all() if ids else []
    local_returned = sum(h.amount for h in holds if h.status == "RETURNED")
    local_held = sum(h.amount for h in holds if h.status == "ACTIVE")
    recalls = session.exec(select(RecallRequest).where(RecallRequest.direction == "outgoing",
                                                       RecallRequest.created_at >= since)).all()
    recall_returned = sum(r.returned_amount for r in recalls)
    recall_held = sum(max(0.0, r.held_amount - r.returned_amount) for r in recalls
                      if r.status in ("HELD", "PARTIALLY_HELD"))
    by_bank: Dict[str, Dict[str, float]] = {}
    for r in recalls:
        b = by_bank.setdefault(r.counterpart, {"recalls": 0, "asked": 0.0, "held": 0.0, "returned": 0.0})
        b["recalls"] += 1
        b["asked"] = round(b["asked"] + r.amount, 2)
        b["held"] = round(b["held"] + r.held_amount, 2)
        b["returned"] = round(b["returned"] + r.returned_amount, 2)
    returned = round(local_returned + recall_returned, 2)
    return {
        "days": days,
        "confirmed_fraud_losses": losses,
        "confirmed_cases": len(ids),
        "returned": returned,
        "still_held": round(local_held + recall_held, 2),
        "recovery_rate": round(returned / losses, 4) if losses else None,
        "returned_locally": round(local_returned, 2),
        "returned_through_recalls": round(recall_returned, 2),
        "recalls": {"sent": len(recalls),
                    "by_status": {s: n for s, n in session.exec(
                        select(RecallRequest.status, func.count()).where(
                            RecallRequest.direction == "outgoing", RecallRequest.created_at >= since)
                        .group_by(RecallRequest.status)).all()},
                    "by_bank": by_bank},
    }


# ─────────────────────────────── routes ───────────────────────────────

peer_router = APIRouter(prefix="/v1/consortium/recalls", tags=["Recall"], dependencies=[Depends(verify_api_key)])
admin_router = APIRouter(prefix="/v1/admin", tags=["Recall"], dependencies=[Depends(verify_api_key)])


def _require_configured() -> None:
    if not consortium.configured or not consortium.signing_secret:
        raise HTTPException(503, "Recall needs the consortium configured (CONSORTIUM_MEMBER_ID, CONSORTIUM_KEY, "
                                 "CONSORTIUM_SIGNING_SECRET, CONSORTIUM_PEERS)")


@peer_router.post("", status_code=202)
async def receive_recall(body: Dict[str, Any] = Body(...), x_consortium_signature: str = Header(""),
                         session: Session = Depends(get_session)):
    """A member bank recalls a payment that arrived here. The answer also comes back as a status message."""
    _require_configured()
    try:
        recall, onward = handle_incoming(session, body, x_consortium_signature)
    except PermissionError as exc:
        raise HTTPException(403, str(exc))
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    for o in onward:
        await deliver(o)
    await report_status(recall)
    return {"message_id": recall.message_id, "status": recall.status, "held_amount": recall.held_amount}


@peer_router.post("/{message_id}/status")
async def receive_status(message_id: str, body: Dict[str, Any] = Body(...),
                         x_consortium_signature: str = Header(""), session: Session = Depends(get_session)):
    """The receiving member reports what happened to one of our recalls."""
    _require_configured()
    try:
        recall = handle_status(session, message_id, body, x_consortium_signature)
    except PermissionError as exc:
        raise HTTPException(403, str(exc))
    except LookupError as exc:
        raise HTTPException(404, str(exc))
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    return {"message_id": recall.message_id, "status": recall.status}


class RecallIn(BaseModel):
    transaction_id: str = PField(..., min_length=1, max_length=128)
    reason: str = PField(..., min_length=5, max_length=500)
    case_reference: Optional[str] = PField(None, max_length=128)
    follow_trace: bool = False          # also recall transfers to other member banks found by tracing it here


@admin_router.post("/recalls", status_code=201)
async def recall_payment(body: RecallIn, request: Request, session: Session = Depends(get_session)):
    """Recall a confirmed scam payment from the member bank it went to (and, with follow_trace, from every
    member bank the traced money reached from here)."""
    from .audit import AuditAction, audit_logger
    from .models import Transaction

    _require_configured()
    txn = session.get(Transaction, body.transaction_id)
    if not txn:
        raise HTTPException(404, "Unknown transaction")
    if body.follow_trace:
        from .funds_tracer import funds_tracer

        recalls = recalls_for_trace(session, funds_tracer.trace(txn.transaction_id, max_hops=3), body.reason,
                                    body.case_reference)
    else:
        from .models import reporting_amount  # noqa: F401  (amount below is already in the reporting currency)

        one = create_recall(session, txn, float(txn.base_amount if txn.base_amount is not None else txn.amount),
                            body.reason, body.case_reference)
        recalls = [one] if one else []
    if not recalls:
        raise HTTPException(422, "The payment did not go to another consortium member (receiver_bank_code)")
    for r in recalls:
        await deliver(r)
    audit_logger.log(AuditAction.HOLD_DECIDED, actor_id=current_actor(request, None), resource_type="recall",
                     resource_id=body.transaction_id, details={"recalls": [r.message_id for r in recalls]})
    rows = [session.get(RecallRequest, r.id) for r in recalls]
    for row in rows:
        session.refresh(row)
    return {"recalls": [r.model_dump() for r in rows]}


@admin_router.get("/recalls")
async def list_recalls(direction: Optional[str] = Query(None, pattern="^(incoming|outgoing)$"),
                       status: Optional[str] = Query(None, max_length=16),
                       limit: int = Query(100, ge=1, le=1000), session: Session = Depends(get_session)):
    q = select(RecallRequest).order_by(RecallRequest.id.desc()).limit(limit)
    if direction:
        q = q.where(RecallRequest.direction == direction)
    if status:
        q = q.where(RecallRequest.status == status.upper())
    return {"recalls": [r.model_dump() for r in session.exec(q).all()]}


@admin_router.get("/recovery/metrics")
async def get_recovery_metrics(days: int = Query(90, ge=1, le=730), session: Session = Depends(get_session)):
    """Recovery rate: confirmed fraud losses in the period against money returned, locally and by recall."""
    return recovery_metrics(session, days)
