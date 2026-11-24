"""
Chargeback management: the card-scheme dispute lifecycle (Mastercard, Visa, Verve).

1. The issuing bank files a chargeback for a disputed card payment.
2. The acquirer/merchant accepts it or answers with a representment (evidence).
3. It is resolved: won by the issuer (customer refunded), won by the acquirer, or accepted by the merchant.

Chargebacks are stored in the database, per bank (tenant), with their timeline and evidence. Until 2.8 they
lived in one worker's memory: lost on restart, invisible to the other workers and shared across banks.
"""
import json
import logging
import uuid
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from sqlalchemy import func
from sqlmodel import Field, Session, SQLModel, select

logger = logging.getLogger("sentinel.chargeback")


class ChargebackStatus(str, Enum):
    FIRST_CHARGEBACK = "FIRST_CHARGEBACK"     # filed, with the acquirer
    REPRESENTMENT = "REPRESENTMENT"           # acquirer answered with evidence
    ACCEPTED = "ACCEPTED"                     # merchant accepts the loss
    WON_BY_ISSUER = "WON_BY_ISSUER"           # customer refunded
    WON_BY_ACQUIRER = "WON_BY_ACQUIRER"       # merchant keeps the money


OPEN = (ChargebackStatus.FIRST_CHARGEBACK.value, ChargebackStatus.REPRESENTMENT.value)


class ChargebackReasonCode(str, Enum):
    MC_4837 = "4837"     # Mastercard: no cardholder authorization
    MC_4853 = "4853"     # Mastercard: cardholder dispute, goods/services
    MC_4863 = "4863"     # Mastercard: cardholder does not recognize
    MC_4871 = "4871"     # Mastercard: chip transaction not validated
    VISA_10_4 = "10.4"   # Visa: other fraud
    VISA_13_1 = "13.1"   # Visa: merchandise not received
    VISA_13_3 = "13.3"   # Visa: not as described
    VERVE_01 = "V01"     # Verve: unauthorized transaction
    VERVE_02 = "V02"     # Verve: ATM dispense error
    VERVE_03 = "V03"     # Verve: POS failed transaction


SCHEME_TIME_LIMITS = {   # days
    "mastercard": {"first_chargeback": 120, "representment": 45, "arbitration": 45},
    "visa": {"first_chargeback": 120, "representment": 30, "arbitration": 30},
    "verve": {"first_chargeback": 90, "representment": 30, "arbitration": 30},
}

WINNERS = {"ISSUER": ChargebackStatus.WON_BY_ISSUER, "CARDHOLDER": ChargebackStatus.WON_BY_ISSUER,
           "CUSTOMER": ChargebackStatus.WON_BY_ISSUER, "ACQUIRER": ChargebackStatus.WON_BY_ACQUIRER,
           "MERCHANT": ChargebackStatus.WON_BY_ACQUIRER, "ACCEPTED": ChargebackStatus.ACCEPTED}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class ChargebackRecord(SQLModel, table=True):
    __tablename__ = "chargeback"

    chargeback_id: str = Field(primary_key=True, max_length=40)
    transaction_id: str = Field(index=True, max_length=128)
    card_scheme: str = Field(max_length=16)
    reason_code: str = Field(max_length=16)
    amount: float
    currency: str = Field(default="NGN", max_length=3)
    status: str = Field(default=ChargebackStatus.FIRST_CHARGEBACK.value, index=True, max_length=24)
    issuer_bank: Optional[str] = Field(default=None, max_length=128)
    acquirer_bank: Optional[str] = Field(default=None, max_length=128)
    merchant_id: Optional[str] = Field(default=None, max_length=128)
    resolution_amount: float = 0.0
    representment_deadline: str
    evidence: str = "[]"        # JSON list
    timeline: str = "[]"        # JSON list
    created_at: str = Field(default_factory=_now, index=True)
    updated_at: str = Field(default_factory=_now)
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)


class ChargebackError(ValueError):
    """The request cannot be applied in the chargeback's current state (HTTP 409)."""


def _event(record: ChargebackRecord, event: str, description: str) -> None:
    timeline = json.loads(record.timeline or "[]")
    timeline.append({"timestamp": _now(), "event": event, "description": description})
    record.timeline = json.dumps(timeline)
    record.updated_at = _now()


def to_dict(record: ChargebackRecord) -> Dict[str, Any]:
    created = datetime.fromisoformat(record.created_at)
    return {
        "chargeback_id": record.chargeback_id, "transaction_id": record.transaction_id,
        "card_scheme": record.card_scheme, "reason_code": record.reason_code, "amount": record.amount,
        "currency": record.currency, "status": record.status, "issuer_bank": record.issuer_bank,
        "acquirer_bank": record.acquirer_bank, "merchant_id": record.merchant_id,
        "resolution_amount": record.resolution_amount, "representment_deadline": record.representment_deadline,
        "created_at": record.created_at, "updated_at": record.updated_at,
        "timeline": json.loads(record.timeline or "[]"), "evidence_count": len(json.loads(record.evidence or "[]")),
        "days_open": (datetime.now(timezone.utc) - created).days,
    }


def file_chargeback(session: Session, transaction_id: str, card_scheme: str, reason_code: str, amount: float,
                    currency: str = "NGN", issuer_bank: Optional[str] = None, acquirer_bank: Optional[str] = None,
                    merchant_id: Optional[str] = None) -> Dict[str, Any]:
    scheme = card_scheme.strip().lower()
    if scheme not in SCHEME_TIME_LIMITS:
        raise ValueError(f"card_scheme must be one of {sorted(SCHEME_TIME_LIMITS)}")
    if amount <= 0:
        raise ValueError("amount must be positive")
    now = datetime.now(timezone.utc)
    record = ChargebackRecord(
        chargeback_id=f"CB-{now:%Y%m%d}-{uuid.uuid4().hex[:10].upper()}", transaction_id=transaction_id,
        card_scheme=scheme, reason_code=reason_code.strip(), amount=amount, currency=currency.upper()[:3],
        issuer_bank=issuer_bank, acquirer_bank=acquirer_bank, merchant_id=merchant_id,
        representment_deadline=(now + timedelta(days=SCHEME_TIME_LIMITS[scheme]["representment"])).isoformat())
    _event(record, "FIRST_CHARGEBACK", f"Filed under {scheme} code {record.reason_code} and sent to the acquirer")
    session.add(record)
    session.commit()
    session.refresh(record)
    logger.info("[CHARGEBACK] Filed %s: %s %s %.2f %s", record.chargeback_id, scheme, record.reason_code, amount,
                record.currency)
    return to_dict(record)


def _get(session: Session, chargeback_id: str) -> ChargebackRecord:
    record = session.get(ChargebackRecord, chargeback_id)   # tenant-scoped: another bank's is not found
    if record is None:
        raise LookupError(f"Chargeback {chargeback_id} not found")
    return record


def get_chargeback(session: Session, chargeback_id: str) -> Dict[str, Any]:
    return to_dict(_get(session, chargeback_id))


def submit_representment(session: Session, chargeback_id: str, evidence: Dict[str, Any],
                         representment_amount: Optional[float] = None) -> Dict[str, Any]:
    record = _get(session, chargeback_id)
    if record.status != ChargebackStatus.FIRST_CHARGEBACK.value:
        raise ChargebackError(f"A representment answers a first chargeback; this one is {record.status}")
    items = json.loads(record.evidence or "[]")
    items.append({"type": "REPRESENTMENT", "submitted_at": _now(), **evidence})
    record.evidence = json.dumps(items)
    record.status = ChargebackStatus.REPRESENTMENT.value
    record.resolution_amount = representment_amount if representment_amount is not None else record.amount
    _event(record, "REPRESENTMENT", f"Acquirer submitted a representment with {len(evidence)} evidence item(s)")
    session.add(record)
    session.commit()
    return to_dict(record)


def resolve_chargeback(session: Session, chargeback_id: str, winner: str, resolution_amount: Optional[float] = None,
                       notes: str = "") -> Dict[str, Any]:
    outcome = WINNERS.get(winner.strip().upper())
    if outcome is None:
        raise ValueError("winner must be ISSUER, ACQUIRER or ACCEPTED")
    record = _get(session, chargeback_id)
    if record.status not in OPEN:
        raise ChargebackError(f"Chargeback {chargeback_id} is already {record.status}")
    record.status = outcome.value
    if outcome == ChargebackStatus.WON_BY_ACQUIRER:
        record.resolution_amount = 0.0
        _event(record, "RESOLVED", f"Won by the acquirer/merchant. {notes}".strip())
    else:
        record.resolution_amount = resolution_amount if resolution_amount is not None else record.amount
        label = "Won by the issuer, refunded" if outcome == ChargebackStatus.WON_BY_ISSUER else "Merchant accepted,"
        _event(record, "RESOLVED", f"{label} {record.resolution_amount:,.2f} {record.currency}. {notes}".strip())
    session.add(record)
    session.commit()
    return to_dict(record)


def list_chargebacks(session: Session, status: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
    query = select(ChargebackRecord)
    if status:
        query = query.where(ChargebackRecord.status == status.upper())
    rows = session.exec(query.order_by(ChargebackRecord.updated_at.desc()).limit(limit)).all()
    return [to_dict(r) for r in rows]


def get_stats(session: Session) -> Dict[str, Any]:
    rows = session.exec(select(ChargebackRecord.status, func.count(), func.sum(ChargebackRecord.amount),
                               func.sum(ChargebackRecord.resolution_amount))
                        .group_by(ChargebackRecord.status)).all()
    by_status = {status: (count, disputed or 0.0, resolved or 0.0) for status, count, disputed, resolved in rows}
    filed = sum(c for c, _, _ in by_status.values())
    disputed = sum(d for _, d, _ in by_status.values())
    recovered = sum(by_status.get(s, (0, 0, 0.0))[2] for s in (ChargebackStatus.WON_BY_ISSUER.value,
                                                                ChargebackStatus.ACCEPTED.value))
    return {
        "total_filed": filed,
        "active_chargebacks": sum(by_status.get(s, (0, 0, 0))[0] for s in OPEN),
        "total_won_issuer": by_status.get(ChargebackStatus.WON_BY_ISSUER.value, (0, 0, 0))[0],
        "total_won_acquirer": by_status.get(ChargebackStatus.WON_BY_ACQUIRER.value, (0, 0, 0))[0],
        "total_accepted": by_status.get(ChargebackStatus.ACCEPTED.value, (0, 0, 0))[0],
        "total_amount_disputed": round(disputed, 2),
        "total_amount_recovered": round(recovered, 2),
        "average_amount": round(disputed / filed, 2) if filed else 0.0,
        "recovery_rate": round(recovered / disputed, 4) if disputed else 0.0,
    }
