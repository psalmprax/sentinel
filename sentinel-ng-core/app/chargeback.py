"""
Chargeback Management
Card scheme chargeback lifecycle management extending the claims workflow.
Supports Mastercard, Visa, and Verve (Nigeria) reason codes.

Chargeback Flow:
1. Customer disputes transaction
2. Issuing bank files chargeback via card scheme
3. Acquiring bank receives chargeback
4. Merchant/Acquirer can accept or representment
5. Arbitration if disputed further
6. Final resolution

This extends claims.py with card-scheme-specific workflows.
"""
import logging
from typing import Optional, List, Dict
from datetime import datetime, timedelta, timezone
from enum import Enum

logger = logging.getLogger("sentinel.chargeback")


class ChargebackStatus(str, Enum):
    INITIATED = "INITIATED"
    FIRST_CHARGEBACK = "FIRST_CHARGEBACK"
    REPRESENTMENT = "REPRESENTMENT"           # Acquirer fights back
    PRE_ARBITRATION = "PRE_ARBITRATION"
    ARBITRATION = "ARBITRATION"
    ACCEPTED = "ACCEPTED"                     # Merchant accepts loss
    WON_BY_ISSUER = "WON_BY_ISSUER"          # Customer wins
    WON_BY_ACQUIRER = "WON_BY_ACQUIRER"      # Merchant wins
    EXPIRED = "EXPIRED"


class ChargebackReasonCode(str, Enum):
    # Mastercard reason codes
    MC_4837 = "4837"  # No cardholder authorization
    MC_4853 = "4853"  # Cardholder dispute - goods/services
    MC_4863 = "4863"  # Cardholder does not recognize
    MC_4871 = "4871"  # Chip transaction not validated

    # Visa reason codes
    VISA_10_4 = "10.4"   # Other fraud
    VISA_13_1 = "13.1"   # Merchandise not received
    VISA_13_3 = "13.3"   # Not as described

    # Verve (Nigeria) reason codes
    VERVE_01 = "V01"  # Unauthorized transaction
    VERVE_02 = "V02"  # ATM dispense error
    VERVE_03 = "V03"  # POS failed transaction


# Chargeback time limits by scheme
SCHEME_TIME_LIMITS = {
    "mastercard": {"first_chargeback": 120, "representment": 45, "arbitration": 45},
    "visa": {"first_chargeback": 120, "representment": 30, "arbitration": 30},
    "verve": {"first_chargeback": 90, "representment": 30, "arbitration": 30},
}


class Chargeback:
    """Represents a single chargeback case."""

    def __init__(self, chargeback_id: str, transaction_id: str,
                 card_scheme: str, reason_code: str,
                 amount: float, currency: str = "NGN"):
        self.chargeback_id = chargeback_id
        self.transaction_id = transaction_id
        self.card_scheme = card_scheme.lower()
        self.reason_code = reason_code
        self.amount = amount
        self.currency = currency
        self.status = ChargebackStatus.INITIATED
        self.created_at = datetime.now(timezone.utc)
        self.updated_at = datetime.now(timezone.utc)
        self.issuer_bank: str = ""
        self.acquirer_bank: str = ""
        self.merchant_id: str = ""
        self.cardholder_name: str = ""
        self.evidence: List[dict] = []
        self.timeline: List[dict] = []
        self.resolution_amount: float = 0.0

        self._add_event("INITIATED", f"Chargeback filed under {card_scheme} code {reason_code}")

    def _add_event(self, event_type: str, description: str):
        self.timeline.append({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": event_type,
            "description": description,
        })
        self.updated_at = datetime.now(timezone.utc)

    def to_dict(self) -> dict:
        return {
            "chargeback_id": self.chargeback_id,
            "transaction_id": self.transaction_id,
            "card_scheme": self.card_scheme,
            "reason_code": self.reason_code,
            "amount": self.amount,
            "currency": self.currency,
            "status": self.status,
            "issuer_bank": self.issuer_bank,
            "acquirer_bank": self.acquirer_bank,
            "merchant_id": self.merchant_id,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "timeline": self.timeline,
            "evidence_count": len(self.evidence),
            "days_open": (datetime.now(timezone.utc) - self.created_at).days,
        }


class ChargebackManager:
    """
    Manages the full chargeback lifecycle across card schemes.
    """

    def __init__(self):
        self.chargebacks: Dict[str, Chargeback] = {}
        self.stats = {
            "total_filed": 0,
            "total_won_issuer": 0,
            "total_won_acquirer": 0,
            "total_accepted": 0,
            "total_amount_disputed": 0.0,
            "total_amount_recovered": 0.0,
        }

    def file_chargeback(self, transaction_id: str, card_scheme: str,
                         reason_code: str, amount: float,
                         issuer_bank: str = "", acquirer_bank: str = "",
                         merchant_id: str = "", currency: str = "NGN") -> dict:
        """File a new chargeback."""
        chargeback_id = f"CB-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{self.stats['total_filed'] + 1:04d}"

        cb = Chargeback(chargeback_id, transaction_id, card_scheme,
                        reason_code, amount, currency)
        cb.issuer_bank = issuer_bank
        cb.acquirer_bank = acquirer_bank
        cb.merchant_id = merchant_id
        cb.status = ChargebackStatus.FIRST_CHARGEBACK
        cb._add_event("FIRST_CHARGEBACK", "Chargeback sent to acquiring bank")

        self.chargebacks[chargeback_id] = cb
        self.stats["total_filed"] += 1
        self.stats["total_amount_disputed"] += amount

        # Check time limits
        limits = SCHEME_TIME_LIMITS.get(card_scheme.lower(), SCHEME_TIME_LIMITS["verve"])
        deadline = cb.created_at + timedelta(days=limits["representment"])

        logger.info(f"[CHARGEBACK] Filed {chargeback_id}: {card_scheme} {reason_code} "
                     f"₦{amount:,.2f} — acquirer has until {deadline.date()}")

        result = cb.to_dict()
        result["representment_deadline"] = deadline.isoformat()
        return result

    def submit_representment(self, chargeback_id: str, evidence: dict,
                              representment_amount: Optional[float] = None) -> dict:
        """Acquirer/merchant fights the chargeback with evidence."""
        cb = self.chargebacks.get(chargeback_id)
        if not cb:
            return {"error": "Chargeback not found"}

        if cb.status != ChargebackStatus.FIRST_CHARGEBACK:
            return {"error": f"Cannot represent from status {cb.status}"}

        cb.evidence.append({
            "type": "REPRESENTMENT",
            "submitted_at": datetime.now(timezone.utc).isoformat(),
            **evidence,
        })
        cb.status = ChargebackStatus.REPRESENTMENT
        cb.resolution_amount = representment_amount or cb.amount
        cb._add_event("REPRESENTMENT", f"Acquirer submitted representment with {len(evidence)} evidence items")

        return cb.to_dict()

    def resolve_chargeback(self, chargeback_id: str, winner: str,
                            resolution_amount: Optional[float] = None,
                            notes: str = "") -> dict:
        """Resolve a chargeback with a winner."""
        cb = self.chargebacks.get(chargeback_id)
        if not cb:
            return {"error": "Chargeback not found"}

        if winner.upper() in ("ISSUER", "CARDHOLDER", "CUSTOMER"):
            cb.status = ChargebackStatus.WON_BY_ISSUER
            cb.resolution_amount = resolution_amount or cb.amount
            self.stats["total_won_issuer"] += 1
            self.stats["total_amount_recovered"] += cb.resolution_amount
            cb._add_event("RESOLVED", f"Won by issuer. ₦{cb.resolution_amount:,.2f} refunded. {notes}")
        elif winner.upper() in ("ACQUIRER", "MERCHANT"):
            cb.status = ChargebackStatus.WON_BY_ACQUIRER
            self.stats["total_won_acquirer"] += 1
            cb._add_event("RESOLVED", f"Won by acquirer/merchant. {notes}")
        else:
            cb.status = ChargebackStatus.ACCEPTED
            cb.resolution_amount = resolution_amount or cb.amount
            self.stats["total_accepted"] += 1
            self.stats["total_amount_recovered"] += cb.resolution_amount
            cb._add_event("ACCEPTED", f"Merchant accepted chargeback. {notes}")

        return cb.to_dict()

    def get_chargeback(self, chargeback_id: str) -> dict:
        cb = self.chargebacks.get(chargeback_id)
        return cb.to_dict() if cb else {"error": "Not found"}

    def list_chargebacks(self, status: Optional[str] = None, limit: int = 50) -> List[dict]:
        cbs = list(self.chargebacks.values())
        if status:
            cbs = [cb for cb in cbs if cb.status == status]
        cbs.sort(key=lambda x: x.updated_at, reverse=True)
        return [cb.to_dict() for cb in cbs[:limit]]

    def get_stats(self) -> dict:
        return {
            **self.stats,
            "active_chargebacks": sum(
                1 for cb in self.chargebacks.values()
                if cb.status in (ChargebackStatus.FIRST_CHARGEBACK,
                                 ChargebackStatus.REPRESENTMENT,
                                 ChargebackStatus.PRE_ARBITRATION,
                                 ChargebackStatus.ARBITRATION)
            ),
            "average_amount": round(
                self.stats["total_amount_disputed"] / max(self.stats["total_filed"], 1), 2
            ),
            "recovery_rate": round(
                self.stats["total_amount_recovered"] / max(self.stats["total_amount_disputed"], 1), 4
            ),
        }


# Singleton
chargeback_manager = ChargebackManager()
