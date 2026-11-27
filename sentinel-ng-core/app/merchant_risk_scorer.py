"""Merchant bust-out and high-risk merchant category scoring (POS and e-commerce acquiring).

Complements app.merchant_analytics (terminal cloning, chargebacks, card testing, amounts against the
terminal's own average). Facts come from stored payments, not from the caller:

- **Bust-out:** a terminal registered in the last ``MERCHANT_NEW_DAYS`` (7) days whose payments in the last
  hour, including this one, reach the jurisdiction's large-transaction threshold (NGN 5,000,000, USD 10,000
  ...; override ``MERCHANT_BUSTOUT_HOURLY``). New merchants that cash out fast before vanishing are the
  classic acquiring loss.
- **High-risk category on a new terminal:** quasi-cash, money transfer, gambling, crypto and similar MCCs
  (override ``MERCHANT_HIGH_RISK_MCCS``) on a terminal younger than 30 days.

Amounts in other currencies are converted to the reporting currency; payments with no rate are left out.
"""
from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from .amount_scale import in_reporting_currency

logger = logging.getLogger("sentinel.merchant_risk")

# Visa/Mastercard high-brand-risk and quasi-cash categories.
_DEFAULT_HIGH_RISK_MCCS = "4829,6010,6011,6050,6051,6211,6540,7273,7801,7802,7995,5967,5993,5966"

POINTS = {"MERCHANT_BUST_OUT_PATTERN": 50, "HIGH_RISK_MCC_NEW_TERMINAL": 20}


def _high_risk_mccs() -> set:
    return {m.strip() for m in os.getenv("MERCHANT_HIGH_RISK_MCCS", _DEFAULT_HIGH_RISK_MCCS).split(",") if m.strip()}


def _bustout_threshold() -> float:
    override = os.getenv("MERCHANT_BUSTOUT_HOURLY")
    if override:
        return float(override)
    from .jurisdictions import get_jurisdiction

    return float(get_jurisdiction().large_transaction_threshold)


def _parse(ts: Any) -> Optional[datetime]:
    if isinstance(ts, datetime):
        return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    try:
        value = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def hourly_volume(session, terminal_id: str, now: datetime) -> float:
    """Reporting-currency volume through ``terminal_id`` in the hour before ``now`` (stored payments)."""
    from sqlmodel import select

    from .models import Transaction

    since = now - timedelta(hours=1)
    rows = session.exec(
        select(Transaction.amount, Transaction.currency, Transaction.timestamp)
        .where(Transaction.terminal_id == terminal_id)
        .order_by(Transaction.timestamp.desc())
        .limit(5000)
    ).all()
    total = 0.0
    for amount, currency, ts in rows:
        when = _parse(ts)
        if when is None or not (since <= when <= now):
            continue
        value = in_reporting_currency(amount, currency)
        if value is not None:
            total += value
    return total


class MerchantRiskScorer:
    def calculate_merchant_score(self, terminal_id: str, *, amount: float = 0.0, currency: Optional[str] = None,
                                 tenure_days: Optional[int] = None, mcc: Optional[str] = None,
                                 timestamp: Any = None, session=None) -> Dict[str, Any]:
        flags: List[str] = []
        details: Dict[str, Any] = {}
        now = _parse(timestamp) or datetime.now(timezone.utc)

        new_days = int(os.getenv("MERCHANT_NEW_DAYS", "7"))
        if tenure_days is not None and tenure_days < new_days and session is not None:
            current = in_reporting_currency(amount, currency) or 0.0
            try:
                volume = hourly_volume(session, terminal_id, now) + current
            except Exception as exc:   # analytics must never block a decision
                logger.warning("[MERCHANT] Volume lookup failed for %s: %s", terminal_id, exc)
                volume = None
            if volume is not None:
                details["hourly_volume"] = round(volume, 2)
                details["bustout_threshold"] = _bustout_threshold()
                if volume >= details["bustout_threshold"]:
                    flags.append("MERCHANT_BUST_OUT_PATTERN")

        if mcc and str(mcc).strip() in _high_risk_mccs() and tenure_days is not None and tenure_days < 30:
            flags.append("HIGH_RISK_MCC_NEW_TERMINAL")
            details["mcc"] = str(mcc).strip()

        score = float(min(sum(POINTS[f] for f in flags), 100))
        return {"terminal_id": terminal_id, "risk_score": score, "flags": flags, "details": details,
                "decision": "BLOCK" if score >= 75 else "REVIEW" if score >= 30 else "ALLOW"}


merchant_risk_scorer = MerchantRiskScorer()
