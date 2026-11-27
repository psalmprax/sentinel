"""Amount thresholds that mean the same in every currency.

A fixed number ("under 100") is a few cents in naira and a meal in dollars. Thresholds here are set in the
deployment's reporting currency, scaled from the jurisdiction pack's large-transaction (cash reporting)
threshold, which already reflects the local currency: NGN 5,000,000, GHS 50,000, USD 10,000 and so on.
Payments in another currency are converted at the published rate first; when no rate covers the
currency, callers skip the check instead of comparing unlike amounts.
"""
from __future__ import annotations

import os
from typing import Optional

# Card-testing amounts sit far below the reporting threshold: 1/2000 of it is USD 5 at USD 10,000,
# NGN 2,500 at NGN 5,000,000 and GHS 25 at GHS 50,000.
_SMALL_FRACTION = 1 / 2000


def _large_threshold() -> float:
    from .jurisdictions import get_jurisdiction

    return float(get_jurisdiction().large_transaction_threshold)


def small_payment_threshold() -> float:
    """Below this (reporting currency) a payment looks like a card test. Override: CARD_TEST_MAX_AMOUNT."""
    override = os.getenv("CARD_TEST_MAX_AMOUNT")
    if override:
        return float(override)
    return _large_threshold() * _SMALL_FRACTION


def in_reporting_currency(amount: float, currency: Optional[str]) -> Optional[float]:
    """``amount`` converted to the reporting currency, or None when no published rate covers it."""
    from .fx import fx_service

    conversion = fx_service.convert(float(amount or 0.0), currency)
    return conversion.amount if conversion else None


def is_small_payment(amount: float, currency: Optional[str]) -> Optional[bool]:
    """True/False, or None when the amount can't be compared (no rate for its currency)."""
    value = in_reporting_currency(amount, currency)
    return None if value is None else value < small_payment_threshold()


def reporting_amount(usd: float) -> Optional[float]:
    """A USD-denominated policy amount in the reporting currency (None without a USD rate)."""
    return in_reporting_currency(usd, "USD")
