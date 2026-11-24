"""Unset fields are omitted, so the API applies its own defaults (notably the bank's reporting currency)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sentinel_sdk.client import Transaction, _payload  # noqa: E402


def test_unset_fields_are_not_sent():
    txn = Transaction(transaction_id="T1", sender_id="S", receiver_id="R", amount=10.0,
                      timestamp="2026-01-01T00:00:00Z", channel="MOBILE", receiver_name="Jane Roe",
                      payee_name_verdict="NO_MATCH")
    body = _payload(txn)
    assert "currency" not in body and "ip_address" not in body
    assert body["receiver_name"] == "Jane Roe" and body["payee_name_verdict"] == "NO_MATCH"


def test_explicit_currency_is_sent():
    txn = Transaction(transaction_id="T1", sender_id="S", receiver_id="R", amount=10.0,
                      timestamp="2026-01-01T00:00:00Z", channel="MOBILE", currency="GBP")
    assert _payload(txn)["currency"] == "GBP"
