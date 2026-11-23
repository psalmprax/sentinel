"""End to end against a running API (CI starts one). Skipped unless SENTINEL_URL is set."""
import os
import sys
import time
import uuid
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sentinel_sdk.client import SentinelClient, Transaction  # noqa: E402

URL = os.getenv("SENTINEL_URL")
pytestmark = pytest.mark.skipif(not URL, reason="SENTINEL_URL not set")


def test_scam_shaped_payment_round_trip():
    client = SentinelClient(api_key=os.environ["SENTINEL_API_KEY"], base_url=URL)
    result = client.score_transaction(Transaction(
        transaction_id=f"SDK-PY-{uuid.uuid4().hex[:12]}", sender_id="SDK-PY-SENDER", receiver_id="SDK-PAYEE",
        amount=500000.0, channel="MOBILE", timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        description="guaranteed return crypto investment", receiver_name="Global Profit Ltd",
        payee_name_verdict="NO_MATCH", receiver_bank_code="GTBINGLA", initiation="push"))
    assert result["risk_score"] > 0 and result["recommended_action"]
    assert "PAYEE_NAME_MISMATCH" in {r["code"] for r in result["reason_codes"]}
    assert result["typologies"] and result["typologies"][0]["code"] and result["typologies"][0]["name"]
