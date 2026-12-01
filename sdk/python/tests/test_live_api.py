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


def test_login_risk_and_insider_leads():
    client = SentinelClient(api_key=os.environ["SENTINEL_API_KEY"], base_url=URL)
    account = f"SDK-PY-ACC-{uuid.uuid4().hex[:8]}"
    client.session_check(account, event="login_success", device_id="PHONE-1", ip_address="102.89.10.20")
    out = client.authorize(account, action="change_phone", device_id="NEW-PHONE")
    assert out["decision"] == "STEP_UP" and "NEW_DEVICE_LOGIN" in out["reasons"]
    staff = f"SDK-PY-STAFF-{uuid.uuid4().hex[:8]}"
    assert client.report_staff_activity([{"staff_id": staff, "event_type": "export", "record_count": 9000,
                                          "occurred_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}])["accepted"] == 1
    assert "BULK_EXPORT" in client.insider_score(staff)["alerts"]
    assert staff in {lead["staff_id"] for lead in client.insider_leads()["leads"]}
    case = client.open_insider_case(staff)
    assert case["case_id"] and client.open_insider_case(staff)["case_id"] == case["case_id"]
    wire = client.score_cross_border({"receiver_country": "KP", "amount": 10000, "currency": "USD"})
    assert "CALL_FOR_ACTION_JURISDICTION" in wire["flags"]
