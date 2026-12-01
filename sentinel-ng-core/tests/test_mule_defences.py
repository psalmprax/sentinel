from app.tenancy import by_account
"""Mule defences: patterns at account opening, and a risky opening that starts collecting money."""
import os
import uuid

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)
MASTER = {"X-Sentinel-Key": os.environ["SENTINEL_API_KEY"]}


def _bvn():
    return "2" + str(uuid.uuid4().int)[:10]


def onboard(bvn, phone, device, account=None):
    r = client.post("/v1/identity/onboard", headers=MASTER, json={
        "bvn": bvn, "email": "user@example.com", "phone": phone, "device_id": device, "ip_address": "102.89.0.1",
        "account_id": account})
    assert r.status_code == 200, r.text
    return r.json()


def test_one_device_opening_accounts_for_many_identities_is_a_mule_farm():
    device = f"DEV-{uuid.uuid4().hex[:8]}"
    first = onboard(_bvn(), f"0803{uuid.uuid4().int % 10**7:07d}", device)
    assert "DEVICE_SHARED_IDENTITIES" not in first["flags"]
    for _ in range(2):
        onboard(_bvn(), f"0803{uuid.uuid4().int % 10**7:07d}", device)
    fourth = onboard(_bvn(), f"0803{uuid.uuid4().int % 10**7:07d}", device)
    assert {"DEVICE_SHARED_IDENTITIES", "DEVICE_OPENING_BURST"} <= set(fourth["flags"])
    assert fourth["score"] > first["score"]


def test_same_bvn_and_shared_phone_numbers_are_flagged():
    bvn, phone = _bvn(), f"0816{uuid.uuid4().int % 10**7:07d}"
    for _ in range(2):
        onboard(bvn, phone, f"D-{uuid.uuid4().hex[:6]}")
    third = onboard(bvn, phone, f"D-{uuid.uuid4().hex[:6]}")
    assert "IDENTITY_REPEAT_OPENINGS" in third["flags"]
    other = onboard(_bvn(), "+234" + phone[1:], f"D-{uuid.uuid4().hex[:6]}")      # same number, other format
    assert "PHONE_SHARED_IDENTITIES" in other["flags"]


def test_bvn_and_phone_are_never_stored_in_clear():
    from sqlmodel import Session, select

    from app.database import engine
    from app.onboarding_intel import OnboardingRecord

    bvn, phone = _bvn(), "08039998877"
    onboard(bvn, phone, f"D-{uuid.uuid4().hex[:6]}")
    with Session(engine) as s:
        stored = " ".join(f"{r.identity_hash} {r.phone_hash}" for r in s.exec(select(OnboardingRecord)).all())
    assert bvn not in stored and phone[1:] not in stored


def test_a_risky_opening_that_collects_from_strangers_is_restricted(monkeypatch):
    from app.rules_engine import rules_provider

    device, account = f"FARM-{uuid.uuid4().hex[:6]}", f"NEWACCT{uuid.uuid4().hex[:6]}"
    for _ in range(3):
        onboard(_bvn(), f"0905{uuid.uuid4().int % 10**7:07d}", device)
    opening = onboard(_bvn(), f"0905{uuid.uuid4().int % 10**7:07d}", device, account=account)
    assert opening["score"] >= 50
    def rule(key, value):
        assert client.put(f"/v1/admin/rules/{key}", headers=MASTER, json={"value": value}).status_code == 200

    rule("inbound_restrict_enabled", True)
    rule("inbound_restrict_score", 40)
    try:
        last = None
        for i in range(4):                             # four strangers pay the new account within minutes
            last = client.post("/v1/score", headers=MASTER, json={
                "transaction_id": f"IN{uuid.uuid4().hex[:10]}", "sender_id": f"VICTIM{i}{uuid.uuid4().hex[:4]}",
                "receiver_id": account, "amount": 150_000.0, "currency": "NGN", "channel": "MOBILE",
                "timestamp": "2026-11-23T10:00:00Z", "direction": "inflow"}).json()
        codes = {rc["code"] for rc in last["reason_codes"]}
        assert {"RISKY_OPENING_RECEIVING", "NEW_ACCOUNT_COLLECTING"} <= codes
        from sqlmodel import Session

        from app.database import engine
        from app.models import AccountProfile

        with Session(engine) as s:
            assert by_account(s, AccountProfile, account).status.value == "FROZEN"     # debits blocked, money kept
    finally:
        rule("inbound_restrict_enabled", False)
        rule("inbound_restrict_score", 60)
        rules_provider.invalidate()
