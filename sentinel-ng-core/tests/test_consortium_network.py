"""Consortium network: graded scores, retraction, disputes and reporter track record."""
import json
import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.consortium import ConsortiumIndicator, consortium, sign
from app.database import engine
from app.main import app

client = TestClient(app)
MASTER = {"X-Sentinel-Key": os.environ["SENTINEL_API_KEY"]}
PEERS = [{"id": "058", "url": "https://peer58.example/v1/consortium/feed", "secret": "secret-58"},
         {"id": "033", "url": "https://peer33.example/v1/consortium/feed", "secret": "secret-33"}]


@pytest.fixture
def net(monkeypatch):
    monkeypatch.setenv("CONSORTIUM_MEMBER_ID", "044")
    monkeypatch.setenv("CONSORTIUM_KEY", "shared-hash-key")
    monkeypatch.setenv("CONSORTIUM_SIGNING_SECRET", "secret-44")
    monkeypatch.setenv("CONSORTIUM_PEERS", json.dumps(PEERS))
    with Session(engine) as s:
        for row in s.exec(select(ConsortiumIndicator)).all():
            s.delete(row)
        s.commit()
    consortium.invalidate()
    sent = []

    async def fake_send(dispute):                      # no network in tests: record what would be delivered
        sent.append(consortium.dispute_message(dispute))
        return {"reporter": dispute.reporter, "delivered": True}

    monkeypatch.setattr(consortium, "send_dispute", fake_send)
    consortium.sent = sent
    yield consortium
    consortium.invalidate()


def _feed(member, items, full=False, retracted=None):
    body = {"member": member, "generated_at": datetime.now(timezone.utc).isoformat(), "since": None if full else "x",
            "full": full, "indicators": items, "retracted": retracted or []}
    secret = {"058": "secret-58", "033": "secret-33"}[member]
    r = client.post("/v1/admin/consortium/ingest", json=body,
                    headers={**MASTER, "X-Consortium-Signature": sign(body, secret)})
    assert r.status_code == 200, r.text
    return r.json()


def _report(account, days_ago=1, confidence=0.9, category="mule"):
    return {"indicator": consortium.indicator("account", account), "entity_type": "account", "category": category,
            "confidence": confidence,
            "reported_at": (datetime.now(timezone.utc) - timedelta(days=days_ago)).isoformat()}


def _score(account):
    r = client.post("/v1/consortium/network-score", json={"entity_type": "account", "value": account}, headers=MASTER)
    assert r.status_code == 200, r.text
    return r.json()


def test_score_grows_with_independent_reports_and_fades_with_age(net):
    acct, old = f"MULE{uuid.uuid4().hex[:6]}", f"OLD{uuid.uuid4().hex[:6]}"
    _feed("058", [_report(acct), _report(old, days_ago=270)])
    one = _score(acct)["score"]
    _feed("033", [_report(acct, confidence=0.8)])
    both = _score(acct)
    assert 80 <= one < both["score"] <= 100 and both["reporters"] == ["033", "058"]
    assert _score(old)["score"] < 15                         # three half-lives old
    assert _score("NEVER_REPORTED")["score"] == 0


def test_full_feed_withdraws_what_a_member_no_longer_reports(net):
    keep, cleared = f"K{uuid.uuid4().hex[:6]}", f"C{uuid.uuid4().hex[:6]}"
    _feed("058", [_report(keep), _report(cleared)])
    assert _score(cleared)["score"] > 0
    result = _feed("058", [_report(keep)], full=True)          # 058 cleared the account
    assert result["removed"] == 1 and _score(cleared)["score"] == 0 and _score(keep)["score"] > 0


def test_incremental_feed_carries_retractions(net):
    acct = f"R{uuid.uuid4().hex[:6]}"
    _feed("058", [_report(acct)])
    _feed("058", [], retracted=[{"indicator": consortium.indicator("account", acct), "category": "mule"}])
    assert _score(acct)["score"] == 0


def test_disputing_a_report_about_our_customer_stops_it_counting_here(net):
    acct = f"D{uuid.uuid4().hex[:6]}"
    _feed("058", [_report(acct)])
    assert _score(acct)["score"] > 0
    r = client.post("/v1/admin/consortium/disputes", headers=MASTER, json={
        "entity_type": "account", "value": acct, "reason": "Salary account for 6 years; KYC and payroll verified"})
    assert r.status_code == 201 and r.json()["delivery"][0]["delivered"]
    assert _score(acct)["score"] == 0                        # suppressed locally at once
    message, signature = net.sent[-1]
    assert message["reporter"] == "058" and acct not in json.dumps(message)   # only the hash leaves the bank
    # 058 retracts: its next feed lists the retraction, and our dispute is marked as settled
    _feed("058", [], retracted=[{"indicator": message["indicator"], "category": "mule"}])
    out = client.get("/v1/admin/consortium/disputes", params={"direction": "outgoing"}, headers=MASTER).json()
    assert any(d["indicator"] == message["indicator"] and d["status"] == "retracted" for d in out["disputes"])


def test_reporters_shown_wrong_count_for_less(net):
    good, shaky = f"G{uuid.uuid4().hex[:6]}", [f"S{uuid.uuid4().hex[:6]}" for _ in range(4)]
    _feed("033", [_report(good)])
    before = _score(good)["score"]
    _feed("033", [_report(a) for a in shaky])
    for acct in shaky[:3]:                                    # 3 of 033's reports disputed and retracted by 033
        client.post("/v1/admin/consortium/disputes", headers=MASTER,
                    json={"entity_type": "account", "value": acct, "reason": "Verified legitimate customer"})
        _feed("033", [], retracted=[{"indicator": consortium.indicator("account", acct), "category": "mule"}])
    assert _score(good)["score"] < before


def test_incoming_dispute_is_verified_shown_with_our_account_and_retracted(net):
    from app.models import InvestigationReport

    mule = f"OURS{uuid.uuid4().hex[:6]}"
    txn_id = f"T{uuid.uuid4().hex[:8]}"
    assert client.post("/v1/score", headers=MASTER, json={
        "transaction_id": txn_id, "sender_id": "VICTIM", "receiver_id": mule, "amount": 50_000.0,
        "currency": "NGN", "channel": "MOBILE", "timestamp": "2026-11-20T10:00:00Z"}).status_code == 200
    with Session(engine) as s:
        s.add(InvestigationReport(transaction_id=txn_id, narrative="confirmed mule", liability_assignment="x",
                                  status="REVERSED_BY_ANALYST"))
        s.commit()
        assert any(i["indicator"] == net.indicator("account", mule) for i in net.own_indicators(s))
    body = {"member": "058", "indicator": net.indicator("account", mule), "category": "mule", "reporter": "044",
            "reason": "This is our customer's salary account", "sent_at": datetime.now(timezone.utc).isoformat()}
    forged = client.post("/v1/consortium/disputes", json=body, headers={**MASTER, "X-Consortium-Signature": "sha256=0"})
    assert forged.status_code == 403
    ok = client.post("/v1/consortium/disputes", json=body,
                     headers={**MASTER, "X-Consortium-Signature": sign(body, "secret-58")})
    assert ok.status_code == 202
    incoming = client.get("/v1/admin/consortium/disputes", params={"direction": "incoming"}, headers=MASTER).json()
    dispute = next(d for d in incoming["disputes"] if d["indicator"] == body["indicator"])
    assert dispute["value"] == mule                          # analysts see which of their accounts it is
    r = client.post(f"/v1/admin/consortium/disputes/{dispute['id']}/resolve", headers=MASTER,
                    json={"action": "retract", "note": "Customer verified in branch"})
    assert r.status_code == 200 and r.json()["status"] == "retracted"
    with Session(engine) as s:
        assert not any(i["indicator"] == body["indicator"] for i in net.own_indicators(s))
        feed, _ = net.feed(s, since="2000-01-01T00:00:00+00:00")
    assert {"indicator": body["indicator"], "category": "mule"} in feed["retracted"]
    again = client.post(f"/v1/admin/consortium/disputes/{dispute['id']}/resolve", headers=MASTER,
                        json={"action": "uphold"})
    assert again.status_code == 409


def test_old_reports_alone_add_no_points_to_a_payment(net):
    acct = f"STALE{uuid.uuid4().hex[:6]}"
    _feed("058", [_report(acct, days_ago=400, confidence=0.5, category="blocked")])
    r = client.post("/v1/score", headers=MASTER, json={
        "transaction_id": f"T{uuid.uuid4().hex[:8]}", "sender_id": "S1", "receiver_id": acct, "amount": 10_000.0,
        "currency": "NGN", "channel": "MOBILE", "timestamp": "2026-11-20T10:00:00Z"}).json()
    assert not any(rc["code"] == "CONSORTIUM_REPORTED" for rc in r["reason_codes"])
