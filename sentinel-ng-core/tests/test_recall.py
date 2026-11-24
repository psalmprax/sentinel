"""Inter-bank recall: hold stolen money at the receiving member, follow it on, report recovery."""
import json
import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session

from app.consortium import sign
from app.database import engine
from app.main import app

client = TestClient(app)
MASTER = {"X-Sentinel-Key": os.environ["SENTINEL_API_KEY"]}
PEERS = [{"id": "058", "url": "https://bank58.example/v1/consortium/feed", "secret": "secret-58"},
         {"id": "033", "url": "https://bank33.example/v1/consortium/feed", "secret": "secret-33"}]


@pytest.fixture
def banks(monkeypatch):
    from app import recall

    monkeypatch.setenv("CONSORTIUM_MEMBER_ID", "044")
    monkeypatch.setenv("CONSORTIUM_KEY", "shared-hash-key")
    monkeypatch.setenv("CONSORTIUM_SIGNING_SECRET", "secret-44")
    monkeypatch.setenv("CONSORTIUM_PEERS", json.dumps(PEERS))
    sent = []

    async def capture(member, path, body):        # the network: record what bank 044 sends
        sent.append((member, path, body))
        return None

    monkeypatch.setattr(recall, "_post", capture)
    return sent


def _at(minutes):
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()


def score(**kw):
    body = {"transaction_id": f"T{uuid.uuid4().hex[:10]}", "sender_id": "S", "receiver_id": "R", "amount": 1000.0,
            "currency": "NGN", "channel": "MOBILE", "timestamp": _at(30), **kw}
    r = client.post("/v1/score", headers=MASTER, json=body)
    assert r.status_code == 200, r.text
    return body["transaction_id"]


def test_member_recall_is_held_here_forwarded_onward_and_answered(banks):
    mule, session_id = f"MULE{uuid.uuid4().hex[:6]}", f"NIP{uuid.uuid4().hex[:12]}"
    score(sender_id="VICTIM_AT_058", receiver_id=mule, amount=500_000.0, direction="inflow",
          session_id=session_id, timestamp=_at(50))
    # the mule sends 200,000 on to an account at member 033; 300,000 is still here
    score(sender_id=mule, receiver_id="NEXT_MULE", receiver_bank_code="033", amount=200_000.0, timestamp=_at(40))
    body = {"member": "058", "message_id": uuid.uuid4().hex, "account": mule, "amount": 500_000.0,
            "paid_at": _at(50), "session_id": session_id, "reason": "Impersonation scam, victim reported",
            "case_reference": "058-CASE-1", "hops_left": 3}
    assert client.post("/v1/consortium/recalls", json=body,
                       headers={**MASTER, "X-Consortium-Signature": "sha256=forged"}).status_code == 403
    r = client.post("/v1/consortium/recalls", json=body,
                    headers={**MASTER, "X-Consortium-Signature": sign(body, "secret-58")})
    assert r.status_code == 202 and r.json()["status"] == "PARTIALLY_HELD"
    assert r.json()["held_amount"] == pytest.approx(300_000.0)
    onward = [b for m, p, b in banks if m == "033" and p == ""]
    assert onward and onward[0]["amount"] == pytest.approx(200_000.0) and onward[0]["hops_left"] == 2
    answer = [b for m, p, b in banks if m == "058" and p.endswith("/status")][-1]
    assert answer["status"] == "PARTIALLY_HELD" and answer["held_amount"] == pytest.approx(300_000.0)
    # retried delivery gets the same answer, no second hold
    again = client.post("/v1/consortium/recalls", json=body,
                        headers={**MASTER, "X-Consortium-Signature": sign(body, "secret-58")})
    assert again.json()["held_amount"] == pytest.approx(300_000.0)
    # the hold is closed as returned to the victim: 058 is told
    holds = client.get("/v1/admin/recovery-holds", params={"account_id": mule}, headers=MASTER).json()
    hold_id = (holds["holds"] if isinstance(holds, dict) else holds)[0]["id"]
    assert client.post(f"/v1/admin/recovery-holds/{hold_id}/close", params={"outcome": "RETURNED"},
                       headers=MASTER).status_code == 200
    final = [b for m, p, b in banks if m == "058" and p.endswith("/status")][-1]
    assert final["status"] == "RETURNED" and final["returned_amount"] == pytest.approx(300_000.0)


def test_recall_for_a_payment_we_cannot_find(banks):
    body = {"member": "058", "message_id": uuid.uuid4().hex, "account": "NOBODY", "amount": 1000.0,
            "paid_at": _at(10), "reason": "test", "hops_left": 0}
    r = client.post("/v1/consortium/recalls", json=body,
                    headers={**MASTER, "X-Consortium-Signature": sign(body, "secret-58")})
    assert r.status_code == 202 and r.json()["status"] == "NOT_FOUND"


def test_our_recall_its_answers_and_the_recovery_rate(banks):
    from app.models import InvestigationReport

    txn_id = score(sender_id="OUR_CUSTOMER", receiver_id=f"MULE58{uuid.uuid4().hex[:4]}", receiver_bank_code="058",
                   amount=400_000.0, session_id=f"NIP{uuid.uuid4().hex[:10]}")
    before = client.get("/v1/admin/recovery/metrics", params={"days": 30}, headers=MASTER).json()
    with Session(engine) as s:
        s.add(InvestigationReport(transaction_id=txn_id, narrative="scam", liability_assignment="x",
                                  status="REVERSED_BY_ANALYST"))
        s.commit()
    r = client.post("/v1/admin/recalls", headers=MASTER, json={"transaction_id": txn_id, "reason": "Victim reported a scam"})
    assert r.status_code == 201, r.text
    recall = r.json()["recalls"][0]
    assert recall["counterpart"] == "058" and recall["amount"] == pytest.approx(400_000.0)
    request = [b for m, p, b in banks if m == "058" and p == ""][-1]
    assert request["session_id"] and request["account"].startswith("MULE58")
    path = f"/v1/consortium/recalls/{recall['message_id']}/status"
    for status, held, returned in (("HELD", 400_000.0, 0.0), ("RETURNED", 400_000.0, 250_000.0)):
        msg = {"member": "058", "message_id": recall["message_id"], "status": status, "held_amount": held,
               "returned_amount": returned, "detail": None, "sent_at": _at(0)}
        assert client.post(path, json=msg, headers={**MASTER, "X-Consortium-Signature": sign(msg, "secret-58")}
                           ).status_code == 200
    wrong_bank = {**msg, "member": "033"}
    assert client.post(path, json=wrong_bank, headers={**MASTER, "X-Consortium-Signature": sign(wrong_bank, "secret-33")}
                       ).status_code == 404                      # only the bank we asked can answer
    after = client.get("/v1/admin/recovery/metrics", params={"days": 30}, headers=MASTER).json()
    assert after["confirmed_fraud_losses"] - before["confirmed_fraud_losses"] == pytest.approx(400_000.0)
    assert after["returned_through_recalls"] - before["returned_through_recalls"] == pytest.approx(250_000.0)
    assert after["recalls"]["by_bank"]["058"]["returned"] >= 250_000.0 and after["recovery_rate"] > 0


def test_a_payment_that_stayed_inside_the_bank_cannot_be_recalled(banks):
    txn_id = score(receiver_id="LOCAL_ACCOUNT")
    r = client.post("/v1/admin/recalls", headers=MASTER, json={"transaction_id": txn_id, "reason": "Victim report"})
    assert r.status_code == 422
