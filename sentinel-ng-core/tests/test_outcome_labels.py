"""Outcomes are required to close cases, and become the labels training reads."""
import os
import uuid

from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.database import engine
from app.main import app

client = TestClient(app)
MASTER = {"X-Sentinel-Key": os.environ["SENTINEL_API_KEY"]}


def _payment():
    txn = f"L{uuid.uuid4().hex[:10]}"
    assert client.post("/v1/score", headers=MASTER, json={
        "transaction_id": txn, "sender_id": "S", "receiver_id": "R", "amount": 1000.0, "currency": "NGN",
        "channel": "MOBILE", "timestamp": "2026-11-23T10:00:00Z"}).status_code == 200
    return txn


def _case(txn):
    r = client.post("/v1/cases/", headers=MASTER, params={"title": "Customer reported a scam",
                                                         "related_transaction_id": txn})
    assert r.status_code == 201, r.text
    return r.json()["case_id"]


def test_case_outcome_is_required_and_becomes_the_label():
    from app.model_registry import label_outcomes
    from app.models import InvestigationReport

    fraud_txn, legit_txn = _payment(), _payment()
    fraud_case, legit_case = _case(fraud_txn), _case(legit_txn)
    assert client.patch(f"/v1/cases/{fraud_case}", params={"status": "closed"}, headers=MASTER).status_code == 422
    assert client.patch(f"/v1/cases/{fraud_case}", params={"resolution": "Victim coached by caller",
                                                           "outcome": "fraud_confirmed"}, headers=MASTER).status_code == 200
    assert client.patch(f"/v1/cases/{legit_case}", params={"resolution": "Customer's own savings transfer",
                                                           "outcome": "legitimate"}, headers=MASTER).status_code == 200
    with Session(engine) as s:
        labels = label_outcomes(s, {fraud_txn, legit_txn})
        assert labels == {fraud_txn: 1, legit_txn: 0}
        report = s.exec(select(InvestigationReport).where(InvestigationReport.transaction_id == fraud_txn)).first()
        assert report.status == "REVERSED_BY_ANALYST" and report.resolved_at
    case = client.get(f"/v1/cases/{fraud_case}", headers=MASTER).json()
    assert case["outcome"] == "fraud_confirmed"


def test_label_coverage_shows_sources_and_debt():
    r = client.get("/v1/admin/models/labels", headers=MASTER)
    assert r.status_code == 200
    body = r.json()
    assert "recall_inbound_fraud" in body["labels"]["by_source"] and "open_alerts" in body["label_debt"]
    assert body["cases"]["closed_with_outcome"] <= body["cases"]["closed"]
