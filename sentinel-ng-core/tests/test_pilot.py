"""Pilot kit: history import, incumbent comparison at equal alert volume, readiness."""
import io
import json
import os
import random
import uuid
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)
MASTER = {"X-Sentinel-Key": os.environ["SENTINEL_API_KEY"]}


def _csv(header, rows):
    out = io.StringIO()
    out.write(",".join(header) + "\n")
    for r in rows:
        out.write(",".join(str(v) for v in r) + "\n")
    return out.getvalue().encode()


def test_history_makes_known_payees_known_from_day_one():
    customer, payee = f"HIST{uuid.uuid4().hex[:6]}", f"LANDLORD{uuid.uuid4().hex[:4]}"
    when = (datetime.now(timezone.utc) - timedelta(days=20)).isoformat()
    data = _csv(["ref", "from", "to", "amt", "ts"],
                [[f"H{uuid.uuid4().hex[:8]}", customer, payee, 250000, when],
                 ["", customer, payee, 1, when]])                      # second row is invalid
    r = client.post("/v1/admin/pilot/history", headers=MASTER, files={"file": ("history.csv", data)},
                    data={"mapping": json.dumps({"transaction_id": "ref", "sender_id": "from", "receiver_id": "to",
                                                 "amount": "amt", "timestamp": "ts"})})
    assert r.status_code == 201 and r.json()["added"] == 1 and r.json()["skipped"] == 1
    scored = client.post("/v1/score", headers=MASTER, json={
        "transaction_id": f"T{uuid.uuid4().hex[:8]}", "sender_id": customer, "receiver_id": payee, "amount": 250000.0,
        "currency": "NGN", "channel": "MOBILE", "timestamp": datetime.now(timezone.utc).isoformat()}).json()
    assert "FIRST_TIME_BENEFICIARY" not in {rc["code"] for rc in scored["reason_codes"]}


def test_comparison_at_the_same_alert_volume():
    rng = random.Random(4)
    old = (datetime.now(timezone.utc) - timedelta(days=45)).isoformat()
    tag = uuid.uuid4().hex[:6]
    incumbent, outcomes = [], []
    for i in range(80):
        fraud = i % 8 == 0                                     # 10 frauds in 80 payments
        txn = f"P{tag}{i:03d}"
        body = {"transaction_id": txn, "sender_id": f"C{tag}{i}", "receiver_id": f"R{tag}{i}", "amount": 90_000.0,
                "currency": "NGN", "channel": "MOBILE", "timestamp": old}
        if fraud:                                              # what a coached scam payment looks like
            body.update(description="guaranteed return investment", payee_name_verdict="NO_MATCH")
        assert client.post("/v1/score", headers=MASTER, json=body).status_code == 200
        # incumbent: catches 4 of the 10 frauds and alerts on 8 payments in all
        alerted = (fraud and i < 32) or (not fraud and rng.random() < 0.06 and i % 2 == 1)
        incumbent.append([txn, "yes" if alerted else "no", rng.randint(40, 90)])
        outcomes.append([txn, "fraud" if fraud else "legitimate", 90000 if fraud else ""])
    assert client.post("/v1/admin/pilot/incumbent", headers=MASTER, files={
        "file": ("inc.csv", _csv(["transaction_id", "alerted", "latency_ms"], incumbent))}).json()["saved"] == 80
    assert client.post("/v1/admin/pilot/outcomes", headers=MASTER, files={
        "file": ("out.csv", _csv(["transaction_id", "outcome", "loss_amount"], outcomes))}).json()["saved"] == 80
    # Backdate SentinelNG's decisions into the comparison window's mature part
    from sqlmodel import Session, select

    from app.database import engine
    from app.models import RiskAssessment

    with Session(engine) as s:
        for a in s.exec(select(RiskAssessment).where(RiskAssessment.transaction_id.like(f"P{tag}%"))).all():
            a.created_at = old
            s.add(a)
        s.commit()
    res = client.get("/v1/admin/pilot/comparison", params={"days": 60}, headers=MASTER).json()
    assert res["compared"] >= 80 and res["frauds"] >= 10
    inc, ours = res["incumbent"], res["sentinelng_same_alert_volume"]
    assert inc["alerts"] == ours["alerts"]                    # same alert volume, by construction
    assert ours["frauds_caught"] > inc["frauds_caught"]
    assert res["only_sentinelng_caught"]["count"] > 0 and res["mcnemar_p_value"] is not None
    assert res["latency_ms"]["sentinelng"]["p50"] >= 0
    md = client.get("/v1/admin/pilot/comparison", params={"days": 60, "format": "md", "bank": "Example Bank"},
                    headers=MASTER)
    assert md.status_code == 200 and "| Frauds caught |" in md.text and "Example Bank" in md.text


def test_readiness_lists_what_would_reach_customers():
    r = client.get("/v1/admin/pilot/readiness", headers=MASTER).json()
    rules = {c["rule"] for c in r["change"]}
    assert not r["ready_for_shadow"] and "notification_sms_enabled" in rules
