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
                    data={"default_currency": "NGN",
                          "mapping": json.dumps({"transaction_id": "ref", "sender_id": "from", "receiver_id": "to",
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


def test_history_in_other_currencies_is_converted_and_unknown_ones_are_skipped():
    from app.fx import fx_service, reporting_currency

    previous = fx_service.current()             # restored afterwards: other tests rely on their own rates
    try:
        _convert_history(reporting_currency())
    finally:
        if previous:
            base, old_rates, _ = previous
            client.put("/v1/admin/fx/rates", headers=MASTER, json={"base": base, "rates": dict(old_rates)})


def _convert_history(home):
    from sqlmodel import Session, select

    from app.database import engine
    from app.models import Transaction

    rates = {"KES": 130.0, "XOF": 600.0, home: 1500.0 if home != "USD" else 1.0}
    assert client.put("/v1/admin/fx/rates", headers=MASTER, json={"base": "USD", "rates": rates}).status_code == 200
    when = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat()
    ids = [f"FX{uuid.uuid4().hex[:8]}" for _ in range(4)]
    data = _csv(["transaction_id", "sender_id", "receiver_id", "amount", "currency", "timestamp"],
                [[ids[0], "A", "B", 13000, "KES", when],             # 100 USD
                 [ids[1], "A", "B", 60000, "", when],                 # default_currency XOF: 100 USD
                 [ids[2], "A", "B", 500, "ZZZ", when],                # no rate
                 [ids[3], "A", "B", 500, "naira", when]])             # not an ISO code
    r = client.post("/v1/admin/pilot/history", headers=MASTER, files={"file": ("h.csv", data)},
                    data={"default_currency": "XOF"})
    body = r.json()
    assert r.status_code == 201 and body["added"] == 2 and body["skipped"] == 2, body
    assert body["converted_rows"] == {"KES": 1, "XOF": 1} and body["reporting_currency"] == home
    assert any("ZZZ" in p for p in body["problems"]) and any("ISO currency" in p for p in body["problems"])
    with Session(engine) as s:
        rows = {t.transaction_id: t for t in s.exec(select(Transaction).where(Transaction.transaction_id.in_(ids)))}
    expected = 100 * rates[home] if home != "USD" else 100.0
    assert rows[ids[0]].currency == "KES" and abs(rows[ids[0]].base_amount - expected) < 0.01
    assert rows[ids[1]].currency == "XOF" and abs(rows[ids[1]].base_amount - expected) < 0.01


def test_history_without_any_currency_is_refused_row_by_row():
    when = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat()
    data = _csv(["transaction_id", "sender_id", "receiver_id", "amount", "timestamp"],
                [[f"NC{uuid.uuid4().hex[:8]}", "A", "B", 10, when]])
    body = client.post("/v1/admin/pilot/history", headers=MASTER, files={"file": ("h.csv", data)}).json()
    assert body["added"] == 0 and "currency" in body["problems"][0]


def test_an_oversized_upload_is_refused_without_reading_it_all(monkeypatch):
    import app.pilot as pilot

    monkeypatch.setattr(pilot, "MAX_UPLOAD_BYTES", 1024)
    big = b"transaction_id,sender_id,receiver_id,amount,timestamp\n" + b"x,a,b,1,2026-01-01\n" * 200
    r = client.post("/v1/admin/pilot/history", headers=MASTER, files={"file": ("h.csv", big)},
                    data={"default_currency": "NGN"})
    assert r.status_code == 413 and "MB" in r.text
