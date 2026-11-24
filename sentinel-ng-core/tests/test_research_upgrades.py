"""Upgrades from the research round: scheme payee-check codes, early investment-scam signals,
receiving-side mule detection, laundering motifs, the FinCEN SAR XML batch, direction-aware goAML,
and loaders for the public AML datasets (IBM AMLworld, SAML-D)."""
import io
import os
import uuid
import zipfile
from datetime import datetime, timedelta, timezone
from xml.etree import ElementTree as ET

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session

from app.database import engine
from app.main import app

client = TestClient(app)
MASTER = {"X-Sentinel-Key": os.environ["SENTINEL_API_KEY"]}
FC2 = "{www.fincen.gov/base}"


def uid(prefix="X"):
    return f"{prefix}_{uuid.uuid4().hex[:10]}"


def score(**overrides):
    body = {"transaction_id": uid("TXN"), "sender_id": uid("CUST"), "receiver_id": uid("PAYEE"),
            "amount": 15_000.0, "channel": "MOBILE", "location": "Lagos", "timestamp": "2026-01-01T10:00:00Z"}
    body.update(overrides)
    r = client.post("/v1/score", json=body, headers=MASTER)
    assert r.status_code == 200, r.text
    return r.json()


def codes(result):
    return {r["code"] for r in result["reason_codes"]}


# ───────────────────────────── payee-check codes ─────────────────────────────

class TestPayeeCheckCodes:
    @pytest.mark.parametrize("code,verdict,kind", [
        ("MTCH", "MATCH", None), ("CMTC", "CLOSE_MATCH", None), ("NMTC", "NO_MATCH", None), ("NOAP", "UNAVAILABLE", None),
        ("MBAM", "CLOSE_MATCH", None), ("BANM", "CLOSE_MATCH", "business"), ("PAMM", "CLOSE_MATCH", "personal"),
        ("ANNM", "NO_MATCH", None), ("AC01", "ACCOUNT_NOT_FOUND", None), ("OPTO", "UNAVAILABLE", None),
        ("CASS", "UNAVAILABLE", None),
    ])
    def test_scheme_codes(self, code, verdict, kind):
        from app.models import TransactionIn

        t = TransactionIn(transaction_id="t", sender_id="a", receiver_id="b", amount=1, channel="WEB",
                          timestamp="2026-01-01T00:00:00Z", payee_check_code=code.lower())
        assert (t.payee_name_verdict, t.payee_account_type) == (verdict, kind)

    def test_codes_drive_signals(self):
        assert "PAYEE_NAME_MISMATCH" in codes(score(payee_check_code="ANNM"))
        assert "PAYEE_ACCOUNT_NOT_FOUND" in codes(score(payee_check_code="AC01"))
        assert client.post("/v1/score", json={"transaction_id": uid(), "sender_id": "a", "receiver_id": "b",
                                              "amount": 1, "channel": "WEB", "timestamp": "2026-01-01T00:00:00Z",
                                              "payee_check_code": "XXXX"}, headers=MASTER).status_code == 422

    def test_provider_raw_code(self, monkeypatch):
        import asyncio

        from app import jurisdictions
        from app.jurisdictions import generic

        class Resp:
            def raise_for_status(self):
                pass

            def json(self):
                return {"code": "PANM", "account_name": "Jane Smith"}

        class Client:
            async def request(self, *a, **k):
                return Resp()
        monkeypatch.setenv("UK_COP_NAME_CHECK_URL", "https://cop.example")
        monkeypatch.setattr(generic, "_client", lambda *a: Client())
        result = asyncio.run(jurisdictions.load_pack("uk").name_inquiry.confirm_name("12345678", "040004",
                                                                                     "Jane Smith"))
        assert result.match["verdict"] == "CLOSE_MATCH" and result.match["account_type"] == "personal"


# ───────────────────────────── early investment-scam signals ─────────────────────────────

class TestEarlyInvestmentSignals:
    def test_receiving_account_risk(self):
        assert {r["points"] for r in score(payee_risk_score=85)["reason_codes"] if r["code"] == "PAYEE_RISK_HIGH"} == {35}
        assert {r["points"] for r in score(payee_risk_score=65)["reason_codes"] if r["code"] == "PAYEE_RISK_HIGH"} == {20}
        assert "PAYEE_RISK_HIGH" not in codes(score(payee_risk_score=10))

    def test_first_ever_crypto_payment(self):
        sender = uid("CUST")
        for _ in range(3):
            score(sender_id=sender)
        first = score(sender_id=sender, vasp_name="ExampleExchange")
        assert "FIRST_EVER_CRYPTO_PAYMENT" in codes(first)
        again = score(sender_id=sender, vasp_name="ExampleExchange")
        assert "FIRST_EVER_CRYPTO_PAYMENT" not in codes(again)

    def test_investment_into_a_personal_account(self):
        result = score(description="guaranteed return 20% monthly", payee_check_code="PANM")
        assert "INVESTMENT_TO_PERSONAL_ACCOUNT" in codes(result)
        assert result["typologies"][0]["code"] == "INVESTMENT"
        assert "INVESTMENT_TO_PERSONAL_ACCOUNT" not in codes(score(description="guaranteed return",
                                                                   payee_check_code="BANM"))

    def test_early_escalation(self):
        sender, payee = uid("CUST"), uid("PLATFORM")
        score(sender_id=sender, receiver_id=payee, amount=20_000.0, payee_account_type="personal")
        second = score(sender_id=sender, receiver_id=payee, amount=45_000.0, payee_account_type="personal")
        assert "EARLY_ESCALATION" in codes(second)
        # Without an investment context, a second bigger payment is ordinary
        s2, p2 = uid("CUST"), uid("PAYEE")
        score(sender_id=s2, receiver_id=p2, amount=20_000.0)
        assert "EARLY_ESCALATION" not in codes(score(sender_id=s2, receiver_id=p2, amount=45_000.0))


# ───────────────────────────── mules and laundering motifs ─────────────────────────────

class TestMulesAndMotifs:
    def test_round_trip(self):
        a, b, x = uid("A"), uid("B"), uid("X")
        score(sender_id=b, receiver_id=x, amount=30_000.0)
        score(sender_id=x, receiver_id=a, amount=30_000.0)
        assert "ROUND_TRIP_CYCLE" in codes(score(sender_id=a, receiver_id=b, amount=30_000.0))

    def test_scatter_gather(self):
        g, c = uid("G"), uid("C")
        middles = [uid("P") for _ in range(3)]
        for p in middles:
            score(sender_id=g, receiver_id=p, amount=40_000.0)
        score(sender_id=middles[0], receiver_id=c, amount=38_000.0)
        score(sender_id=middles[1], receiver_id=c, amount=38_000.0)
        result = score(sender_id=middles[2], receiver_id=c, amount=38_000.0)
        assert "SCATTER_GATHER_PATTERN" in codes(result)
        assert any(t["code"] == "LAYERING" for t in result["typologies"])

    def test_fan_out_burst(self):
        sender = uid("SPLIT")
        last = None
        for _ in range(6):
            last = score(sender_id=sender, receiver_id=uid("NEW"), amount=9_000.0)
        assert "FAN_OUT_BURST" in codes(last)

    def test_new_account_collecting_money(self, monkeypatch):
        from app.payment_controls import PaymentPreference

        monkeypatch.setenv("SENTINEL_EXPERIMENTAL", "false")   # as in production: no simulated signals help

        mule = uid("MULE")
        with Session(engine) as s:
            s.add(PaymentPreference(account_id=mule, opened_at=(datetime.now(timezone.utc) - timedelta(days=10))
                                    .isoformat()))
            s.commit()
        last = None
        for _ in range(3):
            last = score(sender_id=uid("VICTIM"), receiver_id=mule, amount=40_000.0, direction="inflow")
        assert "NEW_ACCOUNT_COLLECTING" in codes(last)
        assert last["recommended_action"] != "APPROVE"

    def test_inbound_fan_in(self):
        account = uid("ACCT")
        last = None
        for _ in range(5):
            last = score(sender_id=uid("PAYER"), receiver_id=account, amount=5_000.0, direction="inflow")
        assert "INBOUND_FAN_IN" in codes(last)


# ───────────────────────────── filings ─────────────────────────────

def _confirmed(**overrides):
    from app.models import InvestigationReport

    result = score(**overrides)
    with Session(engine) as s:
        s.add(InvestigationReport(transaction_id=result["transaction_id"], narrative="Confirmed. " + "x" * 5000,
                                  liability_assignment="customer", status="REVERSED_BY_ANALYST"))
        s.commit()
    return result["transaction_id"]


class TestFilings:
    def test_fincen_sar_xml_batch(self, monkeypatch):
        from app import jurisdictions

        monkeypatch.setenv("FINCEN_FILER_TIN", "123456789")
        monkeypatch.setenv("FINCEN_TRANSMITTER_TCC", "PTCC1234")
        txn_id = _confirmed(receiver_name="Mule Holder", channel="SWIFT", sender_phone="+15551234567",
                            amount=25_000.0)
        previous = jurisdictions.get_jurisdiction()
        try:
            jurisdictions.use_pack(jurisdictions.load_pack("us"))
            r = client.get("/v1/admin/regulatory/export", headers=MASTER)
        finally:
            jurisdictions.use_pack(previous)
        assert r.status_code == 200 and r.headers["content-type"].startswith("application/xml")
        root = ET.fromstring(r.content)
        assert root.tag == f"{FC2}EFilingBatchXML" and root.findtext(f"{FC2}FormTypeCode") == "SARX"
        activities = root.findall(f"{FC2}Activity")
        assert int(root.get("ActivityCount")) == len(activities) >= 1
        ours = next(a for a in activities if txn_id in "".join(t.text or "" for t in a.iter(f"{FC2}ActivityNarrativeText")))
        types = [p.findtext(f"{FC2}ActivityPartyTypeCode") for p in ours.findall(f"{FC2}Party")]
        assert sorted(types) == sorted(["35", "37", "30", "8", "34", "33"])
        classes = {(c.findtext(f"{FC2}SuspiciousActivityTypeID"), c.findtext(f"{FC2}SuspiciousActivitySubtypeID"))
                   for c in ours.iter(f"{FC2}SuspiciousActivityClassification")}
        assert ("3", "312") in classes  # wire fraud
        blocks = ours.findall(f"{FC2}ActivityNarrativeInformation")
        assert 2 <= len(blocks) <= 5 and all(len(b.findtext(f"{FC2}ActivityNarrativeText")) <= 4000 for b in blocks)
        seqs = [e.get("SeqNum") for e in root.iter() if e.get("SeqNum")]
        assert len(seqs) == len(set(seqs)) and all(s.isdigit() for s in seqs)
        assert root.get("TotalAmount") == str(sum(int(a.find(f"{FC2}SuspiciousActivity")
                                                      .findtext(f"{FC2}TotalSuspiciousAmountText")) for a in activities))

    def test_goaml_inbound_side_is_ours(self, monkeypatch):
        """Inbound: our institution and currency sit on the receiving account (the mule we hold);
        the paying side is the unknown counterparty bank."""
        monkeypatch.setenv("GOAML_INSTITUTION_NAME", "Example Bank")
        txn_id = _confirmed(direction="inflow", sender_name="Victim", receiver_name="Our Customer")
        r = client.get("/v1/admin/regulatory/export", params={"format": "goaml"}, headers=MASTER)
        root = ET.fromstring(zipfile.ZipFile(io.BytesIO(r.content)).read(f"STR_{txn_id}.xml"))
        t = root.find("transaction")
        assert t.findtext("t_to/to_account/institution_name") == "Example Bank"
        assert t.find("t_to/to_account/currency_code") is not None
        assert t.findtext("t_from/from_account/institution_name") == "Unknown"
        assert t.findtext("t_from/from_country") and t.findtext("t_to/to_country")   # never empty


# ───────────────────────────── public datasets ─────────────────────────────

class TestPublicDatasets:
    def test_amlworld_loader(self, tmp_path):
        from app.benchmark import read_amlworld

        path = tmp_path / "HI-Small_Trans.csv"
        path.write_text("Timestamp,From Bank,Account,To Bank,Account,Amount Received,Receiving Currency,Amount Paid,"
                        "Payment Currency,Payment Format,Is Laundering\n"
                        "2022/09/01 00:20,010,8000EBD30,010,8000EBD30,3697.34,US Dollar,3697.34,US Dollar,Reinvestment,0\n"
                        "2022/09/01 00:21,3208,8000F4580,1,8000F5340,0.01,US Dollar,0.01,US Dollar,Cheque,0\n"
                        "2022/09/01 00:22,1,8000F5AD0,1124,80020D8D0,1000.5,Euro,1000.5,Euro,Wire,1\n"
                        "2022/09/01 00:23,1,8000F5AD0,1124,80020D8D0,0.05,Bitcoin,0.05,Bitcoin,Bitcoin,1\n")
        rows = read_amlworld(str(path), warmup_fraction=0.25)
        assert len(rows) == 4 and rows[0].warmup and not rows[1].warmup
        assert rows[2].payload["sender_id"] == "1:8000F5AD0" and rows[2].payload["receiver_id"] == "1124:80020D8D0"
        assert rows[2].payload["currency"] == "EUR" and rows[2].payload["channel"] == "SWIFT" and rows[2].label == 1
        assert rows[3].payload["currency"] == "BTC" and rows[3].payload["vasp_name"] == "crypto"
        assert rows[0].payload["timestamp"].startswith("2022-09-01T00:20")

    def test_samld_loader(self, tmp_path):
        from app.benchmark import read_samld

        path = tmp_path / "SAML-D.csv"
        path.write_text("Time,Date,Sender_account,Receiver_account,Amount,Payment_currency,Received_currency,"
                        "Sender_bank_location,Receiver_bank_location,Payment_type,Is_laundering,Laundering_type\n"
                        "10:35:19,2022-10-07,8724731955,2769355426,1459.15,UK pounds,UK pounds,UK,UK,Cash Deposit,0,Normal_Cash_Deposits\n"
                        "10:35:20,2022-10-07,1491989064,8401255335,6019.64,UK pounds,Dirham,UK,UAE,Cross-border,1,Structuring\n")
        rows = read_samld(str(path), warmup_fraction=0.0)
        assert rows[1].payload["channel"] == "SWIFT" and rows[1].payload["receiver_country"] == "AE"
        assert rows[1].label == 1 and rows[1].fraud_type == "Structuring" and rows[0].fraud_type is None
        assert rows[0].payload["currency"] == "GBP" and rows[0].payload["channel"] == "CASH"
