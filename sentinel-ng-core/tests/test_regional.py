"""Regional research pass: India (UPI), Brazil (Pix, MED 2.0), Kenya (M-Pesa), and coached scams.

Fake 'sent by mistake' refunds, lookalike paybills, payees posing as institutions, payments pushed
to the limit, coaching cues in the session, the night limit, MED-style fund tracing with
time-limited holds, and the new country packs."""
import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session

from app.database import engine
from app.main import app

client = TestClient(app)
MASTER = {"X-Sentinel-Key": os.environ["SENTINEL_API_KEY"]}


def uid(prefix="X"):
    return f"{prefix}_{uuid.uuid4().hex[:10]}"


def score(**overrides):
    body = {"transaction_id": uid("TXN"), "sender_id": uid("CUST"), "receiver_id": uid("PAYEE"),
            "amount": 15_000.0, "channel": "MOBILE", "location": "Nairobi", "timestamp": "2026-01-01T10:00:00Z"}
    body.update(overrides)
    r = client.post("/v1/score", json=body, headers=MASTER)
    assert r.status_code == 200, r.text
    return r.json()


def codes(result):
    return {r["code"] for r in result["reason_codes"]}


class TestPaymentLevelSignals:
    def test_refund_with_nothing_received(self):
        victim, scammer = uid("CUST"), uid("SCAMMER")
        fake = score(sender_id=victim, receiver_id=scammer, amount=12_000.0, description="nimetuma kimakosa rudisha pesa")
        assert "REFUND_WITHOUT_RECEIPT" in codes(fake)
        assert any(t["code"] in ("FAKE_ALERT", "ACCIDENTAL_PAYMENT") for t in fake["typologies"])
        # A real mistaken payment, sent back to whoever sent it: no flag
        friend = uid("FRIEND")
        score(sender_id=friend, receiver_id=victim, amount=8_000.0)
        assert "REFUND_WITHOUT_RECEIPT" not in codes(score(sender_id=victim, receiver_id=friend, amount=8_000.0,
                                                           description="refund"))

    def test_lookalike_account_number(self):
        sender = uid("CUST")
        for _ in range(2):
            score(sender_id=sender, receiver_id="888880", amount=3_000.0)
        result = score(sender_id=sender, receiver_id="888886", amount=3_000.0)
        assert "PAYEE_ACCOUNT_LOOKALIKE" in codes(result)
        assert "PAYEE_ACCOUNT_LOOKALIKE" not in codes(score(sender_id=sender, receiver_id="123456", amount=3_000.0))

    def test_payee_posing_as_an_institution(self):
        strong = score(receiver_name="SBI KYC Support", payee_account_type="personal")
        assert {r["points"] for r in strong["reason_codes"] if r["code"] == "IMPERSONATING_PAYEE_NAME"} == {25}
        weak = score(receiver_name="Barclays Bank PLC")
        assert {r["points"] for r in weak["reason_codes"] if r["code"] == "IMPERSONATING_PAYEE_NAME"} == {10}
        assert "IMPERSONATING_PAYEE_NAME" not in codes(score(receiver_name="Adaeze Okafor"))
        assert "IMPERSONATING_PAYEE_NAME" not in codes(score(receiver_name="Bankole Adeyemi"))  # word, not substring

    def test_payment_at_the_limit(self):
        from app.rules_engine import rules_provider

        with Session(engine) as s:
            limit = float(rules_provider.get(s)["instant_limit_individual"])
        assert "AT_LIMIT_PAYMENT" in codes(score(amount=limit * 0.98))
        assert "AT_LIMIT_PAYMENT" not in codes(score(amount=limit * 0.5))

    def test_digital_arrest_wording(self):
        from app.typologies import narration_signals

        assert "AUTHORITY" in {f for f, _ in narration_signals("parcel seized money laundering case fee")}


class TestCoachedSession:
    def _signals(self, sid, account, **sig):
        r = client.post("/v1/session/signals", headers=MASTER,
                        json={"session_id": sid, "account_id": account, "platform": "android", "signals": sig})
        assert r.status_code == 202, r.text

    def test_coaching_cues(self):
        victim = uid("CUST")
        for _ in range(4):
            score(sender_id=victim, receiver_id="RENT_CO", amount=15_000.0)
        sid = "sess-" + uuid.uuid4().hex
        self._signals(sid, victim, on_call=True, call_duration_seconds=1200, payee_added_this_session=True,
                      longest_pause_ms=40_000, beneficiary_typing={"keystrokes": 10, "mean_interval_ms": 1400,
                                                                   "std_interval_ms": 300})
        result = score(sender_id=victim, receiver_id=uid("NEW"), amount=18_000.0, session_id=sid)
        assert {"DICTATED_PAYEE_DETAILS", "HESITATION_ON_PAYMENT", "PAYEE_ADDED_IN_SESSION",
                "ACTIVE_CALL_DURING_PAYMENT", "SCAM_COACHING_PATTERN"} <= codes(result)
        assert result["recommended_action"] != "APPROVE"

    def test_quick_typing_is_not_dictation(self):
        victim = uid("CUST")
        sid = "sess-" + uuid.uuid4().hex
        self._signals(sid, victim, beneficiary_typing={"keystrokes": 10, "mean_interval_ms": 180, "std_interval_ms": 40})
        assert "DICTATED_PAYEE_DETAILS" not in codes(score(sender_id=victim, session_id=sid))


class TestNightLimit:
    def _block(self, local_hour, sent, amount, monkeypatch):
        from zoneinfo import ZoneInfo

        from app import jurisdictions, payment_controls

        when = datetime(2026, 3, 10, local_hour, 30, tzinfo=ZoneInfo("America/Sao_Paulo"))
        monkeypatch.setattr(payment_controls, "_now", lambda: when.astimezone(timezone.utc))
        previous = jurisdictions.get_jurisdiction()
        jurisdictions.use_pack(jurisdictions.load_pack("br"))
        try:
            txn = type("T", (), {"amount": amount})()
            return payment_controls._night_limit_block(
                txn, {"night_limit_amount": 1_000, "night_start_hour": 20, "night_end_hour": 6}, "outflow",
                lambda since: sent)
        finally:
            jurisdictions.use_pack(previous)

    def test_night_window_in_local_time(self, monkeypatch):
        assert self._block(23, 800, 300, monkeypatch)["code"] == "NIGHT_LIMIT_EXCEEDED"
        assert self._block(2, 0, 1_500, monkeypatch)["code"] == "NIGHT_LIMIT_EXCEEDED"
        assert self._block(23, 0, 900, monkeypatch) is None
        assert self._block(14, 0, 5_000, monkeypatch) is None

    def test_off_by_default(self):
        from app.payment_controls import _night_limit_block

        assert _night_limit_block(type("T", (), {"amount": 1e9})(), {}, "outflow", lambda s: 0) is None


class TestFundTracing:
    def _edge(self, sender, receiver, amount, minutes, txn_id):
        from app.graph_store import graph_store

        ts = (datetime.now(timezone.utc) - timedelta(hours=24) + timedelta(minutes=minutes)).isoformat()
        assert graph_store.persist_edge(sender, receiver, amount, ts, txn_id, "PIX")

    def test_splits_followed_in_time_order(self):
        from app.funds_tracer import funds_tracer

        p = uid("T")
        self._edge(f"{p}VICTIM", f"{p}MULE", 1_000_000, 0, f"{p}ORIGIN")
        self._edge(f"{p}MULE", f"{p}EARLIER", 500_000, -30, f"{p}BEFORE")   # before the money arrived
        for i, name in enumerate("ABCDE"):
            self._edge(f"{p}MULE", f"{p}{name}", 200_000, 10 + i, f"{p}SPLIT{name}")
        self._edge(f"{p}A", f"{p}CASHOUT", 190_000, 30, f"{p}A_OUT")
        trace = funds_tracer.trace(f"{p}ORIGIN", max_hops=5)
        accounts = {a["account"]: a for a in trace["accounts"]}
        assert f"{p}EARLIER" not in accounts
        assert all(f"{p}{n}" in accounts for n in "ABCDE") and f"{p}CASHOUT" in accounts
        assert accounts[f"{p}MULE"]["forwarded"] == 1_000_000 and accounts[f"{p}A"]["retained"] == 10_000
        assert accounts[f"{p}CASHOUT"]["hop"] == 3 and accounts[f"{p}CASHOUT"]["traced_in"] == 190_000
        assert trace["recoverable_total"] == 1_000_000  # every unit is somewhere downstream

    def test_holds_block_the_amount_and_send_outflows_to_review(self):
        p = uid("H")
        self._edge(f"{p}VICTIM", f"{p}MULE", 300_000, 0, f"{p}ORIGIN")
        self._edge(f"{p}MULE", f"{p}NEXT", 250_000, 5, f"{p}HOP")
        r = client.post("/v1/admin/trace-funds", params={"transaction_id": f"{p}ORIGIN", "max_hops": 5,
                                                         "hold_amounts": True, "hold_days": 11,
                                                         "case_reference": "MED-1"}, headers=MASTER)
        assert r.status_code == 200, r.text
        holds = {h["account_id"]: h for h in r.json()["recovery_holds"]}
        assert holds[f"{p}NEXT"]["amount"] == 250_000 and holds[f"{p}MULE"]["amount"] == 50_000
        result = score(sender_id=f"{p}NEXT", amount=5_000.0)
        assert "RECOVERY_HOLD_ACTIVE" in codes(result) and result["recommended_action"] != "APPROVE"
        hold_id = holds[f"{p}NEXT"]["id"]
        closed = client.post(f"/v1/admin/recovery-holds/{hold_id}/close", params={"outcome": "RETURNED"},
                             headers=MASTER)
        assert closed.status_code == 200 and closed.json()["status"] == "RETURNED"
        assert client.post(f"/v1/admin/recovery-holds/{hold_id}/close", params={"outcome": "RETURNED"},
                           headers=MASTER).status_code == 409
        assert "RECOVERY_HOLD_ACTIVE" not in codes(score(sender_id=f"{p}NEXT", amount=5_000.0))


class TestRegionalPacks:
    @pytest.mark.parametrize("code,currency,zone,scheme", [("in", "INR", "Asia/Kolkata", "UPI"),
                                                           ("br", "BRL", "America/Sao_Paulo", "Pix"),
                                                           ("ke", "KES", "Africa/Nairobi", "M-Pesa"),
                                                           ("gh", "GHS", "Africa/Accra", "GhIPSS Instant Pay (GIP)"),
                                                           ("za", "ZAR", "Africa/Johannesburg", "PayShap"),
                                                           ("uemoa", "XOF", "Africa/Abidjan", "PI-SPI")])
    def test_packs(self, code, currency, zone, scheme):
        from app.jurisdictions import load_pack

        p = load_pack(code)
        assert p.default_currency == currency and p.timezone == zone and scheme in p.payment_schemes
        assert p.rule_defaults["cbn_ip_controls_enabled"] is False
        if code == "br":
            assert p.rule_defaults["night_limit_amount"] == 1_000

    def test_str_worksheet_format(self):
        r = client.get("/v1/admin/regulatory/export", params={"format": "str_worksheet"}, headers=MASTER)
        assert r.status_code == 200 and r.text.startswith("case_reference,transaction_id")
