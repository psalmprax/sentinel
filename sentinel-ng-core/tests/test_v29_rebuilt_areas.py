"""2.9: the former experimental areas, rebuilt on real data and running in production."""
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
UETR = "eb6305c9-1f7f-49de-aed0-16487c27b42d"


def _id(prefix):
    return f"{prefix}_{uuid.uuid4().hex[:10]}"


def _key(tenant=None, scopes="score,read,write"):
    params = {"name": _id("k"), "scopes": scopes}
    if tenant:
        params["tenant_id"] = tenant
    r = client.post("/v1/admin/api-keys/", params=params, headers=MASTER)
    assert r.status_code == 201, r.text
    return {"X-Sentinel-Key": r.json()["key"]}


def _now(minutes=0):
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat()


def test_rebuilt_areas_are_not_experimental():
    from app.experimental import EXPERIMENTAL_PREFIXES, is_experimental_path

    assert EXPERIMENTAL_PREFIXES == ()
    # the removed legacy endpoints are gone, not hidden
    paths = app.openapi()["paths"]
    assert not [p for p in paths if p.startswith(("/v1/admin/ml/", "/v1/admin/mobile", "/v1/admin/chaos",
                                                   "/v1/admin/ab", "/v1/admin/graph/ingest"))
                and not p.startswith("/v1/admin/ml/shadow-replay")]

    for path in ("/v1/mesh-query/X", "/v1/insider-score/S", "/v1/authorize", "/v1/cross-border/score",
                 "/v1/crypto/verify", "/v1/auth/session-check", "/v1/admin/merchant/verify"):
        assert not is_experimental_path(path)


# ─────────────────────────────── Cross-border ───────────────────────────────

class TestCrossBorder:
    def score(self, **wire):
        r = client.post("/v1/cross-border/score", json=wire, headers=MASTER)
        assert r.status_code == 200, r.text
        return r.json()

    def test_a_clean_round_wire_scores_nothing(self):
        # 2.8 gave every round-sum SWIFT payment 35 points: above the review threshold, for no reason.
        out = self.score(receiver_country="GB", wire_message_type="MT103", uetr=UETR)
        assert out["risk_score"] == 0 and out["flags"] == []

    def test_fatf_lists(self):
        assert self.score(receiver_country="KP")["flags"] == ["CALL_FOR_ACTION_JURISDICTION"]
        assert self.score(receiver_country="kp")["risk_score"] == 60
        assert self.score(receiver_country="VN")["flags"] == ["INCREASED_MONITORING_JURISDICTION"]
        # an inflow is judged by where it came from
        assert self.score(direction="inflow", sender_country="IR", receiver_country="GB")["risk_score"] == 60
        assert self.score(receiver_country="NG")["risk_score"] == 0     # delisted in October 2025

    def test_lists_follow_the_operator(self, monkeypatch):
        monkeypatch.setenv("FATF_INCREASED_MONITORING", "GB")
        assert self.score(receiver_country="GB")["flags"] == ["INCREASED_MONITORING_JURISDICTION"]

    def test_correspondent_exposure_watchlist_and_chain(self, monkeypatch):
        out = self.score(receiver_country="GB", intermediary_bics=["DEUTDEFF", "BKIDIRTH"])
        assert "CORRESPONDENT_IN_CALL_FOR_ACTION_JURISDICTION" in out["flags"]
        assert out["details"]["exposed_bics"] == ["BKIDIRTH"]
        monkeypatch.setenv("CORRESPONDENT_BIC_WATCHLIST", "CHASUS33")
        assert "CORRESPONDENT_BIC_ON_WATCHLIST" in self.score(correspondent_bic="chas us33")["flags"]
        chain = self.score(intermediary_bics=["DEUTDEFF", "BARCGB22", "CITIUS33"])
        assert "POTENTIAL_AML_LAYERING_PATTERN" in chain["flags"]

    def test_uetr_only_where_the_message_type_requires_it(self):
        assert self.score(wire_message_type="pacs.008.001.08")["flags"] == ["UETR_MISSING"]
        assert self.score(wire_message_type="MT103", uetr="not-a-uetr")["flags"] == ["UETR_MALFORMED"]
        assert self.score(wire_message_type="MT940")["flags"] == []

    def test_score_endpoint_applies_the_same_checks(self):
        body = {"transaction_id": _id("WIRE"), "sender_id": _id("S"), "receiver_id": _id("R"), "amount": 20000,
                "currency": "USD", "channel": "SWIFT", "receiver_country": "IR", "timestamp": _now(),
                "wire_message_type": "MT103", "uetr": UETR, "intermediary_bics": "DEUTDEFF, CITIUS33"}
        r = client.post("/v1/score", json=body, headers=MASTER)
        assert r.status_code == 200, r.text
        codes = {x["code"] for x in r.json()["reason_codes"]}
        assert "CALL_FOR_ACTION_JURISDICTION" in codes
        assert r.json()["recommended_action"] != "APPROVE"

    def test_bad_bics_are_rejected(self):
        body = {"transaction_id": _id("WIRE"), "sender_id": "S", "receiver_id": "R", "amount": 10, "channel": "SWIFT",
                "timestamp": _now(), "intermediary_bics": "NOT A BIC"}
        assert client.post("/v1/score", json=body, headers=MASTER).status_code == 422


# ─────────────────────────────── Merchant ───────────────────────────────

class TestMerchant:
    def pay(self, terminal, amount, tenure=2, mcc=None, currency="NGN"):
        body = {"transaction_id": _id("POS"), "sender_id": _id("CARD"), "receiver_id": "MERCH", "amount": amount,
                "currency": currency, "channel": "POS", "terminal_id": terminal, "terminal_tenure_days": tenure,
                "timestamp": _now()}
        if mcc:
            body["mcc"] = mcc
        r = client.post("/v1/score", json=body, headers=MASTER)
        assert r.status_code == 200, r.text
        return {x["code"] for x in r.json()["reason_codes"]}

    def test_bust_out_needs_a_new_terminal_and_a_reportable_hour(self):
        terminal = _id("T")
        assert "MERCHANT_BUST_OUT_PATTERN" not in self.pay(terminal, 2_000_000)
        assert "MERCHANT_BUST_OUT_PATTERN" in self.pay(terminal, 3_500_000)     # 5.5M in the hour >= NGN 5M
        old = _id("T")
        self.pay(old, 3_000_000, tenure=400)
        assert "MERCHANT_BUST_OUT_PATTERN" not in self.pay(old, 3_000_000, tenure=400)

    def test_a_grocery_basket_is_not_suspicious(self):
        # 2.8 flagged any MCC 5411 payment above "100000" whatever the currency.
        assert "MCC_TRANSACTION_VALUE_MISMATCH" not in self.pay(_id("T"), 150_000, tenure=900, mcc="5411")

    def test_high_risk_category_on_a_new_terminal(self):
        assert "HIGH_RISK_MCC_NEW_TERMINAL" in self.pay(_id("T"), 1000, tenure=3, mcc="7995")
        assert "HIGH_RISK_MCC_NEW_TERMINAL" not in self.pay(_id("T"), 1000, tenure=90, mcc="7995")

    def test_small_payment_scales_with_the_currency(self, monkeypatch):
        from app.amount_scale import is_small_payment, small_payment_threshold

        assert small_payment_threshold() == 2500            # NGN 5,000,000 / 2000
        assert is_small_payment(50, "NGN") and not is_small_payment(5000, "NGN")
        assert is_small_payment(3, "USD") is None           # no rate published: not comparable
        monkeypatch.setenv("CARD_TEST_MAX_AMOUNT", "10")
        assert not is_small_payment(50, "NGN")


# ─────────────────────────────── Login and risk-based authentication ───────────────────────────────

class TestAccess:
    def check(self, path="/v1/auth/session-check", **body):
        r = client.post(path, json=body, headers=MASTER)
        assert r.status_code == 200, r.text
        return r.json()

    def test_known_device_and_network_are_trusted(self):
        acct = _id("ACC")
        first = self.check(account_id=acct, event="login_success", device_id="D1", ip_address="102.89.10.20")
        assert first["history"]["first_access"] and first["recommended_action"] == "ALLOW"
        again = self.check(account_id=acct, device_id="D1", ip_address="102.89.10.77")   # same /24
        assert again["flags"] == [] and again["recommended_action"] == "ALLOW"

    def test_new_device_and_network_raise_risk(self):
        acct = _id("ACC")
        self.check(account_id=acct, event="login_success", device_id="D1", ip_address="102.89.10.20")
        out = self.check(account_id=acct, device_id="D9", ip_address="41.58.1.1")
        assert set(out["flags"]) == {"NEW_DEVICE_LOGIN", "NEW_NETWORK"} and out["risk_score"] == 35

    def test_failed_login_velocity(self):
        acct = _id("ACC")
        for _ in range(3):
            out = self.check(account_id=acct, event="login_failure", device_id="X")
        assert "FAILED_LOGIN_VELOCITY" in out["flags"]
        for _ in range(7):
            out = self.check(account_id=acct, event="login_failure", device_id="X")
        assert "CREDENTIAL_STUFFING_VELOCITY" in out["flags"] and out["recommended_action"] == "STEP_UP"

    def test_bad_ip_rejected(self):
        r = client.post("/v1/auth/session-check", json={"account_id": "A", "ip_address": "999.1.1.1"}, headers=MASTER)
        assert r.status_code == 422

    def test_remote_control_rules_out_otp_and_device_factors(self):
        acct, sid = _id("ACC"), _id("SID")
        self.check(account_id=acct, event="login_success", device_id="D1", ip_address="102.89.10.20")
        r = client.post("/v1/session/signals", headers=MASTER, json={
            "session_id": sid, "account_id": acct, "device_id": "D1", "platform": "android",
            "signals": {"remote_access": True, "on_call": True}})
        assert r.status_code in (200, 201, 202), r.text
        out = self.check("/v1/authorize", account_id=acct, action="add_beneficiary", session_id=sid, device_id="D1",
                         ip_address="102.89.10.20")
        assert {"REMOTE_ACCESS_TOOL", "ACTIVE_CALL_DURING_SESSION"} <= set(out["flags"])
        # Remote control: an OTP is read by the controller and the device itself is compromised, so only a
        # call-back to the registered number is safe.
        assert out["decision"] == "DENY" and "NO_SAFE_STEP_UP" in out["reasons"]
        assert out["step_up_methods"] == ["verified_callback"]
        # A call alone only rules out the SMS code
        sid2 = _id("SID")
        client.post("/v1/session/signals", headers=MASTER, json={
            "session_id": sid2, "account_id": acct, "device_id": "D1", "platform": "android",
            "signals": {"on_call": True}})
        out = self.check("/v1/authorize", account_id=acct, action="add_beneficiary", session_id=sid2, device_id="D1",
                         ip_address="102.89.10.20", phone=None)
        assert "ACTIVE_CALL_DURING_SESSION" in out["flags"] and out["decision"] == "ALLOW"   # 15 < 20

    def test_no_safe_method_means_deny_with_callback(self):
        from app.access_risk import safe_methods

        assert safe_methods(["RECENT_SIM_SWAP", "NEW_DEVICE_LOGIN"]) == ["verified_callback"]
        assert safe_methods([]) == ["passkey", "in_app_biometric", "otp_sms", "verified_callback"]

    def test_frozen_account_is_denied(self):
        from app.models import AccountProfile, AccountStatus

        acct = _id("ACC")
        with Session(engine) as s:
            s.add(AccountProfile(account_id=acct, status=AccountStatus.FROZEN))
            s.commit()
        out = self.check("/v1/authorize", account_id=acct, action="login")
        assert out["decision"] == "DENY" and "ACCOUNT_FROZEN" in out["reasons"]

    def test_sensitive_actions_have_lower_thresholds(self):
        acct = _id("ACC")
        self.check(account_id=acct, event="login_success", device_id="D1", ip_address="102.89.10.20")
        login = self.check("/v1/authorize", account_id=acct, action="login", device_id="D2")
        change = self.check("/v1/authorize", account_id=acct, action="change_phone", device_id="D2")
        assert login["decision"] == "ALLOW" and change["decision"] == "STEP_UP"

    def test_access_history_is_per_bank(self):
        a, b = _id("BA"), _id("BB")
        key_a, key_b = _key(a), _key(b)
        acct = _id("ACC")
        r = client.post("/v1/auth/session-check", headers=key_a,
                        json={"account_id": acct, "event": "login_success", "device_id": "D1"})
        assert r.status_code == 200
        r = client.post("/v1/auth/session-check", headers=key_b, json={"account_id": acct, "device_id": "D1"})
        assert r.json()["history"]["first_access"], "bank B saw bank A's login history"

    def test_decisions_are_listed_for_analysts_per_bank(self):
        a, b = _id("BA"), _id("BB")
        key_a, key_b = _key(a, scopes="score,read,write"), _key(b, scopes="score,read,write")
        acct = _id("ACC")
        client.post("/v1/auth/session-check", headers=key_a,
                    json={"account_id": acct, "event": "login_success", "device_id": "D1", "ip_address": "102.89.10.20"})
        out = client.post("/v1/authorize", headers=key_a,
                          json={"account_id": acct, "action": "change_phone", "device_id": "D9"}).json()
        assert out["decision"] == "STEP_UP"
        listed = client.get("/v1/access-events", headers=key_a, params={"account_id": acct}).json()["events"]
        assert [e["decision"] for e in listed] == ["STEP_UP", "ALLOW"]
        assert listed[0]["action"] == "change_phone" and "NEW_DEVICE_LOGIN" in listed[0]["flags"]
        assert client.get("/v1/access-events", headers=key_a, params={"decision": "step_up", "account_id": acct}
                          ).json()["events"][0]["id"] == listed[0]["id"]
        assert client.get("/v1/access-events", headers=key_b, params={"account_id": acct}).json()["events"] == []


# ─────────────────────────────── Insider risk ───────────────────────────────

class TestInsider:
    def admin(self, tenant):
        return _key(tenant, scopes="admin,score,read,write")

    def test_lookup_then_fraud_and_contact_change(self):
        from app.case_management import FraudCase

        tenant = _id("BK")
        key = self.admin(tenant)
        staff, peer = _id("STF"), _id("PEER")
        victims = [_id("V") for _ in range(3)]
        events = [{"staff_id": staff, "event_type": "customer_lookup", "account_id": v, "occurred_at": _now(-60 * 24 * 3)}
                  for v in victims[:2]]
        events.append({"staff_id": staff, "event_type": "contact_change", "account_id": victims[2],
                       "detail": "phone number", "occurred_at": _now(-60 * 24 * 2)})
        events.append({"staff_id": peer, "event_type": "customer_lookup", "account_id": _id("C"), "occurred_at": _now(-60)})
        r = client.post("/v1/staff-activity", json={"events": events}, headers=key)
        assert r.status_code == 200 and r.json()["accepted"] == 4
        with Session(engine) as s:
            for v in victims:
                s.add(FraudCase(case_id=_id("CASE"), title="ATO", tenant_id=tenant, related_account_id=v,
                                outcome="fraud_confirmed", created_at=_now(-60 * 24)))
            s.commit()
        out = client.get(f"/v1/insider-score/{staff}", headers=key).json()
        codes = {f["code"] for f in out["findings"]}
        assert {"TOUCHED_THEN_DEFRAUDED", "CHANGED_THEN_DEFRAUDED"} <= codes and out["status"] == "FLAGGED"
        changed = next(f for f in out["findings"] if f["code"] == "CHANGED_THEN_DEFRAUDED")
        assert changed["evidence"]["accounts"][0]["account_id"] == victims[2]
        assert client.get(f"/v1/insider-score/{peer}", headers=key).json()["status"] == "CLEAN"

    def test_findings_open_one_case(self):
        tenant = _id("BK")
        key = self.admin(tenant)
        staff = _id("STF")
        client.put(f"/v1/staff/{staff}/profile", json={"watchlisted": True}, headers=key)
        first = client.post(f"/v1/insider-score/{staff}/case", headers=key)
        assert first.status_code == 200 and first.json()["created"], first.text
        again = client.post(f"/v1/insider-score/{staff}/case", headers=key).json()
        assert again == {**first.json(), "created": False}
        case = client.get(f"/v1/cases/{first.json()['case_id']}", headers=key)
        assert case.status_code == 200 and "STAFF_WATCHLIST" in case.json()["description"]
        other = _key(_id("BK2"), scopes="admin,read,write")
        assert client.get(f"/v1/cases/{first.json()['case_id']}", headers=other).status_code == 404
        assert client.post(f"/v1/insider-score/{_id('CLEAN')}/case", headers=key).status_code == 409

    def test_leads_list_flagged_staff_highest_first(self):
        tenant = _id("BK")
        key = self.admin(tenant)
        quiet, watched, exporter = _id("Q"), _id("W"), _id("X")
        client.put(f"/v1/staff/{watched}/profile", json={"watchlisted": True}, headers=key)
        client.post("/v1/staff-activity", headers=key, json={"events": [
            {"staff_id": quiet, "event_type": "login", "occurred_at": _now(-60)},
            {"staff_id": exporter, "event_type": "export", "record_count": 9000, "occurred_at": _now(-30)}]})
        client.put(f"/v1/staff/{exporter}/profile", json={"watchlisted": True}, headers=key)
        out = client.get("/v1/insider-leads", headers=key).json()
        assert [lead["staff_id"] for lead in out["leads"]] == [exporter, watched]
        assert out["staff_with_activity"] == 3
        assert client.get("/v1/insider-leads", headers=self.admin(_id("OTHER"))).json()["leads"] == []
        assert client.get("/v1/insider-leads", headers=_key(tenant, scopes="read,write")).status_code == 403

    def test_self_dealing_exports_and_watchlist(self):
        tenant = _id("BK")
        key = self.admin(tenant)
        staff = _id("STF")
        own = _id("OWN")
        assert client.put(f"/v1/staff/{staff}/profile", json={"linked_accounts": [own], "watchlisted": True},
                          headers=key).status_code == 200
        client.post("/v1/staff-activity", headers=key, json={"events": [
            {"staff_id": staff, "event_type": "override", "account_id": own, "occurred_at": _now(-30)},
            {"staff_id": staff, "event_type": "export", "record_count": 12000, "occurred_at": _now(-20)}]})
        codes = {f["code"] for f in client.get(f"/v1/insider-score/{staff}", headers=key).json()["findings"]}
        assert {"SELF_DEALING", "BULK_EXPORT", "STAFF_WATCHLIST"} <= codes

    def test_staff_ids_are_per_bank_and_admin_only(self):
        a, b = _id("BA"), _id("BB")
        key_a, key_b = self.admin(a), self.admin(b)
        client.put("/v1/staff/S001/profile", json={"watchlisted": True}, headers=key_a)
        client.put("/v1/staff/S001/profile", json={"watchlisted": False}, headers=key_b)
        codes_a = {f["code"] for f in client.get("/v1/insider-score/S001", headers=key_a).json()["findings"]}
        codes_b = {f["code"] for f in client.get("/v1/insider-score/S001", headers=key_b).json()["findings"]}
        assert "STAFF_WATCHLIST" in codes_a and "STAFF_WATCHLIST" not in codes_b
        reader = _key(a, scopes="read")
        assert client.get("/v1/insider-score/S001", headers=reader).status_code == 403

    def test_bad_events_rejected(self):
        r = client.post("/v1/staff-activity", headers=MASTER,
                        json={"events": [{"staff_id": "S", "event_type": "teleport", "occurred_at": _now()}]})
        assert r.status_code == 422


# ─────────────────────────────── SAR, mesh, crypto, merchant route ───────────────────────────────

def test_sar_is_a_goaml_report_of_the_investigation():
    from app.models import InvestigationReport, Transaction

    txn_id = _id("SARTX")
    with Session(engine) as s:
        s.add(Transaction(transaction_id=txn_id, sender_id="S1", receiver_id="MULE1", amount=750000, currency="NGN",
                          channel="WEB", timestamp=_now()))
        s.commit()
        report = InvestigationReport(transaction_id=txn_id, narrative="Collected from 12 new payers",
                                     liability_assignment="RECEIVING_BANK", status="CONFIRMED_FRAUD")
        s.add(report)
        s.commit()
        rid = report.id
    r = client.post(f"/v1/admin/investigation/{rid}/sar", headers=MASTER)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["format"] == "goAML" and "<report>" in out["xml"] and txn_id in out["xml"]
    assert isinstance(out["missing"], list)
    assert client.post("/v1/admin/investigation/999999999/sar", headers=MASTER).status_code == 404


def test_sar_refused_in_production_without_goaml_settings(monkeypatch):
    monkeypatch.setenv("ENV", "production")
    monkeypatch.delenv("GOAML_LOOKUPS", raising=False)
    from app.sar_generator import SARNotConfigured, sar_for_investigation

    with Session(engine) as s, pytest.raises(SARNotConfigured):
        sar_for_investigation(s, 1)


def test_mesh_query_reads_shared_alerts():
    from app.multi_tenant import Bank, InterBankAlert

    acct = _id("MULE")
    assert client.get(f"/v1/mesh-query/{acct}", headers=MASTER).json()["status"] == "NO_FEDERATION_DATA"
    with Session(engine) as s:
        banks = [Bank(bank_code=_id("B"), bank_name=f"Bank {i}", api_key_hash="x") for i in range(2)]
        s.add_all(banks)
        s.commit()
        for bank, sev in zip(banks, ("HIGH", "CRITICAL")):
            s.add(InterBankAlert(alert_type="MULE_DETECTED", severity=sev, account_id=acct, account_bank_code="999",
                                 originating_bank_id=bank.id, description="mule"))
        s.commit()
    out = client.get(f"/v1/mesh-query/{acct}", headers=MASTER).json()
    assert out["status"] == "FEDERATION_OK" and out["peer_nodes_queried"] == 2 and out["threat_level"] == "CRITICAL"


def test_crypto_and_merchant_routes():
    out = client.post("/v1/crypto/verify", json={"asset": "XMR", "wallet_address": "4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx"},
                      headers=MASTER)
    assert out.status_code == 200 and out.json()["risk_score"] > 0
    r = client.post("/v1/admin/merchant/verify", params={"terminal_id": _id("T"), "tenure_days": 2, "mcc": "6051"},
                    headers=MASTER)
    assert r.status_code == 200 and "HIGH_RISK_MCC_NEW_TERMINAL" in r.json()["flags"]


# ─────────────────────────────── Degraded mode ───────────────────────────────

class TestDegraded:
    def teardown_method(self):
        from app import degraded_mode

        degraded_mode.stop_drills()

    def pay(self, amount):
        body = {"transaction_id": _id("DG"), "sender_id": _id("S"), "receiver_id": _id("R"), "amount": amount,
                "currency": "NGN", "channel": "WEB", "timestamp": _now()}
        r = client.post("/v1/score", json=body, headers=MASTER)
        assert r.status_code == 200, r.text
        return r.json()

    def test_redis_drill_holds_larger_payments_for_review(self):
        r = client.post("/v1/admin/degraded/drills", json={"dependency": "redis", "minutes": 5}, headers=MASTER)
        assert r.status_code == 200, r.text
        status = client.get("/v1/admin/degraded", headers=MASTER).json()
        assert "redis" in status["degraded"] and status["redis"]["drill_until"]
        big = self.pay(900_000)                       # >= NGN 500,000 (a tenth of the large threshold)
        codes = {x["code"] for x in big["reason_codes"]}
        assert "DEGRADED_SHARED_STATE" in codes and big["recommended_action"] != "APPROVE"
        small = self.pay(5_000)
        assert "DEGRADED_SHARED_STATE" not in {x["code"] for x in small["reason_codes"]}
        assert client.delete("/v1/admin/degraded/drills", headers=MASTER).json()["stopped"] == 1
        # Redis is really absent in this test setup: development only reports it
        assert "DEGRADED_SHARED_STATE" not in {x["code"] for x in self.pay(900_000)["reason_codes"]}

    def test_a_real_redis_failure_degrades_instead_of_failing(self, monkeypatch):
        from app import degraded_mode
        from app.redis_cache import cache

        monkeypatch.setenv("DEGRADED_POLICY", "enforce")
        monkeypatch.setattr(cache, "use_redis", False)
        monkeypatch.setattr(degraded_mode, "_reconnect_in_background", lambda: None)
        degraded_mode.invalidate()
        out = self.pay(900_000)
        assert "DEGRADED_SHARED_STATE" in {x["code"] for x in out["reason_codes"]}
        degraded_mode.invalidate()

    def test_drills_are_platform_only_and_guarded(self, monkeypatch):
        bank = _key(_id("BK"), scopes="admin,read,write")
        r = client.post("/v1/admin/degraded/drills", json={"dependency": "redis"}, headers=bank)
        assert r.status_code == 403
        assert client.post("/v1/admin/degraded/drills", json={"dependency": "disk"}, headers=MASTER).status_code == 422
        monkeypatch.setenv("ENV", "production")
        from app import degraded_mode

        with pytest.raises(PermissionError):
            degraded_mode.start_drill("redis", 5)

    def test_backtests_ignore_degraded_mode(self):
        from app.decisioning import decision_engine
        from app.models import Transaction
        from app.rules_engine import defaults

        client.post("/v1/admin/degraded/drills", json={"dependency": "redis", "minutes": 5}, headers=MASTER)
        txn = Transaction(transaction_id=_id("BT"), sender_id=_id("S"), receiver_id=_id("R"), amount=900_000,
                          currency="NGN", channel="WEB", timestamp=_now())
        with Session(engine) as s:
            d = decision_engine.decide(s, txn, defaults(), None, evaluate_policy=False)
        assert "DEGRADED_SHARED_STATE" not in d.flags


def test_edge_rescore_is_marked():
    body = {"transaction_id": _id("EDGE"), "sender_id": _id("S"), "receiver_id": _id("R"), "amount": 1000,
            "channel": "WEB", "timestamp": _now()}
    r = client.post("/v1/score", json=body, headers={**MASTER, "X-Sentinel-Edge-Rescore": "true"})
    assert r.status_code == 200
    assert "DECIDED_AT_EDGE_FIRST" in {x["code"] for x in r.json()["reason_codes"]}


def test_graph_analytics_are_per_bank():
    a, b = _id("BA"), _id("BB")
    key_a, key_b = _key(a), _key(b)
    hub = _id("HUB")
    for i in range(6):     # six payers into one account at bank A: fan-in
        r = client.post("/v1/score", headers=key_a, json={
            "transaction_id": _id("G"), "sender_id": _id("P"), "receiver_id": hub, "amount": 50_000,
            "channel": "WEB", "timestamp": _now()})
        assert r.status_code == 200
    seen_a = client.get(f"/v1/admin/graph/account/{hub}", headers=key_a).json()
    seen_b = client.get(f"/v1/admin/graph/account/{hub}", headers=key_b).json()
    assert seen_a["source"]["edges"] >= 6
    assert seen_b["source"]["edges"] < seen_a["source"]["edges"] or seen_b["source"]["edges"] == 0
    assert hub not in str(client.get("/v1/admin/graph/analyze", headers=key_b).json()), "bank B saw bank A's graph"


def test_dormant_account_moving_money_again():
    from app.models import Transaction

    acct = _id("DORM")
    old = (datetime.now(timezone.utc) - timedelta(days=400)).isoformat()
    with Session(engine) as s:
        s.add(Transaction(transaction_id=_id("OLD"), sender_id=acct, receiver_id=_id("R"), amount=100, channel="WEB",
                          timestamp=old, scored_at=old))
        s.commit()
    body = {"transaction_id": _id("WAKE"), "sender_id": _id("P"), "receiver_id": acct, "amount": 250_000,
            "channel": "WEB", "direction": "inflow", "timestamp": _now()}
    reasons = client.post("/v1/score", json=body, headers=MASTER).json()["reason_codes"]
    dormant = [r for r in reasons if r["code"] == "DORMANT_ACCOUNT"]
    assert dormant and "400 days" in dormant[0]["description"]
    active = _id("ACT")
    client.post("/v1/score", headers=MASTER, json={**body, "transaction_id": _id("A1"), "receiver_id": active})
    again = client.post("/v1/score", headers=MASTER, json={**body, "transaction_id": _id("A2"), "receiver_id": active})
    assert "DORMANT_ACCOUNT" not in {r["code"] for r in again.json()["reason_codes"]}


def test_private_ca_reaches_every_redis_client():
    from app.tls_env import redis_url_with_ca

    url = redis_url_with_ca("rediss://:pw@redis-service:6379/0", "/etc/sentinel/tls/redis-ca.crt")
    assert url == "rediss://:pw@redis-service:6379/0?ssl_ca_certs=%2Fetc%2Fsentinel%2Ftls%2Fredis-ca.crt"
    assert redis_url_with_ca("redis://localhost:6379/0", "/ca.crt") == "redis://localhost:6379/0"
    kept = redis_url_with_ca("rediss://h:6379/0?ssl_ca_certs=/own.crt", "/ca.crt")
    assert "own.crt" in kept and "ca.crt&" not in kept
    import redis

    assert redis.connection.parse_url(url)["ssl_ca_certs"] == "/etc/sentinel/tls/redis-ca.crt"


def test_retention_covers_login_history_and_staff_activity():
    from app.access_risk import AccessEvent
    from app.compliance import run_retention
    from app.insider_risk import StaffEvent

    old = (datetime.now(timezone.utc) - timedelta(days=800)).isoformat()
    with Session(engine) as s:
        s.add(AccessEvent(account_id=_id("A"), event="login_success", created_at=old))
        s.add(StaffEvent(staff_id=_id("S"), event_type="customer_lookup", occurred_at=old))
        s.add(AccessEvent(account_id=_id("A"), event="login_success"))
        s.commit()
        dry = run_retention(s, dry_run=True)
        assert dry["access_events"] >= 1 and dry["staff_events"] >= 1
        run_retention(s, dry_run=False)
        assert run_retention(s, dry_run=True)["access_events"] == 0


def test_investigations_use_the_accounts_neighbourhood_only():
    from app.graph_store import account_graph, graph_store
    persist_edge = graph_store.persist_edge

    hub, far = _id("HUB"), _id("FAR")
    payers = [_id("P") for _ in range(5)]
    for p in payers:
        persist_edge(sender=p, receiver=hub, amount=1000, timestamp=_now(), transaction_id=_id("E"), channel="WEB")
    persist_edge(sender=far, receiver=_id("ELSEWHERE"), amount=5, timestamp=_now(), transaction_id=_id("E"), channel="WEB")
    with Session(engine) as s:
        graph = account_graph(s, hub)
    nodes = {n for e in graph.edges for n in (e.sender, e.receiver)}
    assert hub in nodes and far not in nodes
    assert graph.get_account_risk_from_graph(hub) is not None


def test_worker_investigates_in_the_banks_context():
    import asyncio
    import json as _json

    from app import worker
    from app.models import Transaction
    from app.tenancy import current_tenant

    bank = _id("BK")
    txn = _id("WTX")
    with Session(engine) as s:
        s.add(Transaction(transaction_id=txn, sender_id="S", receiver_id="R", amount=10, channel="WEB",
                          timestamp=_now(), tenant_id=bank))
        s.commit()
    seen = {}

    async def fake_handler(msg):
        seen["tenant"] = current_tenant()

    class Msg:
        data = _json.dumps({"payload": {"transaction_id": txn}}).encode()

    original = worker._handle_risk_alert
    worker._handle_risk_alert = fake_handler
    try:
        asyncio.run(worker.process_risk_alert(Msg()))
    finally:
        worker._handle_risk_alert = original
    assert seen["tenant"] == bank and current_tenant() is None


def test_same_account_number_at_two_banks_stays_two_customers():
    a, b = _id("BA"), _id("BB")
    key_a, key_b = _key(a, scopes="score,read,write,admin"), _key(b, scopes="score,read,write,admin")
    nuban = "0123456789"
    assert client.post(f"/v1/account/{nuban}/freeze", headers=key_a).status_code == 200
    pay = {"sender_id": nuban, "receiver_id": _id("R"), "amount": 1000, "channel": "WEB", "timestamp": _now()}
    at_a = client.post("/v1/score", headers=key_a, json={**pay, "transaction_id": _id("A")}).json()
    at_b = client.post("/v1/score", headers=key_b, json={**pay, "transaction_id": _id("B")}).json()
    assert at_a["recommended_action"] != "APPROVE"
    assert at_b["recommended_action"] == "APPROVE", "bank A's freeze reached bank B's customer"
    client.post(f"/v1/account/{nuban}/unfreeze", headers=key_a)


def test_recorded_vendor_verdicts_count_client_signals_do_not():
    from app import media_verification

    acct = _id("ACC")
    pay = {"sender_id": acct, "receiver_id": _id("R"), "amount": 2000, "channel": "MOBILE", "timestamp": _now()}
    clean = client.post("/v1/score", headers=MASTER, json={**pay, "transaction_id": _id("M")}).json()
    assert not {"LIVENESS_FAILED", "DEEPFAKE_MEDIA_DETECTED"} & {r["code"] for r in clean["reason_codes"]}
    with Session(engine) as s:
        media_verification.record(s, "liveness", False, account_id=acct, provider="test")
        media_verification.record(s, "voice_deepfake", False, account_id=acct, provider="resemble", risk=93.0)
    after = client.post("/v1/score", headers=MASTER, json={**pay, "transaction_id": _id("M")}).json()
    codes = {r["code"] for r in after["reason_codes"]}
    assert {"LIVENESS_FAILED", "DEEPFAKE_MEDIA_DETECTED"} <= codes and after["recommended_action"] != "APPROVE"
    other_bank = _key(_id("BK"))
    elsewhere = client.post("/v1/score", headers=other_bank, json={**pay, "transaction_id": _id("M")}).json()
    assert not {"LIVENESS_FAILED", "DEEPFAKE_MEDIA_DETECTED"} & {r["code"] for r in elsewhere["reason_codes"]}


def test_fatf_lists_update_without_a_release():
    from app import high_risk_jurisdictions as hrj

    try:
        r = client.put("/v1/admin/jurisdictions/fatf", headers=MASTER, json={
            "call_for_action": ["KP", "IR", "MM"], "increased_monitoring": ["GB"], "as_of": "2027-02-20"})
        assert r.status_code == 200 and r.json()["source"] == "database"
        assert client.post("/v1/cross-border/score", json={"receiver_country": "GB"},
                           headers=MASTER).json()["flags"] == ["INCREASED_MONITORING_JURISDICTION"]
        assert client.put("/v1/admin/jurisdictions/fatf", headers=MASTER, json={
            "call_for_action": ["XX1"], "increased_monitoring": [], "as_of": "2027-02-20"}).status_code == 422
        bank = _key(_id("BK"), scopes="admin,read,write")
        assert client.put("/v1/admin/jurisdictions/fatf", headers=bank, json={
            "call_for_action": [], "increased_monitoring": [], "as_of": "2027-02-20"}).status_code == 403
        platform_writer = _key(None, scopes="read,write")
        assert client.put("/v1/admin/jurisdictions/fatf", headers=platform_writer, json={
            "call_for_action": [], "increased_monitoring": [], "as_of": "2027-02-20"}).status_code == 403
    finally:
        from sqlmodel import delete

        from app.models import SystemRule
        with Session(engine) as s:
            s.exec(delete(SystemRule).where(SystemRule.rule_key.startswith("fatf_")))
            s.commit()
        hrj.invalidate()
    st = client.get("/v1/admin/jurisdictions/fatf", headers=MASTER).json()
    assert st["source"] == "built-in" and st["as_of"] == "2026-10-30"


def test_secrets_load_from_files_and_rotated_hash_keys_still_match(tmp_path, monkeypatch):
    import pytest as _pytest

    from app import secret_files
    from app.onboarding_intel import pseudonym, pseudonyms

    secret = tmp_path / "key"
    secret.write_text("from-vault\n")
    env = {"ONBOARDING_HASH_KEY_FILE": str(secret), "NATS_CA_FILE": "/etc/ca.pem"}
    assert secret_files.apply(env) == ["ONBOARDING_HASH_KEY"] and env["ONBOARDING_HASH_KEY"] == "from-vault"
    with _pytest.raises(secret_files.SecretFileError):
        secret_files.apply({"SMTP_PASSWORD_FILE": str(secret), "SMTP_PASSWORD": "direct"})
    with _pytest.raises(secret_files.SecretFileError):
        secret_files.apply({"SMTP_PASSWORD_FILE": str(tmp_path / "missing")})
    assert secret_files.apply({"PIP_CONFIG_FILE": "/nope"}) == []

    monkeypatch.setenv("ONBOARDING_HASH_KEY", "old-key")
    old = pseudonym("NG_BVN", "22222222222")
    monkeypatch.setenv("ONBOARDING_HASH_KEY", "new-key")
    monkeypatch.setenv("ONBOARDING_HASH_KEY_PREVIOUS", "old-key")
    hashes = pseudonyms("NG_BVN", "22222222222")
    assert hashes[0] == pseudonym("NG_BVN", "22222222222") != old and old in hashes

    from app.entity_resolution import EntityResolutionService
    monkeypatch.setenv("ENTITY_LINK_PEPPER", "old-pepper")
    old_link = EntityResolutionService._normalize("PHONE", "+2348030000001")
    monkeypatch.setenv("ENTITY_LINK_PEPPER", "new-pepper")
    monkeypatch.setenv("ENTITY_LINK_PEPPER_PREVIOUS", "old-pepper")
    cands = EntityResolutionService._candidates("PHONE", "+2348030000001")
    assert cands[0] != old_link and old_link in cands


def test_metrics_expose_what_the_alert_rules_watch():
    import re as _re
    from pathlib import Path

    client.post("/v1/score", json={"transaction_id": _id("MT"), "account_id": _id("ACC"), "amount": 1000.0,
                                   "currency": "NGN", "receiver_id": _id("R")}, headers=MASTER)
    body = client.get("/metrics").text
    for name in ("sentinel_dependency_up", "sentinel_degraded_drill_active", "sentinel_outbox_backlog",
                 "sentinel_fatf_lists_age_days", "sentinel_decisions_total"):
        assert name in body, name
    # Every sentinel_* metric an alert rule uses is one that is exported (core or edge).
    root = Path(__file__).resolve().parents[2]
    rules = (root / "infra/prometheus/alerts.yml").read_text()
    edge = (root / "sentinel-ng-go/metrics.go").read_text()
    for metric in set(_re.findall(r"(?<![\"a-z_])sentinel_[a-z_]+(?![\"a-z_])", rules)):
        assert metric in body or metric in edge, f"alert rule uses {metric}, which nothing exports"


def test_every_secret_the_helm_chart_passes_can_come_from_a_file():
    import re as _re
    from pathlib import Path

    from app.secret_files import SECRET_SETTINGS

    root = Path(__file__).resolve().parents[2]
    helpers = (root / "infra/helm/sentinel-ng/templates/_helpers.tpl").read_text()
    core = set(_re.findall(r'list "([A-Z_]+)" "[a-z-]+"', helpers.split('define "sentinel.coreSecretEnv"')[1]))
    assert core and core <= SECRET_SETTINGS, core - SECRET_SETTINGS
    edge_tpl = (root / "infra/helm/sentinel-ng/templates/edge.yaml").read_text()
    edge = set(_re.findall(r'list "([A-Z_]+)" "[a-z-]+"', edge_tpl))
    go = set(_re.findall(r'"([A-Z_]+)"', (root / "sentinel-ng-go/secretfiles.go").read_text().split("var secretSettings")[1]
                                                                                .split("}")[0]))
    assert edge and edge <= go, edge - go
