"""Tests for 2.4: session intelligence, customer warnings, consortium, outcome-trained models,
provider adapters and compliance controls."""
import json
import os
import uuid

import pytest
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)
MASTER = {"X-Sentinel-Key": os.environ["SENTINEL_API_KEY"]}


def txn(**overrides):
    body = {
        "transaction_id": f"TXN_{uuid.uuid4().hex[:10]}",
        "sender_id": "CUST_A", "receiver_id": "SHOP_1", "amount": 20_000.0,
        "currency": "NGN", "channel": "MOBILE", "location": "Lagos",
        "timestamp": "2026-01-01T10:00:00Z",
    }
    body.update(overrides)
    return body


def score(headers=MASTER, **overrides):
    r = client.post("/v1/score", json=txn(**overrides), headers=headers)
    assert r.status_code == 200, r.text
    return r.json()


def codes(result):
    return {r["code"] for r in result["reason_codes"]}


def signals(session_id, account, **sig):
    r = client.post("/v1/session/signals", headers=MASTER, json={
        "session_id": session_id, "account_id": account, "platform": "android", "signals": sig})
    assert r.status_code == 202, r.text
    return r.json()


def history(sender, n=4, receiver="RENT_CO", **kw):
    for i in range(n):
        score(sender_id=sender, receiver_id=receiver, amount=15_000 + i * 100, **kw)


# ───────────────────────── Session intelligence ─────────────────────────

class TestSessionIntelligence:
    def test_coached_scam_raises_signals_and_stop_warning(self):
        history("VICTIM_S")
        sid = "sess-" + uuid.uuid4().hex
        signals(sid, "VICTIM_S", on_call=True, call_duration_seconds=840,
                pasted_fields=["beneficiary_account"], focus_changes=4, hidden_ms=95_000)
        r = score(sender_id="VICTIM_S", receiver_id="NEW_PAYEE", amount=18_000, session_id=sid)
        assert {"ACTIVE_CALL_DURING_PAYMENT", "PASTED_PAYMENT_DETAILS", "SWITCHING_AWAY_DURING_PAYMENT",
                "SCAM_COACHING_PATTERN", "FIRST_TIME_BENEFICIARY"} <= codes(r)
        call = next(rc for rc in r["reason_codes"] if rc["code"] == "ACTIVE_CALL_DURING_PAYMENT")
        assert "14 min" in call["description"]
        assert r["customer_warning"]["code"] == "SAFE_ACCOUNT_CALL"
        assert r["customer_warning"]["severity"] == "stop"

    def test_remote_access_takes_priority(self):
        sid = "sess-" + uuid.uuid4().hex
        signals(sid, "CUST_RA", remote_access=True, remote_access_apps=["AnyDesk"])
        r = score(sender_id="CUST_RA", session_id=sid)
        reason = next(rc for rc in r["reason_codes"] if rc["code"] == "REMOTE_ACCESS_TOOL")
        assert "AnyDesk" in reason["description"] and reason["points"] == 35
        assert r["customer_warning"]["code"] == "REMOTE_ACCESS"

    def test_signals_for_another_account_are_ignored(self):
        sid = "sess-" + uuid.uuid4().hex
        signals(sid, "SOMEONE_ELSE", remote_access=True)
        r = score(sender_id="CUST_B", session_id=sid)
        assert "REMOTE_ACCESS_TOOL" not in codes(r)
        assert r["customer_warning"] is None

    def test_quiet_session_has_no_warning(self, monkeypatch):
        monkeypatch.setenv("SENTINEL_EXPERIMENTAL", "false")  # no simulated priors (e.g. regional tables)
        sid = "sess-" + uuid.uuid4().hex
        signals(sid, "CUST_Q", on_call=False, typing={"keystrokes": 22, "mean_interval_ms": 180, "std_interval_ms": 60})
        r = score(sender_id="CUST_Q", session_id=sid)
        assert r["customer_warning"] is None and r["risk_score"] == 0

    def test_new_device(self):
        history("DEV_USER", device_fingerprint="PHONE-1")
        r = score(sender_id="DEV_USER", receiver_id="RENT_CO", device_fingerprint="PHONE-2")
        assert "NEW_DEVICE_FOR_CUSTOMER" in codes(r)

    def test_rules_switch_signals_and_warnings_off(self):
        client.put("/v1/admin/rules/session_signals_enabled", params={"new_value": "false"}, headers=MASTER)
        sid = "sess-" + uuid.uuid4().hex
        signals(sid, "CUST_OFF", remote_access=True)
        assert "REMOTE_ACCESS_TOOL" not in codes(score(sender_id="CUST_OFF", session_id=sid))
        client.put("/v1/admin/rules/customer_warnings_enabled", params={"new_value": "false"}, headers=MASTER)
        r = score(sender_id="CUST_OFF2", description="urgent transfer now")
        assert "SOCIAL_ENGINEERING_MARKER" in codes(r) and r["customer_warning"] is None

    def test_warning_response_recorded_once(self):
        r = score(description="urgent please send now")
        assert r["customer_warning"]["code"] == "URGENT_REQUEST"
        body = {"transaction_id": r["transaction_id"], "response": "cancelled"}
        assert client.post("/v1/session/warning-response", json=body, headers=MASTER).status_code == 200
        assert client.post("/v1/session/warning-response", json=body, headers=MASTER).status_code == 409
        plain = score()
        assert client.post("/v1/session/warning-response", headers=MASTER,
                           json={"transaction_id": plain["transaction_id"], "response": "cancelled"}).status_code == 409

    def test_signal_validation(self):
        bad = client.post("/v1/session/signals", headers=MASTER, json={
            "session_id": "short", "account_id": "A", "platform": "web", "signals": {}})
        assert bad.status_code == 422
        bad = client.post("/v1/session/signals", headers=MASTER, json={
            "session_id": "x" * 20, "account_id": "A", "platform": "symbian", "signals": {}})
        assert bad.status_code == 422


# ───────────────────────── Consortium ─────────────────────────

@pytest.fixture
def consortium_env(monkeypatch):
    from app.consortium import consortium
    monkeypatch.setenv("CONSORTIUM_MEMBER_ID", "044")
    monkeypatch.setenv("CONSORTIUM_KEY", "shared-hash-key")
    monkeypatch.setenv("CONSORTIUM_SIGNING_SECRET", "our-secret")
    monkeypatch.setenv("CONSORTIUM_PEERS", json.dumps([{"id": "058", "url": "https://peer.example/v1/consortium/feed",
                                                       "secret": "peer-secret"}]))
    consortium.invalidate()
    return consortium


class TestConsortium:
    def test_indicator_is_keyed_and_normalised(self, consortium_env):
        a = consortium_env.indicator("account", " acc123 ")
        assert a == consortium_env.indicator("account", "ACC123")
        assert len(a) == 64 and "ACC123" not in a
        assert consortium_env.indicator("phone", "+2348031234567") == consortium_env.indicator("phone", "08031234567")

    def test_peer_feed_is_verified_and_used_in_scoring(self, consortium_env):
        from app.consortium import sign
        mule = consortium_env.indicator("account", "MULE_77")
        feed = {"member": "058", "generated_at": "2026-11-20T10:00:00+00:00",
                "indicators": [{"indicator": mule, "entity_type": "account", "category": "mule",
                                "confidence": 0.9, "reported_at": "2026-11-19T09:00:00+00:00"},
                               {"indicator": "not-a-hash", "category": "mule"}]}
        forged = client.post("/v1/admin/consortium/ingest", json=feed, headers={**MASTER,
                             "X-Consortium-Signature": sign(feed, "wrong")})
        assert forged.status_code == 403
        ok = client.post("/v1/admin/consortium/ingest", json=feed, headers={**MASTER,
                         "X-Consortium-Signature": sign(feed, "peer-secret")})
        assert ok.status_code == 200 and ok.json()["added"] == 1 and ok.json()["skipped"] == 1

        r = score(receiver_id="mule_77")
        hit = next(rc for rc in r["reason_codes"] if rc["code"] == "CONSORTIUM_REPORTED")
        # one confident, recent mule report: network score ~85-90 -> ~35 of the 40 points (decays with age)
        assert 25 <= hit["points"] <= 40 and "1 other bank" in hit["description"] and "network score" in hit["description"]
        assert r["customer_warning"]["code"] == "REPORTED_RECEIVER"

        status = client.get("/v1/admin/consortium", headers=MASTER).json()
        assert status["configured"] and status["received_total"] == 1 and status["peers"][0]["id"] == "058"

    def test_unknown_member_and_own_feed_rejected(self, consortium_env):
        from app.consortium import sign
        for member in ("999", "044"):
            feed = {"member": member, "indicators": []}
            r = client.post("/v1/admin/consortium/ingest", json=feed,
                            headers={**MASTER, "X-Consortium-Signature": sign(feed, "peer-secret")})
            assert r.status_code == 403

    def test_feed_shares_confirmed_mules_only_when_enabled(self, consortium_env):
        from app.consortium import verify_signature
        r = score(receiver_id="ACC999", amount=2_000_000, description="urgent")
        assert client.get("/v1/consortium/feed", headers=MASTER).status_code == 403
        client.put("/v1/admin/rules/consortium_sharing_enabled", params={"new_value": "true"}, headers=MASTER)
        client.post(f"/v1/admin/cases/{r['investigation_id']}/resolve", params={"action": "REVERSE"}, headers=MASTER)
        client.post("/v1/admin/lists/", headers=MASTER, json={"list_type": "block", "entity_type": "device",
                                                             "value": "EMU-1", "reason": "emulator farm"})
        feed = client.get("/v1/consortium/feed", headers=MASTER)
        assert feed.status_code == 200
        body = feed.json()
        assert verify_signature(body, feed.headers["X-Consortium-Signature"], "our-secret")
        cats = {(i["entity_type"], i["category"]) for i in body["indicators"]}
        assert ("account", "mule") in cats and ("device", "fraud_device") in cats
        assert "ACC999" not in feed.text and "EMU-1" not in feed.text

    def test_consortium_needs_admin_to_ingest(self, consortium_env):
        r = client.post("/v1/admin/api-keys/", params={"name": "writer", "scopes": "write"}, headers=MASTER)
        writer = {"X-Sentinel-Key": r.json()["key"]}
        assert client.post("/v1/admin/consortium/ingest", json={"member": "058"}, headers=writer).status_code == 403


# ───────────────────────── Outcome-trained models ─────────────────────────

def _seed_outcomes(n=2400, rule_perfect=False):
    """Labelled history: fraud is night-time WEB payments to new payees (the rules don't use the hour)."""
    import random
    from datetime import datetime, timedelta, timezone
    from sqlmodel import Session
    from app.database import engine
    from app.models import InvestigationReport, RiskAssessment, RiskLevel, Action, Transaction

    rng = random.Random(11)
    start = datetime.now(timezone.utc) - timedelta(days=60)
    with Session(engine) as s:
        for i in range(n):
            created = start + timedelta(minutes=i * (58 * 24 * 60 // n))   # all within the last 60 days
            night = rng.random() < 0.3
            web = rng.random() < 0.5
            new_payee = rng.random() < 0.5
            high = rng.random() < 0.2
            fraud = (high if rule_perfect else (night and web and new_payee and rng.random() < 0.9))
            hour = rng.choice([1, 2, 3]) if night else rng.choice([9, 12, 15, 18])
            reasons = []
            if new_payee:
                reasons.append({"code": "FIRST_TIME_BENEFICIARY", "points": 10, "description": "", "related": []})
            if high:
                reasons.append({"code": "HIGH_VALUE_TRANSACTION", "points": 40, "description": "", "related": []})
            if rng.random() < 0.15:
                reasons.append({"code": "SOCIAL_ENGINEERING_MARKER", "points": 30, "description": "", "related": []})
            score = min(100, sum(r["points"] for r in reasons))
            if rule_perfect:
                fraud = score >= 40   # the rule score ranks every payment exactly: nothing left to beat
            tid = f"HIST_{i}"
            s.add(Transaction(transaction_id=tid, sender_id=f"S{i % 50}", receiver_id=f"R{i}", amount=50_000,
                              channel="WEB" if web else "MOBILE",
                              timestamp=created.replace(hour=hour).isoformat(), scored_at=created.isoformat()))
            s.flush()  # parent row first: PostgreSQL enforces the foreign keys
            s.add(RiskAssessment(transaction_id=tid, risk_score=score, risk_level=RiskLevel.LOW,
                                 recommended_action=Action.APPROVE, flags="", analysis="",
                                 created_at=created.isoformat(), reasons=json.dumps(reasons)))
            if fraud or rng.random() < 0.4:
                s.add(InvestigationReport(transaction_id=tid, narrative="", liability_assignment="",
                                          status="REVERSED_BY_ANALYST" if fraud else "DISMISSED_BY_ANALYST"))
        s.commit()


class TestModelRegistry:
    def test_refuses_without_enough_outcomes(self):
        r = client.post("/v1/admin/models/train", json={"days": 90}, headers=MASTER)
        assert r.status_code == 422 and "Not enough labelled outcomes" in r.json()["detail"]

    def test_train_evaluate_promote_serve_retire(self):
        _seed_outcomes()
        r = client.post("/v1/admin/models/train", json={"days": 90, "maturity_days": 0}, headers=MASTER)
        assert r.status_code == 201, r.text
        m = r.json()
        assert m["status"] == "candidate", m["notes"]
        assert m["metrics"]["model"]["pr_auc"] > m["metrics"]["rules"]["pr_auc"]
        assert m["metrics"]["pr_auc_gain"]["low"] > 0          # the whole interval, not a point estimate
        assert m["metrics"]["model"]["positives"] >= 30
        assert m["metrics"]["label_sources"]["analyst_fraud"] > 0
        assert m["n_test"] > 0 and m["data_from"] < m["data_to"]

        assert client.post(f"/v1/admin/models/{m['version']}/promote", headers=MASTER).status_code == 200
        health = client.get("/v1/admin/model-health", headers=MASTER).json()["ml"]["model"]
        assert health["source"] == "outcomes" and health["version"] == m["version"]

        client.put("/v1/admin/rules/ml_enabled", params={"new_value": "true"}, headers=MASTER)
        night = score(channel="WEB", timestamp="2026-01-01T02:30:00Z", receiver_id="NEW_ONE")
        ml = next(rc for rc in night["reason_codes"] if rc["code"] == "ML_MODEL_SIGNAL")
        assert m["version"] in ml["description"]
        assert night["ml_score"] > score(channel="MOBILE", timestamp="2026-01-01T12:00:00Z")["ml_score"]

        assert client.post(f"/v1/admin/models/{m['version']}/retire", headers=MASTER).status_code == 200
        listing = client.get("/v1/admin/models", headers=MASTER).json()["models"]
        assert listing[0]["status"] == "retired"

    def test_model_that_does_not_beat_rules_is_rejected(self):
        _seed_outcomes(rule_perfect=True)
        m = client.post("/v1/admin/models/train", json={"days": 90, "maturity_days": 0}, headers=MASTER).json()
        assert m["status"] == "rejected"
        assert m["metrics"]["gate"]["passed"] is False
        assert "Not shown to beat the rule score" in m["notes"], m["notes"]   # rejected for the right reason
        assert client.post(f"/v1/admin/models/{m['version']}/promote", headers=MASTER).status_code == 409
        assert client.post(f"/v1/admin/models/{m['version']}/promote", params={"force": "true"},
                           headers=MASTER).status_code == 200

    def test_training_needs_admin(self):
        r = client.post("/v1/admin/api-keys/", params={"name": "writer", "scopes": "write"}, headers=MASTER)
        writer = {"X-Sentinel-Key": r.json()["key"]}
        assert client.post("/v1/admin/models/train", json={}, headers=writer).status_code == 403
        assert client.get("/v1/admin/models", headers=writer).status_code == 200


# ───────────────────────── Provider adapters ─────────────────────────

@pytest.fixture
def mock_http():
    """Route outbound provider calls to a handler the test controls."""
    import httpx
    from app import integrations

    calls = []
    state = {"handler": lambda req: httpx.Response(200, json={})}

    def handle(request):
        calls.append(request)
        return state["handler"](request)

    integrations.transport_override = httpx.MockTransport(handle)
    integrations.reset_status()
    yield calls, state
    integrations.transport_override = None
    integrations.reset_status()


class TestIntegrations:
    def test_all_simulated_by_default(self):
        body = client.get("/v1/admin/integrations", headers=MASTER).json()
        modes = {i["name"]: i["mode"] for i in body["integrations"]}
        assert modes["core_banking"] == "simulated" and modes["sms"] == "simulated"

    def test_termii_payload(self, mock_http, monkeypatch):
        import httpx
        calls, state = mock_http
        monkeypatch.setenv("SMS_PROVIDER", "termii")
        monkeypatch.setenv("TERMII_API_KEY", "tk")
        monkeypatch.setenv("TERMII_SENDER_ID", "MyBank")
        state["handler"] = lambda req: httpx.Response(200, json={"message_id": "m-1", "code": "ok"})
        r = client.post("/v1/admin/integrations/sms/test", json={"phone": "08031234567"}, headers=MASTER)
        assert r.status_code == 200 and r.json()["message_id"] == "m-1"
        sent = json.loads(calls[0].content)
        assert str(calls[0].url) == "https://api.ng.termii.com/api/sms/send"
        assert sent["to"] == "2348031234567" and sent["from"] == "MyBank" and sent["channel"] == "dnd"

    def test_africastalking_form_and_header(self, mock_http, monkeypatch):
        import httpx
        calls, state = mock_http
        monkeypatch.setenv("SMS_PROVIDER", "africastalking")
        monkeypatch.setenv("AT_USERNAME", "bank")
        monkeypatch.setenv("AT_API_KEY", "atk")
        state["handler"] = lambda req: httpx.Response(201, json={"SMSMessageData": {"Recipients": [{"messageId": "AT1"}]}})
        from app.integrations import sms_gateway
        import asyncio
        result = asyncio.run(sms_gateway.send("+234 803 123 4567", "hello"))
        assert result["message_id"] == "AT1"
        assert calls[0].headers["apiKey"] == "atk"
        assert b"to=%2B2348031234567" in calls[0].content and b"username=bank" in calls[0].content

    def test_retry_then_circuit_breaker(self, mock_http, monkeypatch):
        import asyncio
        import httpx
        from app.integrations import CircuitOpenError, ProviderError, core_banking
        calls, state = mock_http
        monkeypatch.setenv("CORE_BANKING_URL", "https://core.bank.internal/api")
        flaky = iter([httpx.Response(503), httpx.Response(200, json={"reference": "R-1"})])
        state["handler"] = lambda req: next(flaky)
        assert asyncio.run(core_banking.reverse("TXN_123456", "fraud"))["core_reference_id"] == "R-1"
        assert len(calls) == 2 and calls[0].headers["Idempotency-Key"] == "reverse-TXN_123456"

        state["handler"] = lambda req: httpx.Response(500)
        for _ in range(5):
            with pytest.raises(ProviderError):
                asyncio.run(core_banking.reverse("TXN_X", "fraud"))
        with pytest.raises(CircuitOpenError):
            asyncio.run(core_banking.reverse("TXN_Y", "fraud"))
        status = next(i for i in client.get("/v1/admin/integrations", headers=MASTER).json()["integrations"]
                      if i["name"] == "core_banking")
        assert status["mode"] == "live" and status["circuit"] == "open"

    def test_core_banking_signed_and_freeze_places_pnd(self, mock_http, monkeypatch):
        import hashlib
        import hmac
        import httpx
        calls, state = mock_http
        monkeypatch.setenv("CORE_BANKING_URL", "https://core.bank.internal/api")
        monkeypatch.setenv("CORE_BANKING_SIGNING_SECRET", "s3cret")
        state["handler"] = lambda req: httpx.Response(200, json={"reference": "PND-9"})
        r = client.post("/v1/account/ACC_F/freeze", params={"reason": "mule"}, headers=MASTER).json()
        assert r["core_banking"]["restriction"] == "PND" and r["core_banking"]["simulated"] is False
        req = calls[0]
        assert req.url.path == "/api/accounts/ACC_F/restrictions"
        msg = b"\n".join([req.headers["X-Sentinel-Timestamp"].encode(), b"POST", b"/api/accounts/ACC_F/restrictions",
                          req.content])
        assert req.headers["X-Sentinel-Signature"] == "sha256=" + hmac.new(b"s3cret", msg, hashlib.sha256).hexdigest()

    def test_customer_alert_uses_core_contact(self, mock_http, monkeypatch):
        import asyncio
        import httpx
        from app.models import Action
        from app.notifications import NotificationService
        calls, state = mock_http
        monkeypatch.setenv("CORE_BANKING_URL", "https://core.bank.internal/api")
        state["handler"] = lambda req: httpx.Response(200, json={"phone": "08035550000", "email": None})
        out = asyncio.run(NotificationService().dispatch_fraud_alert("ACC_N", None, Action.FREEZE, 50_000, "Lagos"))
        assert out["sent"] and out["channels"]["sms"]["simulated"] is True  # SMS gateway itself not configured
        assert calls[0].url.path == "/api/customers/ACC_N/contact"

    def test_no_contact_means_no_message(self):
        import asyncio
        from app.models import Action
        from app.notifications import NotificationService
        out = asyncio.run(NotificationService().dispatch_fraud_alert("ACC_Z", None, Action.FREEZE, 1, "x"))
        assert out["sent"] is False

    def test_reversal_reports_simulated(self):
        r = score(receiver_id="ACC999", amount=2_000_000, description="urgent")
        res = client.post(f"/v1/admin/cases/{r['investigation_id']}/resolve", params={"action": "REVERSE"},
                          headers=MASTER).json()
        assert res["core_banking"]["simulated"] is True and "no funds moved" in res["core_banking"]["message"]


# ───────────────────────── CBN instant-payment controls & inflows ─────────────────────────

def blocks(result):
    return {b["code"] for b in result["policy_blocks"]}


class TestInstantPaymentControls:
    def test_new_device_cap_and_binding(self):
        score(sender_id="DEV_C", device_fingerprint="OLD-PHONE", amount=50_000)  # first device ever: no cap
        r = score(sender_id="DEV_C", device_fingerprint="OLD-PHONE", amount=60_000)
        assert not r["policy_blocks"]
        ok = score(sender_id="DEV_C", device_fingerprint="NEW-PHONE", amount=15_000)
        assert not ok["policy_blocks"]
        held = score(sender_id="DEV_C", device_fingerprint="NEW-PHONE", amount=10_000)
        assert blocks(held) == {"NEW_DEVICE_LIMIT"} and held["customer_warning"] is None
        assert held["recommended_action"] == "MANUAL_REVIEW" and "15,000 already" in held["policy_blocks"][0]["message"]
        # the old phone is no longer bound: using it again is another device change
        assert "NEW_DEVICE_LIMIT" in blocks(score(sender_id="DEV_C", device_fingerprint="OLD-PHONE", amount=25_000))

    def test_explicit_bind_starts_cooldown(self):
        score(sender_id="DEV_B", device_fingerprint="A1", amount=1000)
        assert client.post("/v1/channel/devices/bind", json={"account_id": "DEV_B", "device_id": "B2B2"},
                           headers=MASTER).status_code == 200
        assert "NEW_DEVICE_LIMIT" in blocks(score(sender_id="DEV_B", device_fingerprint="B2B2", amount=30_000))

    def test_cap_is_a_rule(self):
        client.put("/v1/admin/rules/new_device_limit_amount", params={"new_value": "5000"}, headers=MASTER)
        score(sender_id="DEV_R", device_fingerprint="P1", amount=100)
        assert "NEW_DEVICE_LIMIT" in blocks(score(sender_id="DEV_R", device_fingerprint="P2", amount=6000))

    def test_opt_out_and_limits(self):
        url = "/v1/channel/customers/OPT_1/payment-settings"
        r = client.put(url, json={"instant_transfers_enabled": False}, headers=MASTER)
        assert r.status_code == 200 and r.json()["instant_transfers_enabled"] is False
        opted = score(sender_id="OPT_1", channel="MOBILE", description="urgent send now")
        assert "INSTANT_TRANSFERS_DISABLED" in blocks(opted) and opted["customer_warning"] is None
        assert not score(sender_id="OPT_1", channel="POS")["policy_blocks"]  # in-person still works
        client.put(url, json={"instant_transfers_enabled": True, "daily_limit": 30_000}, headers=MASTER)
        score(sender_id="OPT_1", amount=20_000, channel="WEB")
        assert "INSTANT_LIMIT_EXCEEDED" in blocks(score(sender_id="OPT_1", amount=20_000, channel="WEB"))
        assert client.get(url, headers=MASTER).json()["daily_limit"] == 30_000

    def test_new_account_inflow_cap(self):
        from datetime import datetime, timezone
        client.put("/v1/channel/customers/NEWACC/payment-settings", headers=MASTER,
                   json={"opened_at": datetime.now(timezone.utc).isoformat()})
        r = score(sender_id="EXT_BANK_CUST", receiver_id="NEWACC", amount=150_000, direction="inflow")
        assert blocks(r) == {"NEW_ACCOUNT_LIMIT"} and "in in their first" not in r["policy_blocks"][0]["message"]

    def test_controls_can_be_switched_off(self):
        client.put("/v1/admin/rules/cbn_ip_controls_enabled", params={"new_value": "false"}, headers=MASTER)
        score(sender_id="DEV_OFF", device_fingerprint="X1", amount=100)
        assert not score(sender_id="DEV_OFF", device_fingerprint="X2", amount=90_000)["policy_blocks"]


class TestInflowMonitoring:
    def test_rapid_pass_through(self):
        for i in range(3):
            score(sender_id=f"PAYER_{i}", receiver_id="MULE_X", amount=40_000, direction="inflow")
        r = score(sender_id="MULE_X", receiver_id="CASHOUT", amount=110_000)
        hit = next(rc for rc in r["reason_codes"] if rc["code"] == "RAPID_PASS_THROUGH")
        assert hit["points"] == 35 and "3 accounts" in hit["description"]

    def test_inflow_to_frozen_account_and_spike(self):
        client.post("/v1/account/FROZEN_RCV/freeze", headers=MASTER)
        r = score(sender_id="SOMEONE", receiver_id="FROZEN_RCV", direction="inflow")
        assert "CREDIT_TO_FROZEN_ACCOUNT" in codes(r) and "ACCOUNT_LOCKED" not in codes(r)
        for i in range(5):
            score(sender_id=f"EMPLOYER_{i}", receiver_id="SALARY_ACC", amount=30_000, direction="inflow")
        assert "INFLOW_SPIKE_VS_PROFILE" in codes(score(sender_id="X", receiver_id="SALARY_ACC",
                                                        amount=900_000, direction="inflow"))

    def test_inflow_skips_sender_profile_and_rejects_bad_direction(self):
        history("REMOTE_S")
        r = score(sender_id="REMOTE_S", receiver_id="OUR_CUST", direction="inflow")
        assert "FIRST_TIME_BENEFICIARY" not in codes(r) and r["customer_warning"] is None
        assert client.post("/v1/score", json=txn(direction="sideways"), headers=MASTER).status_code == 422


# ───────────────────────── Compliance ─────────────────────────

class TestCompliance:
    def test_redaction(self):
        from app.compliance import redact
        out = redact("card 4111 1111 1111 1111 bvn=22212345678 call 08031234567 or +2348031234567 mail ada@bank.ng")
        assert "4111 1111 1111 1111" not in out and "411111******1111" in out
        assert "22212345678" not in out and "*******5678" in out
        assert "08031234567" not in out and "0803***4567" in out
        assert "ada@bank.ng" not in out and "a***@bank.ng" in out
        # not a valid card number (Luhn) and not a phone: left alone
        assert redact("txn 1234567890123 ok") == "txn 1234567890123 ok"

    def test_redacting_filter_on_records(self):
        import logging
        from app.compliance import RedactingFilter
        rec = logging.LogRecord("x", logging.INFO, __file__, 1, "SMS to %s", ("08031234567",), None)
        RedactingFilter().filter(rec)
        assert "08031234567" not in rec.getMessage()

    def test_retention_respects_legal_hold(self):
        from datetime import datetime, timedelta, timezone
        from sqlmodel import Session, select
        from app.database import engine
        from app.models import RiskAssessment, Transaction
        fraud = score(receiver_id="ACC999", amount=2_000_000, description="urgent")
        client.post(f"/v1/admin/cases/{fraud['investigation_id']}/resolve", params={"action": "REVERSE"}, headers=MASTER)
        plain = [score(sender_id="OLD_CUST") for _ in range(3)]
        old = (datetime.now(timezone.utc) - timedelta(days=2000)).isoformat()
        with Session(engine) as s:
            for a in s.exec(select(RiskAssessment)).all():
                a.created_at = old
                s.add(a)
            for t in s.exec(select(Transaction)).all():
                t.scored_at = old
                s.add(t)
            s.commit()
        preview = client.get("/v1/admin/compliance/retention", headers=MASTER).json()
        assert preview["preview"]["transactions"] == 3 and preview["preview"]["on_legal_hold"] == 1
        done = client.post("/v1/admin/compliance/retention/run", params={"dry_run": "false"}, headers=MASTER).json()
        assert done["transactions"] == 3
        with Session(engine) as s:
            assert s.get(Transaction, fraud["transaction_id"]) is not None
            assert s.get(Transaction, plain[0]["transaction_id"]) is None
        assert client.get("/v1/admin/audit/verify", headers=MASTER).json()["valid"] is True

    def test_subject_access_export_is_admin_and_audited(self):
        sid = "sess-" + uuid.uuid4().hex
        signals(sid, "SUBJ_1", on_call=True)
        score(sender_id="SUBJ_1", session_id=sid, device_fingerprint="PH-9")
        score(sender_id="OTHER", receiver_id="SUBJ_1")
        r = client.get("/v1/admin/compliance/subject/SUBJ_1", headers=MASTER)
        assert r.status_code == 200
        body = r.json()
        assert body["counts"]["payments"] == 2 and {p["role"] for p in body["payments"]} == {"sender", "receiver"}
        assert body["session_signals"] and body["devices"][0]["device_id"] == "PH-9"
        assert body["payments"][0]["decisions"][0]["reasons"] is not None
        reader = client.post("/v1/admin/api-keys/", params={"name": "reader", "scopes": "read"}, headers=MASTER).json()["key"]
        assert client.get("/v1/admin/compliance/subject/SUBJ_1", headers={"X-Sentinel-Key": reader}).status_code == 403
        audit = client.get("/v1/admin/audit/", params={"action": "data_subject_export"}, headers=MASTER)
        assert audit.status_code == 200 and "SUBJ_1" in audit.text


class TestWarningFatigue:
    def test_specific_scam_narrative_warns_even_if_approved(self):
        from app.session_intel import customer_warning

        warning = customer_warning([{"code": "SCAM_NARRATIVE:INVESTMENT", "points": 20}], "APPROVE")
        assert warning and warning["code"] == "SCAM_TYPE:INVESTMENT"
        assert warning["severity"] == "caution"
        assert "Guaranteed or very high returns" in warning["message"]

    def test_mild_behavioural_deviation_does_not_warn_on_approval(self):
        from app.session_intel import customer_warning

        reasons = [
            {"code": "AMOUNT_SPIKE_VS_PROFILE", "points": 20},
            {"code": "FIRST_TIME_BENEFICIARY", "points": 10},
        ]
        assert customer_warning(reasons, "APPROVE") is None

    def test_caution_warning_not_shown_on_approved_payment(self):
        client.put("/v1/admin/rules/review_threshold_score", params={"new_value": "40"}, headers=MASTER)
        history("CALM", n=5)
        r = score(sender_id="CALM", receiver_id="NEW_SHOP", amount=120_000)  # spike + new payee = 30, below review
        assert {"AMOUNT_SPIKE_VS_PROFILE", "FIRST_TIME_BENEFICIARY"} <= codes(r)
        assert r["recommended_action"] == "APPROVE" and r["customer_warning"] is None

    def test_no_warning_on_frozen_payment_and_fan_in_wording(self):
        r = score(receiver_id="ACC999", amount=2_000_000, description="urgent now")
        assert r["recommended_action"] == "ACCOUNT_FREEZE" and r["customer_warning"] is None
        client.put("/v1/admin/rules/mule_fan_in_threshold", params={"new_value": "3"}, headers=MASTER)
        results = [score(sender_id=f"FAN_{i}", receiver_id="COLLECTOR_Z", amount=200_000, channel="WEB") for i in range(3)]
        warned = results[-1]["customer_warning"]
        assert "MULE_FAN_IN_PATTERN" in codes(results[-1])
        assert warned is None or warned["code"] == "COLLECTION_ACCOUNT"
