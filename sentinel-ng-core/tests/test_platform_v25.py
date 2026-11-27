"""Tests for 2.5: tenant isolation, concurrency, security hardening, detection quality and operations."""
import json
import os
import uuid

import pytest
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)
MASTER = {"X-Sentinel-Key": os.environ["SENTINEL_API_KEY"]}


def txn(**overrides):
    body = {"transaction_id": f"TXN_{uuid.uuid4().hex[:10]}", "sender_id": "CUST_A", "receiver_id": "SHOP_1",
            "amount": 20_000.0, "currency": "NGN", "channel": "MOBILE", "location": "Lagos",
            "timestamp": "2026-01-01T10:00:00Z"}
    body.update(overrides)
    return body


def score(headers=MASTER, **overrides):
    r = client.post("/v1/score", json=txn(**overrides), headers=headers)
    assert r.status_code == 200, r.text
    return r.json()


def codes(result):
    return {r["code"] for r in result["reason_codes"]}


def key(scopes, tenant=None, name="k"):
    params = {"name": f"{name}-{uuid.uuid4().hex[:4]}", "scopes": scopes}
    if tenant:
        params["tenant_id"] = tenant
    r = client.post("/v1/admin/api-keys/", params=params, headers=MASTER)
    assert r.status_code == 201, r.text
    return {"X-Sentinel-Key": r.json()["key"]}


# ───────────────────────── Tenant isolation ─────────────────────────

class TestTenantIsolation:
    def test_histories_do_not_mix(self):
        a, b = key("admin,score", "BANK_A"), key("admin,score", "BANK_B")
        for _ in range(11):
            score(headers=a, sender_id="A-0001", receiver_id="A-SHOP")
        # Bank B's customer with the same velocity window sees none of bank A's traffic
        rb = score(headers=b, sender_id="B-0001", receiver_id="A-SHOP")
        assert "VELOCITY_LIMIT_EXCEEDED" not in codes(rb) and "MULE_FAN_IN_PATTERN" not in codes(rb)
        ra = score(headers=a, sender_id="A-0001", receiver_id="A-SHOP")
        assert "VELOCITY_LIMIT_EXCEEDED" in codes(ra)

    def test_reads_are_scoped(self):
        a, b = key("admin,score", "BANK_A"), key("admin,score", "BANK_B")
        ra = score(headers=a, sender_id="A-0002", receiver_id="ACC999", amount=2_000_000, description="urgent")
        score(headers=b, sender_id="B-0002", receiver_id="B-SHOP")
        items_b = client.get("/v1/admin/transactions", headers=b).json()["items"]
        assert {t["sender_id"] for t in items_b} == {"B-0002"}
        assert client.get("/v1/admin/entities/A-0002", headers=b).status_code == 404
        assert client.get("/v1/admin/entities/A-0002", headers=a).status_code == 200
        cases_b = client.get("/v1/admin/cases", headers=b).json()["cases"]
        assert all(c["transaction_id"] != ra["transaction_id"] for c in cases_b)
        assert client.post(f"/v1/admin/cases/{ra['investigation_id']}/resolve", params={"action": "DISMISS"},
                           headers=b).status_code == 404
        assert client.get("/v1/admin/overview", headers=b).json()["transactions"]["total"] == 1
        # the platform operator sees both banks
        senders = {t["sender_id"] for t in client.get("/v1/admin/transactions", headers=MASTER).json()["items"]}
        assert {"A-0002", "B-0002"} <= senders

    def test_lists_are_per_tenant_with_shared_entries(self):
        a, b = key("admin,score", "BANK_A"), key("admin,score", "BANK_B")
        client.post("/v1/admin/lists/", headers=a, json={"list_type": "block", "entity_type": "account", "value": "MULE-A"})
        client.post("/v1/admin/lists/", headers=MASTER, json={"list_type": "block", "entity_type": "account", "value": "MULE-ALL"})
        assert "BLOCKLIST_MATCH" in codes(score(headers=a, sender_id="A-3", receiver_id="MULE-A"))
        assert "BLOCKLIST_MATCH" not in codes(score(headers=b, sender_id="B-3", receiver_id="MULE-A"))
        assert "BLOCKLIST_MATCH" in codes(score(headers=b, sender_id="B-4", receiver_id="MULE-ALL"))
        values_b = {e["value"] for e in client.get("/v1/admin/lists/", headers=b).json()["entries"]}
        assert "MULE-A" not in values_b and "MULE-ALL" in values_b

    def test_platform_settings_and_keys(self):
        a = key("admin", "BANK_A")
        assert client.put("/v1/admin/rules/review_threshold_score", params={"new_value": "35"}, headers=a).status_code == 403
        assert client.post("/v1/admin/models/train", json={}, headers=a).status_code == 403
        assert client.get("/v1/admin/rules", headers=a).status_code == 200
        r = client.post("/v1/admin/api-keys/", params={"name": "evil", "scopes": "admin", "tenant_id": "BANK_B"}, headers=a)
        assert r.status_code == 403
        mine = client.post("/v1/admin/api-keys/", params={"name": "mine", "scopes": "read"}, headers=a).json()
        assert mine["tenant_id"] == "BANK_A"
        assert all(k["tenant_id"] == "BANK_A" for k in client.get("/v1/admin/api-keys/", headers=a).json())

    def test_audit_entries_are_tenant_stamped_and_filtered(self):
        a, b = key("admin,score", "BANK_A"), key("admin,score", "BANK_B")
        client.post("/v1/account/A-9/freeze", headers=a)
        logs_b = client.get("/v1/admin/audit/", headers=b).json()
        assert all(e.get("tenant_id") == "BANK_B" for e in logs_b)
        assert any(e["resource_id"] == "A-9" for e in client.get("/v1/admin/audit/", headers=a).json())


# ───────────────────────── Shared state across workers ─────────────────────────

def _redis_url():
    url = os.getenv("TEST_REDIS_URL", "redis://127.0.0.1:6390/15")
    try:
        import redis
        redis.Redis.from_url(url, socket_connect_timeout=0.3).ping()
        return url
    except Exception:
        return None


needs_redis = pytest.mark.skipif(_redis_url() is None, reason="no Redis for shared-state tests")


@needs_redis
def test_sliding_window_is_shared_between_workers(monkeypatch):
    from app import shared_state
    monkeypatch.setenv("REDIS_URL", _redis_url())
    shared_state.redis_handle.drop()
    shared_state.redis_handle._checked_at = 0
    worker1 = shared_state.SlidingWindow("test_shared", 60)
    worker2 = shared_state.SlidingWindow("test_shared", 60)   # separate in-process state
    key = uuid.uuid4().hex
    assert [worker1.hit(key), worker2.hit(key), worker1.hit(key)] == [1, 2, 3]
    assert worker2.hit(key, now=__import__("time").time() + 120) == 1  # old hits slide out
    shared_state.redis_handle.drop()


def test_sliding_window_falls_back_without_redis(monkeypatch):
    from app import shared_state
    monkeypatch.setenv("REDIS_URL", "redis://127.0.0.1:1/0")
    shared_state.redis_handle.drop()
    shared_state.redis_handle._checked_at = 0
    w = shared_state.SlidingWindow("fallback", 60)
    assert [w.hit("k"), w.hit("k")] == [1, 2]


def test_rate_limit_is_per_credential():
    from app.main import _rate_limit_key
    from starlette.requests import Request
    req = Request({"type": "http", "headers": [], "client": ("10.0.0.1", 1), "method": "POST", "path": "/"})
    assert _rate_limit_key(req) == "ip:10.0.0.1"
    req.state.principal = {"key_id": "abc"}
    assert _rate_limit_key(req) == "cred:abc"


# ───────────────────────── Concurrency ─────────────────────────

def _engine_dialect():
    from app.database import engine
    return engine.dialect.name


@pytest.mark.skipif(_engine_dialect() != "postgresql", reason="the per-customer lock is a PostgreSQL advisory lock")
def test_new_device_cap_holds_under_concurrent_payments():
    from concurrent.futures import ThreadPoolExecutor
    score(sender_id="RACE_1", device_fingerprint="OLD", amount=100)
    score(sender_id="RACE_1", device_fingerprint="NEW", amount=100)  # device change starts the cool-down
    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(lambda _: score(sender_id="RACE_1", device_fingerprint="NEW", amount=8_000), range(6)))
    allowed = [r for r in results if not r["policy_blocks"]]
    # 100 already sent; at most two NGN 8,000 payments fit under NGN 20,000
    assert len(allowed) == 2, [r["policy_blocks"] for r in results]


def test_scoring_does_not_block_the_event_loop():
    import inspect
    from app import main
    src = inspect.getsource(main.score_transaction)
    assert "run_in_threadpool(_decide_and_store)" in src


# ───────────────────────── Simulated modules and hard-coded data ─────────────────────────

class TestExperimentalGate:
    def test_client_supplied_media_signals_do_not_score_when_off(self, monkeypatch):
        # Only voice and video contributions remain experimental (they score signals the client sends).
        kwargs = dict(channel="MOBILE_ONBOARDING", video_facial_jitter=0.9, video_blink_rate_bpm=12.0, amount=5_000)
        monkeypatch.setenv("SENTINEL_EXPERIMENTAL", "true")
        on = score(sender_id="X_1", **kwargs)
        monkeypatch.setenv("SENTINEL_EXPERIMENTAL", "false")
        off = score(sender_id="X_2", **kwargs)
        assert on["risk_score"] > off["risk_score"], (on["reason_codes"], off["reason_codes"])

    def test_rebuilt_channel_checks_run_in_production(self, monkeypatch):
        # 2.9: wire, crypto and merchant checks score real facts in production; a vague payment scores nothing extra
        monkeypatch.setenv("SENTINEL_EXPERIMENTAL", "false")
        off = score(sender_id="X_3", receiver_id="bc1qwalletxyz", description="buy bitcoin", channel="SWIFT",
                    location="OFFSHORE", terminal_id="T-1", amount=900_000)
        assert {r["code"] for r in off["reason_codes"]} <= {"SUBSTANTIAL_AMOUNT"}
        assert client.post("/v1/crypto/verify", json={}, headers=MASTER).status_code == 200
        assert client.post("/v1/identity/onboard", json={}, headers=MASTER).status_code == 422
        assert client.post("/v1/score", json=txn(), headers=MASTER).status_code == 200

    def test_crypto_needs_a_real_word(self):
        assert not any(c.startswith("CRYPTO") or "VASP" in c for c in codes(score(description="a bit of help, orbit habit")))

    def test_no_hard_coded_mules(self, monkeypatch):
        from app.scorers import Scorer
        monkeypatch.delenv("SCORER_MULE_ACCOUNTS", raising=False)
        monkeypatch.delenv("SCORER_BLACKLISTED_LOCATIONS", raising=False)
        s = Scorer()
        assert s.mule_accounts == set() and s.blacklisted_locations == set()


# ───────────────────────── Session integrity and master key ─────────────────────────

def _signals(sid, account, platform="android", **sig):
    r = client.post("/v1/session/signals", headers=MASTER, json={
        "session_id": sid, "account_id": account, "platform": platform, "signals": sig})
    assert r.status_code == 202, r.text
    return r.json()


class TestSessionIntegrity:
    def test_tampered_app_is_flagged(self):
        sid = "sess-" + uuid.uuid4().hex
        _signals(sid, "TAMP_1", integrity={"verified": True, "provider": "play_integrity", "app_recognized": False,
                                           "device_integrity": True, "detail": "repackaged APK"})
        r = score(sender_id="TAMP_1", session_id=sid)
        hit = next(x for x in r["reason_codes"] if x["code"] == "TAMPERED_APP_OR_DEVICE")
        assert hit["points"] == 35 and "repackaged" in hit["description"]

    def test_missing_and_unattested_sessions_when_required(self):
        assert "NO_SESSION_SIGNALS" not in codes(score(sender_id="NS_1"))
        client.put("/v1/admin/rules/session_signals_required", params={"new_value": "true"}, headers=MASTER)
        client.put("/v1/admin/rules/attestation_required", params={"new_value": "true"}, headers=MASTER)
        assert "NO_SESSION_SIGNALS" in codes(score(sender_id="NS_2", channel="MOBILE"))
        assert "NO_SESSION_SIGNALS" not in codes(score(sender_id="NS_3", channel="POS"))
        sid = "sess-" + uuid.uuid4().hex
        _signals(sid, "NS_4")
        assert "UNVERIFIED_APP_SESSION" in codes(score(sender_id="NS_4", session_id=sid))
        sid2 = "sess-" + uuid.uuid4().hex
        _signals(sid2, "NS_5", integrity={"verified": True, "provider": "app_attest", "app_recognized": True,
                                          "device_integrity": True})
        assert not codes(score(sender_id="NS_5", session_id=sid2)) & {"UNVERIFIED_APP_SESSION", "TAMPERED_APP_OR_DEVICE"}

    def test_play_integrity_interpretation_and_token_not_stored(self, monkeypatch):
        import hashlib, time
        import httpx
        from app import integrations
        from app.integrations import PlayIntegrityVerifier
        sid = "sess-" + uuid.uuid4().hex
        good = {"requestDetails": {"requestPackageName": "ng.bank.app", "requestHash": hashlib.sha256(sid.encode()).hexdigest(),
                                   "timestampMillis": str(int(time.time() * 1000))},
                "appIntegrity": {"appRecognitionVerdict": "PLAY_RECOGNIZED"},
                "deviceIntegrity": {"deviceRecognitionVerdict": ["MEETS_DEVICE_INTEGRITY"]}}
        assert PlayIntegrityVerifier.interpret(good, sid, "ng.bank.app")["app_recognized"] is True
        replay = PlayIntegrityVerifier.interpret(good, "other-session", "ng.bank.app")
        assert replay["app_recognized"] is False and "not bound" in replay["detail"]
        # end to end with a mocked Google endpoint
        monkeypatch.setenv("PLAY_INTEGRITY_PACKAGE", "ng.bank.app")
        monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", "/dev/null")
        monkeypatch.setattr(integrations.play_integrity, "_access_token", lambda: "tok")
        rooted = {**good, "deviceIntegrity": {"deviceRecognitionVerdict": []}}
        integrations.transport_override = httpx.MockTransport(lambda req: httpx.Response(200, json={"tokenPayloadExternal": rooted}))
        try:
            out = _signals(sid, "PI_1", integrity_token="eyJsecret")
        finally:
            integrations.transport_override = None
        assert out["integrity"]["device_integrity"] is False
        from sqlmodel import Session, select
        from app.database import engine
        from app.session_intel import SessionSignal
        with Session(engine) as s:
            stored = s.exec(select(SessionSignal).where(SessionSignal.session_id == sid)).one().signals
        assert "eyJsecret" not in stored and "TAMPERED" not in stored
        assert "TAMPERED_APP_OR_DEVICE" in codes(score(sender_id="PI_1", session_id=sid))


class TestMasterKey:
    def test_master_key_can_be_switched_off(self, monkeypatch):
        admin = key("admin,score")
        monkeypatch.setenv("SENTINEL_MASTER_KEY_ENABLED", "false")
        assert client.get("/v1/admin/rules", headers=MASTER).status_code == 403
        assert client.get("/v1/admin/rules", headers=admin).status_code == 200

    def test_rotation_window(self, monkeypatch):
        from datetime import datetime, timedelta, timezone
        monkeypatch.setenv("SENTINEL_API_KEY_PREVIOUS", "old-master-key-123")
        monkeypatch.setenv("SENTINEL_API_KEY_PREVIOUS_UNTIL", (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat())
        assert client.get("/v1/admin/rules", headers={"X-Sentinel-Key": "old-master-key-123"}).status_code == 200
        monkeypatch.setenv("SENTINEL_API_KEY_PREVIOUS_UNTIL", (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat())
        assert client.get("/v1/admin/rules", headers={"X-Sentinel-Key": "old-master-key-123"}).status_code == 403

    def test_bootstrap_cli(self, capsys):
        from app.bootstrap import main
        assert main(["--name", "ops-admin", "--scopes", "admin,score"]) == 0
        printed = capsys.readouterr().out
        new_key = next(line.split()[-1] for line in printed.splitlines() if line.startswith("key:"))
        assert client.get("/v1/admin/rules", headers={"X-Sentinel-Key": new_key}).status_code == 200
        assert main(["--name", "x", "--scopes", "root"]) == 2


# ───────────────────────── Detection quality ─────────────────────────

class TestDetectionQuality:
    def test_fan_in_ignores_small_shop_payments(self):
        client.put("/v1/admin/rules/mule_fan_in_threshold", params={"new_value": "3"}, headers=MASTER)
        small = [score(sender_id=f"SHOPPER_{i}", receiver_id="NEW_KIOSK", amount=2_500) for i in range(4)]
        assert all("MULE_FAN_IN_PATTERN" not in codes(r) for r in small)
        big = [score(sender_id=f"VICTIM_{i}", receiver_id="COLLECT_X", amount=150_000) for i in range(3)]
        assert "MULE_FAN_IN_PATTERN" in codes(big[-1])

    def test_backtest_flags_rules_it_cannot_replay(self):
        score(amount=600_000)
        r = client.post("/v1/admin/rules/simulate", headers=MASTER,
                        json={"overrides": {"max_transactions_per_window": 3, "review_threshold_score": 25}, "days": 7}).json()
        assert r["not_backtestable"] == ["max_transactions_per_window"] and "shadow mode" in r["advice"]
        r2 = client.post("/v1/admin/rules/simulate", headers=MASTER,
                         json={"overrides": {"review_threshold_score": 25}, "days": 7}).json()
        assert r2["not_backtestable"] == [] and r2["advice"] is None

    def test_shadow_reruns_signal_rules_in_full(self):
        for i in range(3):
            score(sender_id="SHADOW_V", receiver_id=f"P{i}")
        assert client.put("/v1/admin/rules/shadow", headers=MASTER,
                          json={"overrides": {"max_transactions_per_window": 2}}).status_code == 200
        r = score(sender_id="SHADOW_V", receiver_id="P9")
        assert "VELOCITY_LIMIT_EXCEEDED" not in codes(r)          # live rules: limit 10
        assert r["shadow"]["method"] == "full re-run" and r["shadow"]["score"] >= r["risk_score"] + 25

    def test_calibration_report(self):
        for i in range(30):
            res = score(sender_id=f"CAL_{i}", receiver_id="ACC999" if i % 3 == 0 else "SHOP",
                        amount=2_000_000 if i % 3 == 0 else 5_000, description="urgent" if i % 3 == 0 else "x")
            if res.get("investigation_id"):
                client.post(f"/v1/admin/cases/{res['investigation_id']}/resolve",
                            params={"action": "REVERSE" if i % 2 == 0 else "DISMISS"}, headers=MASTER)
        cal = client.get("/v1/admin/rules/calibration", params={"min_labelled": 5, "target_precision": 0.4},
                         headers=MASTER).json()
        assert cal["labelled"] == 10 and len(cal["bands"]) == 10
        top = next(b for b in cal["bands"] if b["band"] == "90-100")
        assert top["labelled"] == 10 and top["fraud_rate"] == 0.5
        assert cal["suggestion"]["precision"] >= 0.4 and "audit sampling" in cal["caveat"]

    def test_audit_sampling_opens_quality_cases(self):
        client.put("/v1/admin/rules/audit_sample_rate", params={"new_value": "0.1"}, headers=MASTER)
        results = [score(sender_id=f"QS_{i}", receiver_id="SHOP") for i in range(60)]
        sampled = [r for r in results if r["investigation_id"]]
        assert 1 <= len(sampled) <= 20 and all(r["risk_score"] < 50 for r in sampled)
        case = next(c for c in client.get("/v1/admin/cases", headers=MASTER).json()["cases"]
                    if c["investigation_id"] == sampled[0]["investigation_id"])
        assert "quality-control sample" in case["narrative"]

    def test_profile_row_limit_falls_back_to_exact_queries(self, monkeypatch):
        from app import decisioning
        monkeypatch.setattr(decisioning, "PROFILE_ROW_LIMIT", 3)
        for i in range(10):
            score(sender_id="BUSY_CORP", receiver_id=f"V{i}", amount=1_000)
        r = score(sender_id="BUSY_CORP", receiver_id="V99", amount=1_000)
        assert "VELOCITY_LIMIT_EXCEEDED" in codes(r)  # 10 in the window though only 3 rows are profiled


# ───────────────────────── Operations ─────────────────────────

class TestOperations:
    def test_sla_pause_resume_and_escalation(self):
        from datetime import datetime, timedelta, timezone
        from sqlmodel import Session
        from app.database import engine
        from app.models import InvestigationReport
        from app.sla import find_and_mark_breaches
        r = score(receiver_id="ACC999", amount=2_000_000, description="urgent")
        inv = r["investigation_id"]
        assert client.post(f"/v1/admin/cases/{inv}/pause", params={"reason": "Customer calling back"}, headers=MASTER).status_code == 200
        assert client.post(f"/v1/admin/cases/{inv}/pause", headers=MASTER).status_code == 409
        case = next(c for c in client.get("/v1/admin/cases", headers=MASTER).json()["cases"] if c["investigation_id"] == inv)
        assert case["sla_state"] == "paused"
        with Session(engine) as s:  # pretend it was paused 20 minutes ago and was already due
            rep = s.get(InvestigationReport, inv)
            rep.paused_at = (datetime.now(timezone.utc) - timedelta(minutes=20)).isoformat()
            rep.sla_due_at = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
            s.add(rep); s.commit()
            assert find_and_mark_breaches(s) == []  # paused cases are not escalated
        res = client.post(f"/v1/admin/cases/{inv}/resume", headers=MASTER).json()
        assert res["paused_seconds"] >= 1199 and res["sla_due_at"] > datetime.now(timezone.utc).isoformat()
        with Session(engine) as s:
            rep = s.get(InvestigationReport, inv)
            rep.sla_due_at = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
            s.add(rep); s.commit()
            first = find_and_mark_breaches(s)
            assert [e["investigation_id"] for e in first] == [inv]
            assert find_and_mark_breaches(s) == []  # escalated once

    def test_dispute_deadlines(self):
        r = score()
        client.put("/v1/admin/rules/dispute_resolution_days", params={"new_value": "1"}, headers=MASTER)
        client.post("/v1/claims/", headers=MASTER, params={"transaction_id": r["transaction_id"], "claimant_account_id": "CUST_A",
                                                           "claim_type": "UNAUTHORIZED_TXN", "description": "not me", "amount_disputed": 20000})
        body = client.get("/v1/claims/", headers=MASTER).json()
        assert body["claims"][0]["due_at"] and body["overdue"] == 0
        from datetime import datetime, timedelta, timezone
        from sqlmodel import Session, select
        from app.claims import FraudClaim
        from app.database import engine
        with Session(engine) as s:
            c = s.exec(select(FraudClaim)).first()
            c.due_at = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
            s.add(c); s.commit()
        assert client.get("/v1/claims/", headers=MASTER).json()["overdue"] == 1

    def test_warning_language_and_effectiveness(self, monkeypatch, tmp_path):
        tpl = [{"code": "URGENT_REQUEST", "when": ["SOCIAL_ENGINEERING_MARKER"], "severity": "caution", "language": "pcm",
                "title": "Pidgin title", "message": "m", "confirm_label": "c", "cancel_label": "x"}]
        (tmp_path / "pcm.json").write_text(json.dumps(tpl))
        monkeypatch.setenv("WARNING_TEMPLATES_DIR", str(tmp_path))
        client.put("/v1/channel/customers/LANG_1/payment-settings", json={"language": "pcm"}, headers=MASTER)
        r = score(sender_id="LANG_1", description="urgent send now")
        assert r["customer_warning"]["title"] == "Pidgin title" and r["customer_warning"]["language"] == "pcm"
        english = score(sender_id="LANG_2", description="urgent send now")
        assert english["customer_warning"]["language"] == "en"
        client.post("/v1/session/warning-response", json={"transaction_id": english["transaction_id"], "response": "proceeded"}, headers=MASTER)
        by_code = client.get("/v1/admin/overview", headers=MASTER).json()["warnings"]["by_code"]
        assert by_code["URGENT_REQUEST"]["shown"] == 2 and by_code["URGENT_REQUEST"]["proceed_rate"] == 1.0

    def test_evidence_export(self):
        import hashlib, io, zipfile
        client.post("/v1/account/ACC_EV/freeze", headers=MASTER)
        score(sender_id="VICTIM_EV", receiver_id="ACC_EV", amount=300_000)
        case = client.post("/v1/cases/", headers=MASTER, params={"title": "Mule ring", "priority": "high",
                                                                 "related_account_id": "ACC_EV", "created_by": "Ada"}).json()
        client.post(f"/v1/cases/{case['case_id']}/attachments", headers=MASTER,
                    files={"file": ("statement.txt", b"victim statement", "text/plain")})
        r = client.get(f"/v1/cases/{case['case_id']}/export", headers=MASTER)
        assert r.status_code == 200
        z = zipfile.ZipFile(io.BytesIO(r.content))
        names = set(z.namelist())
        assert {"case.json", "payments.json", "audit_trail.json", "manifest.json"} <= names
        assert any(n.startswith("attachments/") for n in names)
        manifest = z.read("manifest.json")
        assert hashlib.sha256(manifest).hexdigest() == r.headers["X-Evidence-Manifest-SHA256"]
        for f in json.loads(manifest)["files"]:
            assert hashlib.sha256(z.read(f["name"])).hexdigest() == f["sha256"]
        assert "ACC_EV" in z.read("audit_trail.json").decode()
        assert [i["status"] for i in json.loads(z.read("attachments_integrity.json"))] == ["VERIFIED"]
        writer = key("write")
        assert client.get(f"/v1/cases/{case['case_id']}/export", headers=writer).status_code == 403

    def test_tenant_cannot_reach_other_tenants_case_files_or_shared_lists(self):
        a, b = key("admin,score", "BANK_A"), key("admin,score", "BANK_B")
        case = client.post("/v1/cases/", headers=a, params={"title": "A only", "created_by": "x"}).json()
        up = client.post(f"/v1/cases/{case['case_id']}/attachments", headers=a,
                         files={"file": ("note.txt", b"secret", "text/plain")}).json()
        assert client.get(f"/v1/cases/{case['case_id']}/attachments/{up['id']}", headers=b).status_code == 404
        assert client.get(f"/v1/cases/{case['case_id']}", headers=b).status_code == 404
        shared = client.post("/v1/admin/lists/", headers=MASTER, json={"list_type": "block", "entity_type": "account",
                                                                       "value": "REG-LIST-1"}).json()
        assert client.delete(f"/v1/admin/lists/{shared['id']}", headers=a).status_code == 404


def test_core_limits_count_payments_scored_at_the_go_edge():
    from datetime import datetime, timezone
    from sqlalchemy import text
    from app.database import engine
    from app import payment_controls
    with engine.begin() as conn:  # the Go edge's own table (GORM naming)
        conn.execute(text("CREATE TABLE IF NOT EXISTS transactions (transaction_id VARCHAR(64) PRIMARY KEY, "
                          "sender_id VARCHAR(128), amount FLOAT, timestamp TIMESTAMP)"))
        conn.execute(text("INSERT INTO transactions VALUES (:i, 'EDGE_C', 18000, :t)"),
                     {"i": uuid.uuid4().hex, "t": datetime.now(timezone.utc)})
    payment_controls._EDGE_TABLE.clear()
    try:
        client.put("/v1/channel/customers/EDGE_C/payment-settings", json={"daily_limit": 20_000}, headers=MASTER)
        r = score(sender_id="EDGE_C", amount=5_000, channel="MOBILE")
        assert "INSTANT_LIMIT_EXCEEDED" in {b["code"] for b in r["policy_blocks"]}
    finally:
        with engine.begin() as conn:
            conn.execute(text("DROP TABLE transactions"))
        payment_controls._EDGE_TABLE.clear()


def test_sla_notify_publishes_and_emails(monkeypatch):
    import asyncio
    from app import main, sla, integrations
    published, sent = [], []

    async def fake_publish(subject, data):
        published.append(subject)

    async def fake_send(to, subject, body):
        sent.append((to, subject))
        return {"simulated": True}

    monkeypatch.setattr(main.broker, "publish_event", fake_publish)
    monkeypatch.setattr(integrations.email_gateway, "send", fake_send)
    monkeypatch.setenv("SLA_ESCALATION_EMAILS", "duty@bank.ng, head.fraud@bank.ng")
    asyncio.run(sla.notify([{"investigation_id": 7, "transaction_id": "T7", "assigned_to": None,
                             "sla_due_at": "2026-01-01T00:00:00+00:00", "tenant_id": None}]))
    assert published == ["sentinel.sla.breach"] and [t for t, _ in sent] == ["duty@bank.ng", "head.fraud@bank.ng"]


def test_calibration_never_suggests_thresholds_without_evidence():
    # Labelled outcomes exist only for high scores (as with real analyst queues).
    for i in range(24):
        res = score(sender_id=f"CB_{i}", receiver_id="ACC999", amount=2_000_000, description="urgent")
        client.post(f"/v1/admin/cases/{res['investigation_id']}/resolve",
                    params={"action": "REVERSE" if i % 4 else "DISMISS"}, headers=MASTER)
    for i in range(40):
        score(sender_id=f"CL_{i}", receiver_id="SHOP")  # low scores, never reviewed
    cal = client.get("/v1/admin/rules/calibration", params={"target_precision": 0.5}, headers=MASTER).json()
    assert cal["suggestion"] is not None
    assert cal["suggestion"]["auto_alert_score"] >= 90 and cal["suggestion"]["alert_rate"] < 1.0


def test_key_expiry_handles_old_and_new_timestamp_formats():
    # Keys created before 2.8 stored naive UTC; comparing those with an aware "now" must not raise
    from app.api_key_manager import _as_utc

    assert _as_utc("2026-01-01T00:00:00").tzinfo is not None
    assert _as_utc("2026-01-01T00:00:00+00:00") == _as_utc("2026-01-01T00:00:00")
