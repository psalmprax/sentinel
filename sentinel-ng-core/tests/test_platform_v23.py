"""Tests for 2.3: explainability, behaviour, lists, rule lab, workflow, access control, SSO, audit chain."""
import os
import time
import uuid

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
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


def make_key(scopes):
    r = client.post("/v1/admin/api-keys/", params={"name": f"k-{scopes}", "scopes": scopes}, headers=MASTER)
    assert r.status_code == 201, r.text
    return {"X-Sentinel-Key": r.json()["key"]}


# ───────────────────────── Explainability & behaviour ─────────────────────────

class TestExplainability:
    def test_reason_codes_add_up_to_score(self):
        r = score(receiver_id="ACC999", amount=2_000_000, description="urgent please")
        assert {"KNOWN_MULE_NETWORK_LINK", "HIGH_VALUE_TRANSACTION", "SOCIAL_ENGINEERING_MARKER"} <= codes(r)
        assert all(rc["description"] for rc in r["reason_codes"])
        assert min(100, sum(rc["points"] for rc in r["reason_codes"])) == r["risk_score"]
        # sorted by impact
        pts = [abs(rc["points"]) for rc in r["reason_codes"]]
        assert pts == sorted(pts, reverse=True)

    def test_behavioural_profile_spike_and_new_beneficiary(self):
        for i in range(6):
            score(sender_id="PROFILED", receiver_id="RENT_CO", amount=15_000 + i * 100)
        r = score(sender_id="PROFILED", receiver_id="STRANGER", amount=400_000, channel="WEB")
        assert {"AMOUNT_SPIKE_VS_PROFILE", "FIRST_TIME_BENEFICIARY", "NEW_CHANNEL_FOR_CUSTOMER"} <= codes(r)
        spike = next(rc for rc in r["reason_codes"] if rc["code"] == "AMOUNT_SPIKE_VS_PROFILE")
        assert "average" in spike["description"]

    def test_mule_fan_in(self):
        client.put("/v1/admin/rules/mule_fan_in_threshold", params={"new_value": "4"}, headers=MASTER)
        results = [score(sender_id=f"VICTIM_{i}", receiver_id="COLLECTOR") for i in range(4)]
        assert "MULE_FAN_IN_PATTERN" not in codes(results[2])
        assert "MULE_FAN_IN_PATTERN" in codes(results[3])

    def test_fan_in_ignores_repeat_customers_of_a_shop(self):
        client.put("/v1/admin/rules/mule_fan_in_threshold", params={"new_value": "3"}, headers=MASTER)
        from datetime import datetime, timedelta, timezone
        from sqlmodel import Session, select
        from app.database import engine
        from app.models import RiskAssessment, Transaction
        for i in range(4):  # established customers, paid the shop last week
            score(sender_id=f"REGULAR_{i}", receiver_id="CORNER_SHOP")
        week_ago = (datetime.now(timezone.utc) - timedelta(days=7)).isoformat()
        with Session(engine) as s:
            for row in [*s.exec(select(RiskAssessment)).all(), *s.exec(select(Transaction)).all()]:
                setattr(row, "created_at" if isinstance(row, RiskAssessment) else "scored_at", week_ago)
                s.add(row)
            s.commit()
        repeat = [score(sender_id=f"REGULAR_{i}", receiver_id="CORNER_SHOP") for i in range(4)]
        assert all("MULE_FAN_IN_PATTERN" not in codes(r) for r in repeat)

    def test_ussd_velocity_is_measured_not_random(self):
        results = [score(sender_id="2348030000001", channel="USSD", receiver_id=f"U{i}") for i in range(7)]
        assert all("USSD_VELOCITY_STORM" not in codes(r) for r in results[:5])
        assert "USSD_VELOCITY_STORM" in codes(results[5])

    def test_kyc_rule_toggle(self):
        assert "PEP_MATCH" in codes(score(receiver_id="ACC-GOV-001"))
        client.put("/v1/admin/rules/kyc_watchlist_enabled", params={"new_value": "false"}, headers=MASTER)
        assert "PEP_MATCH" not in codes(score(receiver_id="ACC-GOV-001"))

    def test_ml_blend_when_enabled(self):
        client.put("/v1/admin/rules/ml_enabled", params={"new_value": "true"}, headers=MASTER)
        r = score()
        from app.ml_pipeline import fraud_trainer
        if fraud_trainer.model is None:
            pytest.skip("No trained model available in this environment")
        assert r["ml_score"] is not None and 0 <= r["ml_score"] <= 1
        assert "ML_MODEL_SIGNAL" in codes(r)


# ───────────────────────── Lists ─────────────────────────

class TestLists:
    def test_block_watch_allow(self):
        add = lambda **b: client.post("/v1/admin/lists/", json=b, headers=MASTER)  # noqa: E731
        assert add(list_type="block", entity_type="account", value="poi_123", reason="NIBSS POI").status_code == 201
        assert add(list_type="watch", entity_type="ip", value="10.9.9.9").status_code == 201
        assert add(list_type="allow", entity_type="account", value="PAYROLL_CO").status_code == 201
        assert add(list_type="nope", entity_type="account", value="x").status_code == 422

        blocked = score(receiver_id="POI_123")
        assert blocked["recommended_action"] == "ACCOUNT_FREEZE" and "BLOCKLIST_MATCH" in codes(blocked)
        watched = score(ip_address="10.9.9.9")
        assert "WATCHLIST_MATCH" in codes(watched)
        for i in range(3):
            score(sender_id="EMPLOYER", receiver_id=f"STAFF_{i}")
        allowed = score(sender_id="EMPLOYER", receiver_id="PAYROLL_CO")
        assert "FIRST_TIME_BENEFICIARY" not in codes(allowed) and "ALLOWLISTED_BENEFICIARY" in codes(allowed)

    def test_import_and_remove(self):
        csv_text = "entity_type,value,reason\naccount,IMPORTED_1,POI\nphone,+2348031234567,POI\nbogus\n"
        r = client.post("/v1/admin/lists/import", json={"list_type": "block", "csv_text": csv_text}, headers=MASTER)
        assert r.json()["added"] == 2 and len(r.json()["errors"]) == 1
        entries = client.get("/v1/admin/lists/", params={"entity_type": "phone"}, headers=MASTER).json()["entries"]
        assert entries[0]["value"] == "+2348031234567"                 # stored in E.164
        assert client.delete(f"/v1/admin/lists/{entries[0]['id']}", headers=MASTER).status_code == 200
        assert client.delete(f"/v1/admin/lists/{entries[0]['id']}", headers=MASTER).status_code == 404


# ───────────────────────── Workflow ─────────────────────────

class TestInvestigationWorkflow:
    def test_auto_alert_with_sla_and_assignment(self):
        r = score(receiver_id="ACC999", amount=2_000_000)
        inv_id = r["investigation_id"]
        assert inv_id
        case = next(c for c in client.get("/v1/admin/cases", headers=MASTER).json()["cases"] if c["investigation_id"] == inv_id)
        assert case["sla_state"] == "running" and case["sla_due_at"] > case["created_at"]
        assert case["reason_codes"]

        assert client.post(f"/v1/admin/cases/{inv_id}/assign", params={"analyst_id": "ada"}, headers=MASTER).json()["assigned_to"] == "ada"
        mine = client.get("/v1/admin/cases", params={"assigned": "me", "analyst_id": "ada"}, headers=MASTER).json()["cases"]
        assert [c["investigation_id"] for c in mine] == [inv_id]
        unassigned = client.get("/v1/admin/cases", params={"assigned": "unassigned"}, headers=MASTER).json()["cases"]
        assert inv_id not in [c["investigation_id"] for c in unassigned]

        client.post(f"/v1/admin/cases/{inv_id}/resolve", params={"action": "DISMISS", "analyst_id": "ada"}, headers=MASTER)
        done = next(c for c in client.get("/v1/admin/cases", headers=MASTER).json()["cases"] if c["investigation_id"] == inv_id)
        assert done["sla_state"] == "met" and done["resolved_by"] == "ada"
        assert client.post(f"/v1/admin/cases/{inv_id}/assign", headers=MASTER).status_code == 409

    def test_breached_sla(self):
        client.put("/v1/admin/rules/investigation_sla_minutes", params={"new_value": "1"}, headers=MASTER)
        inv_id = score(receiver_id="ACC999", amount=2_000_000)["investigation_id"]
        from datetime import datetime, timedelta, timezone
        from sqlmodel import Session
        from app.database import engine
        from app.models import InvestigationReport
        with Session(engine) as s:
            rep = s.get(InvestigationReport, inv_id)
            rep.sla_due_at = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
            s.add(rep); s.commit()
        case = next(c for c in client.get("/v1/admin/cases", headers=MASTER).json()["cases"] if c["investigation_id"] == inv_id)
        assert case["sla_state"] == "breached"

    def test_bulk_resolve_and_no_duplicate_on_investigate(self):
        ids = [score(receiver_id="ACC999", amount=2_000_000, sender_id=f"B{i}")["investigation_id"] for i in range(3)]
        t = client.get("/v1/admin/cases", headers=MASTER).json()["cases"][0]["transaction_id"]
        before = len(client.get("/v1/admin/cases", headers=MASTER).json()["cases"])
        client.get(f"/v1/investigate/{t}", headers=MASTER)
        assert len(client.get("/v1/admin/cases", headers=MASTER).json()["cases"]) == before
        r = client.post("/v1/admin/cases/bulk-resolve", json={"investigation_ids": ids + [999999], "action": "DISMISS"},
                        headers=MASTER).json()
        assert r["resolved"] == 3 and r["results"][-1]["code"] == 404


# ───────────────────────── Rule lab ─────────────────────────

class TestRuleLab:
    def _history(self):
        for i in range(6):
            score(sender_id=f"H{i}", amount=600_000)  # SUBSTANTIAL (20) -> LOW today
        r = score(receiver_id="ACC999", amount=2_000_000)
        client.post(f"/v1/admin/cases/{r['investigation_id']}/resolve", params={"action": "REVERSE"}, headers=MASTER)

    def test_simulation(self):
        self._history()
        r = client.post("/v1/admin/rules/simulate", json={"overrides": {"review_threshold_score": 15}, "days": 7},
                        headers=MASTER)
        assert r.status_code == 200, r.text
        data = r.json()
        assert data["proposed"]["by_level"]["MEDIUM"] > data["current"]["by_level"]["MEDIUM"]
        assert data["current"]["confirmed_fraud_total"] == 1 and data["current"]["detection_rate"] == 100.0
        assert data["changed_examples"]
        bad = client.post("/v1/admin/rules/simulate", json={"overrides": {"review_threshold_score": 99}}, headers=MASTER)
        assert bad.status_code == 422

    def test_shadow_mode_lifecycle(self):
        r = client.put("/v1/admin/rules/shadow", json={"overrides": {"review_threshold_score": 15}}, headers=MASTER)
        assert r.json()["active"]
        score(amount=600_000)
        status = client.get("/v1/admin/rules/shadow", headers=MASTER).json()
        assert status["evaluated"] == 1 and status["matrix"]["LOW"]["MEDIUM"] == 1
        assert client.post("/v1/admin/rules/shadow/promote", headers=MASTER).status_code == 200
        rules = {x["rule_key"]: x for x in client.get("/v1/admin/rules", headers=MASTER).json()["rules"]}
        assert rules["review_threshold_score"]["rule_value"] == "15" and "shadow_ruleset" not in rules
        assert client.get("/v1/admin/rules/shadow", headers=MASTER).json()["active"] is False
        assert client.post("/v1/admin/rules/shadow/promote", headers=MASTER).status_code == 409

    def test_rule_performance(self):
        self._history()
        rows = {r["code"]: r for r in client.get("/v1/admin/rules/performance", headers=MASTER).json()["rules"]}
        assert rows["KNOWN_MULE_NETWORK_LINK"]["confirmed_fraud"] == 1
        assert rows["SUBSTANTIAL_AMOUNT"]["hits"] == 6


# ───────────────────────── Intelligence ─────────────────────────

class TestIntelligence:
    def test_entity_360(self):
        score(sender_id="HUB", receiver_id="N1")
        score(sender_id="HUB", receiver_id="N2", amount=2_000_000)
        score(sender_id="N1", receiver_id="N3")
        data = client.get("/v1/admin/entities/HUB", headers=MASTER).json()
        ids = {n["id"] for n in data["graph"]["nodes"]}
        assert {"HUB", "N1", "N2", "N3"} <= ids
        assert data["summary"]["sent_count"] == 2 and data["summary"]["distinct_counterparties"] >= 2
        assert client.get("/v1/admin/entities/NOBODY", headers=MASTER).status_code == 404

    def test_model_health(self):
        score()
        data = client.get("/v1/admin/model-health", headers=MASTER).json()
        assert data["drift"]["recent_count"] >= 1 and "ml" in data

    def test_psi(self):
        from app.insights import psi
        same = [0.1] * 10
        assert psi(same, same) == 0
        assert psi(same, [0.9] + [0.1 / 9] * 9) > 0.25


# ───────────────────────── Access control ─────────────────────────

class TestScopes:
    def test_scope_enforcement(self):
        read, write, score_only, admin = make_key("read"), make_key("write"), make_key("score"), make_key("admin")
        assert client.get("/v1/admin/rules", headers=read).status_code == 200
        assert client.put("/v1/admin/rules/high_amount_threshold", params={"new_value": "900000"}, headers=read).status_code == 403
        assert client.put("/v1/admin/rules/high_amount_threshold", params={"new_value": "900000"}, headers=write).status_code == 200
        assert client.post("/v1/admin/rules/reset", headers=write).status_code == 403
        assert client.post("/v1/admin/rules/reset", headers=admin).status_code == 200
        assert client.post("/v1/score", json=txn(), headers=score_only).status_code == 200
        assert client.post("/v1/score", json=txn(), headers=read).status_code == 403
        assert client.get("/v1/admin/overview", headers=score_only).status_code == 403
        assert client.get("/v1/admin/api-keys/", headers=write).status_code == 403
        who = client.get("/v1/auth/whoami", headers=score_only).json()
        assert who["scopes"] == ["score"] and who["kind"] == "api_key"


@pytest.fixture
def idp(monkeypatch):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    monkeypatch.setenv("OIDC_ISSUER", "https://idp.example.bank")
    monkeypatch.setenv("OIDC_AUDIENCE", "sentinel-console")
    monkeypatch.setenv("OIDC_PUBLIC_KEY", pem)

    def token(roles, aud="sentinel-console", name="Adaeze Okafor", exp=3600):
        claims = {"iss": "https://idp.example.bank", "aud": aud, "sub": "u-1", "name": name,
                  "roles": roles, "exp": int(time.time()) + exp}
        return {"Authorization": "Bearer " + jwt.encode(claims, key, algorithm="RS256")}
    return token


class TestSSO:
    def test_config_and_roles(self, idp):
        assert client.get("/v1/auth/config").json()["sso"]["enabled"] is True
        analyst = idp(["sentinel-analyst"])
        assert client.get("/v1/auth/whoami", headers=analyst).json()["name"] == "Adaeze Okafor"
        assert client.put("/v1/admin/rules/high_amount_threshold", params={"new_value": "900000"}, headers=analyst).status_code == 200
        assert client.get("/v1/admin/api-keys/", headers=analyst).status_code == 403
        assert client.get("/v1/admin/api-keys/", headers=idp(["sentinel-admin"])).status_code == 200

    def test_rejections(self, idp):
        assert client.get("/v1/admin/rules", headers=idp(["sentinel-analyst"], aud="other-app")).status_code == 403
        assert client.get("/v1/admin/rules", headers=idp(["marketing"])).status_code == 403
        assert client.get("/v1/admin/rules", headers=idp(["sentinel-analyst"], exp=-120)).status_code == 403

    def test_sso_identity_cannot_be_spoofed_in_audit(self, idp):
        inv_id = score(receiver_id="ACC999", amount=2_000_000)["investigation_id"]
        client.post(f"/v1/admin/cases/{inv_id}/resolve", params={"action": "DISMISS", "analyst_id": "someone-else"},
                    headers=idp(["sentinel-analyst"]))
        logs = client.get("/v1/admin/audit/", params={"action": "case_resolve"}, headers=MASTER).json()
        assert logs[0]["actor_id"] == "Adaeze Okafor"


# ───────────────────────── Audit chain ─────────────────────────

class TestAuditChain:
    def test_chain_verifies_and_detects_tampering(self):
        for v in ("800000", "850000"):
            client.put("/v1/admin/rules/high_amount_threshold", params={"new_value": v}, headers=MASTER)
        ok = client.get("/v1/admin/audit/verify", headers=MASTER).json()
        assert ok["valid"] and ok["checked"] >= 2

        from sqlmodel import Session, select
        from app.audit import AuditLog
        from app.database import engine
        with Session(engine) as s:
            first = s.exec(select(AuditLog).order_by(AuditLog.id)).first()
            first.details = '{"old": "1", "new": "2"}'
            first_id = first.id
            s.add(first); s.commit()
        bad = client.get("/v1/admin/audit/verify", headers=MASTER).json()
        assert bad["valid"] is False and bad["broken_at_id"] == first_id


# ───────────────────────── Attachments & tenants ─────────────────────────

class TestAttachments:
    def test_upload_download_and_limits(self, tmp_path, monkeypatch):
        import app.case_routes as cr
        monkeypatch.setattr(cr, "ATTACHMENT_DIR", tmp_path)
        case_id = client.post("/v1/cases/", params={"title": "Evidence case"}, headers=MASTER).json()["case_id"]
        up = client.post(f"/v1/cases/{case_id}/attachments", files={"file": ("../../statement.pdf", b"%PDF-1.4 x", "application/pdf")},
                         headers=MASTER)
        assert up.status_code == 201 and up.json()["filename"] == "statement.pdf"
        detail = client.get(f"/v1/cases/{case_id}", headers=MASTER).json()
        att = detail["attachments"][0]
        dl = client.get(f"/v1/cases/{case_id}/attachments/{att['id']}", headers=MASTER)
        assert dl.content == b"%PDF-1.4 x"
        assert client.post(f"/v1/cases/{case_id}/attachments", files={"file": ("x.exe", b"MZ", "application/x-msdownload")},
                           headers=MASTER).status_code == 415
        assert client.post("/v1/cases/CASE_NONE/attachments", files={"file": ("a.txt", b"a", "text/plain")},
                           headers=MASTER).status_code == 404


class TestTenants:
    def test_bootstrap_bank(self):
        assert client.post("/v1/tenant/banks", params={"bank_code": "058", "bank_name": "GTBank"},
                           headers=make_key("write")).status_code == 403
        r = client.post("/v1/tenant/banks", params={"bank_code": "058", "bank_name": "GTBank", "activate": True},
                        headers=MASTER)
        assert r.status_code == 201
        bank_key = {"X-Sentinel-Key": r.json()["api_key"]}
        banks = client.get("/v1/tenant/banks", headers=bank_key)
        assert banks.status_code == 200 and banks.json()["banks"][0]["bank_code"] == "058"
        assert client.post("/v1/tenant/banks", params={"bank_code": "058", "bank_name": "Dup"}, headers=MASTER).status_code == 409
        assert client.patch("/v1/tenant/banks/058/status", params={"status": "SUSPENDED"}, headers=MASTER).status_code == 200
        assert client.get("/v1/tenant/banks", headers=bank_key).status_code == 403
