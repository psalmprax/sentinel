"""Integration tests for the analyst console API and the hardened core flows."""
import os
import uuid

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.main import app

client = TestClient(app)
API_KEY = os.environ["SENTINEL_API_KEY"]
H = {"X-Sentinel-Key": API_KEY}


def txn(**overrides):
    body = {
        "transaction_id": f"TXN_{uuid.uuid4().hex[:10]}",
        "sender_id": "ACC_SENDER",
        "receiver_id": "ACC_RECEIVER",
        "amount": 25_000.0,
        "currency": "NGN",
        "channel": "MOBILE",
        "location": "Lagos",
        "timestamp": "2026-01-01T10:00:00Z",
    }
    body.update(overrides)
    return body


def score(**overrides):
    response = client.post("/v1/score", json=txn(**overrides), headers=H)
    assert response.status_code == 200, response.text
    return response.json()


# ───────────────────────────── Scoring ─────────────────────────────

class TestScoring:
    def test_retry_replays_the_original_decision(self):
        body = txn()
        first = client.post("/v1/score", json=body, headers=H)
        assert first.status_code == 200
        retry = client.post("/v1/score", json=body, headers=H)
        assert retry.status_code == 200
        assert retry.headers.get("Idempotent-Replayed") == "true"
        assert retry.json()["risk_score"] == first.json()["risk_score"]
        assert retry.json()["recommended_action"] == first.json()["recommended_action"]

    def test_reused_id_for_a_different_payment_returns_409(self):
        body = txn()
        assert client.post("/v1/score", json=body, headers=H).status_code == 200
        dup = client.post("/v1/score", json={**body, "amount": body["amount"] + 1}, headers=H)
        assert dup.status_code == 409
        assert "already been scored" in dup.json()["detail"]

    def test_negative_amount_rejected(self):
        assert client.post("/v1/score", json=txn(amount=-5), headers=H).status_code == 422

    def test_markup_is_stripped_not_entity_encoded(self):
        body = txn(sender_id="<b>R&D</b>")
        assert client.post("/v1/score", json=body, headers=H).status_code == 200
        items = client.get("/v1/admin/transactions", params={"q": "R&D"}, headers=H).json()["items"]
        assert items and items[0]["sender_id"] == "R&D"

    def test_velocity_limit_flag(self):
        client.put("/v1/admin/rules/max_transactions_per_window", params={"new_value": "2"}, headers=H)
        flags = [score(sender_id="VELO_1")["flags"] for _ in range(3)]
        assert "VELOCITY_LIMIT_EXCEEDED" not in flags[1]
        assert "VELOCITY_LIMIT_EXCEEDED" in flags[2]

    def test_frozen_sender_is_blocked(self):
        assert client.post("/v1/account/FROZEN_1/freeze", headers=H).status_code == 200
        result = score(sender_id="FROZEN_1")
        assert result["risk_score"] == 100
        assert result["recommended_action"] == "ACCOUNT_FREEZE"
        assert "ACCOUNT_LOCKED" in result["flags"]

        assert client.post("/v1/account/FROZEN_1/unfreeze", headers=H).status_code == 200
        assert "ACCOUNT_LOCKED" not in score(sender_id="FROZEN_1")["flags"]

    def test_auto_freeze_when_enabled(self):
        client.put("/v1/admin/rules/auto_freeze_enabled", params={"new_value": "true"}, headers=H)
        result = score(sender_id="AUTO_F", receiver_id="ACC999", amount=2_000_000)
        assert result["risk_level"] == "CRITICAL"
        frozen = client.get("/v1/admin/accounts/frozen", headers=H).json()["accounts"]
        assert any(a["account_id"] == "AUTO_F" for a in frozen)


# ───────────────────────────── Rules ─────────────────────────────

class TestRules:
    def test_rules_have_type_metadata(self):
        rules = {r["rule_key"]: r for r in client.get("/v1/admin/rules", headers=H).json()["rules"]}
        assert rules["high_amount_threshold"]["type"] == "number"
        assert rules["auto_freeze_enabled"]["type"] == "boolean"
        assert rules["velocity_window_hours"]["type"] == "integer"

    @pytest.mark.parametrize("key,value", [
        ("high_amount_threshold", "lots"),
        ("auto_freeze_enabled", "maybe"),
        ("velocity_window_hours", "1.5"),
        ("mfa_threshold_score", "150"),
    ])
    def test_invalid_values_rejected(self, key, value):
        response = client.put(f"/v1/admin/rules/{key}", params={"new_value": value}, headers=H)
        assert response.status_code == 422

    def test_cross_field_ordering_enforced(self):
        response = client.put("/v1/admin/rules/review_threshold_score", params={"new_value": "90"}, headers=H)
        assert response.status_code == 422
        assert "thresholds must stay in order" in response.json()["detail"]

    def test_threshold_change_takes_effect_and_is_audited(self):
        before = score(amount=800_000)
        assert "HIGH_VALUE_TRANSACTION" not in before["flags"]

        # medium (500k) must stay <= high, so 200k is rejected but 750k is accepted
        assert client.put("/v1/admin/rules/high_amount_threshold", json={"value": 200000},
                          headers=H).status_code == 422
        r = client.put("/v1/admin/rules/high_amount_threshold", json={"value": 750000}, headers=H)
        assert r.status_code == 200 and r.json()["new_value"] == "750000"
        assert "HIGH_VALUE_TRANSACTION" in score(amount=800_000)["flags"]

        logs = client.get("/v1/admin/audit/", params={"action": "rule_update"}, headers=H).json()
        assert any(entry["resource_id"] == "high_amount_threshold" for entry in logs)

    def test_reset_restores_defaults(self):
        client.put("/v1/admin/rules/high_amount_threshold", params={"new_value": "1"}, headers=H)
        assert client.post("/v1/admin/rules/reset", headers=H).status_code == 200
        rules = {r["rule_key"]: r for r in client.get("/v1/admin/rules", headers=H).json()["rules"]}
        assert rules["high_amount_threshold"]["rule_value"] == "1000000"

    def test_unknown_rule_404(self):
        assert client.put("/v1/admin/rules/nope", params={"new_value": "1"}, headers=H).status_code == 404


# ───────────────────────────── Investigations ─────────────────────────────

class TestInvestigations:
    def _make_case(self):
        t = score(receiver_id="ACC999", amount=2_000_000)
        report = client.get(f"/v1/investigate/{t['transaction_id']}", headers=H).json()
        return report["id"]

    def test_case_listing_includes_risk_context(self):
        inv_id = self._make_case()
        cases = client.get("/v1/admin/cases", params={"status": "pending"}, headers=H).json()["cases"]
        case = next(c for c in cases if c["investigation_id"] == inv_id)
        assert case["risk_level"] == "CRITICAL"
        assert "KNOWN_MULE_NETWORK_LINK" in case["flags"]
        assert case["is_resolved"] is False

    def test_resolve_is_idempotent(self):
        inv_id = self._make_case()
        first = client.post(f"/v1/admin/cases/{inv_id}/resolve",
                            params={"action": "DISMISS", "resolution_notes": "ok"}, headers=H)
        assert first.status_code == 200
        second = client.post(f"/v1/admin/cases/{inv_id}/resolve",
                             params={"action": "REVERSE", "resolution_notes": "again"}, headers=H)
        assert second.status_code == 409

    def test_invalid_action_rejected(self):
        inv_id = self._make_case()
        r = client.post(f"/v1/admin/cases/{inv_id}/resolve", params={"action": "DELETE"}, headers=H)
        assert r.status_code == 422

    def test_investigate_uses_stored_assessment(self):
        t = score(receiver_id="ACC999", amount=2_000_000)
        report = client.get(f"/v1/investigate/{t['transaction_id']}", headers=H).json()
        assert report["id"] is not None


# ───────────────────────────── Console feeds ─────────────────────────────

class TestConsoleFeeds:
    def test_overview_shape(self):
        score()
        score(receiver_id="ACC999", amount=2_000_000)
        data = client.get("/v1/admin/overview", headers=H).json()
        assert data["transactions"]["total"] >= 2
        assert data["transactions"]["elevated"] >= 1
        assert set(data["risk_distribution"]) == {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
        assert len(data["hourly"]) == 24
        assert any(f["flag"] == "KNOWN_MULE_NETWORK_LINK" for f in data["top_flags"])

    def test_transactions_filter_and_search(self):
        score(sender_id="SEARCH_ME")
        score(receiver_id="ACC999", amount=2_000_000)
        crit = client.get("/v1/admin/transactions", params={"risk_level": "critical"}, headers=H).json()
        assert crit["items"] and all(i["risk_level"] == "CRITICAL" for i in crit["items"])
        found = client.get("/v1/admin/transactions", params={"q": "SEARCH_ME"}, headers=H).json()
        assert found["total"] == 1
        assert client.get("/v1/admin/transactions", params={"risk_level": "x"}, headers=H).status_code == 422

    def test_metrics_fall_back_to_database(self):
        score()
        summary = client.get("/v1/metrics/summary", headers=H).json()
        assert summary["source"] in {"redis", "database"}
        trends = client.get("/v1/metrics/fraud-trends", params={"days": 3}, headers=H).json()
        assert len(trends) == 3


# ───────────────────────────── Cases ─────────────────────────────

class TestCaseManagement:
    def test_full_lifecycle(self):
        created = client.post("/v1/cases/", params={"title": "Mule ring", "priority": "high"}, headers=H)
        assert created.status_code == 201
        case_id = created.json()["case_id"]

        assert client.get("/v1/cases/stats/summary", headers=H).json()["total"] == 1
        assert client.post(f"/v1/cases/{case_id}/comments", json={"author": "ana", "content": "Looking"},
                           headers=H).status_code == 201
        patched = client.patch(f"/v1/cases/{case_id}", params={"status": "in_progress", "assigned_to": "ana"},
                               headers=H).json()["case"]
        assert patched["status"] == "in_progress" and patched["assigned_to"] == "ana"
        unlabelled = client.patch(f"/v1/cases/{case_id}", params={"resolution": "Closed ring"}, headers=H)
        assert unlabelled.status_code == 422                       # an outcome is required to resolve
        resolved = client.patch(f"/v1/cases/{case_id}", params={"resolution": "Closed ring",
                                                                "outcome": "fraud_confirmed"}, headers=H).json()
        assert resolved["case"]["status"] == "resolved"
        detail = client.get(f"/v1/cases/{case_id}", headers=H).json()
        assert detail["comments"][0]["content"] == "Looking"

    def test_errors(self):
        assert client.get("/v1/cases/CASE_NOPE", headers=H).status_code == 404
        assert client.get("/v1/cases/", params={"status": "bogus"}, headers=H).status_code == 422
        assert client.post("/v1/cases/CASE_NOPE/comments", json={"author": "a", "content": "b"},
                           headers=H).status_code == 404


# ───────────────────────────── API keys ─────────────────────────────

class TestManagedApiKeys:
    def test_issue_use_rotate_revoke(self):
        issued = client.post("/v1/admin/api-keys/", params={"name": "pos-gw", "scopes": "read,score"}, headers=H)
        assert issued.status_code == 201
        key = issued.json()["key"]
        assert client.get("/v1/admin/rules", headers={"X-Sentinel-Key": key}).status_code == 200

        rotated = client.post(f"/v1/admin/api-keys/{issued.json()['key_id']}/rotate", headers=H).json()
        assert client.get("/v1/admin/rules", headers={"X-Sentinel-Key": key}).status_code == 403
        new_key = rotated["key"]
        assert client.get("/v1/admin/rules", headers={"X-Sentinel-Key": new_key}).status_code == 200

        assert client.delete(f"/v1/admin/api-keys/{rotated['key_id']}", headers=H).status_code == 200
        assert client.get("/v1/admin/rules", headers={"X-Sentinel-Key": new_key}).status_code == 403

    def test_bad_scope_and_tampered_key(self):
        assert client.post("/v1/admin/api-keys/", params={"name": "x1", "scopes": "root"},
                           headers=H).status_code == 422
        issued = client.post("/v1/admin/api-keys/", params={"name": "x2"}, headers=H).json()
        tampered = issued["key"][:-1] + ("0" if issued["key"][-1] != "0" else "1")
        assert client.get("/v1/admin/rules", headers={"X-Sentinel-Key": tampered}).status_code == 403


# ───────────────────────────── WebSockets ─────────────────────────────

class TestDashboardSocket:
    def test_requires_key(self):
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect("/ws/dashboard") as ws:
                ws.receive_json()

    def test_receives_scored_transactions(self):
        with client.websocket_connect(f"/ws/dashboard?key={API_KEY}") as ws:
            ws.send_text("ping")
            assert ws.receive_text() == "pong"
            t = score()
            event = ws.receive_json()
            assert event["type"] == "TRANSACTION_SCORED"
            assert event["transaction_id"] == t["transaction_id"]


# ───────────────────────────── IP allowlist ─────────────────────────────

class TestIpAllowlistHardening:
    def _request(self, client_host, xff=None):
        from starlette.requests import Request

        headers = [(b"x-forwarded-for", xff.encode())] if xff else []
        return Request({"type": "http", "headers": headers, "client": (client_host, 1234)})

    def test_spoofed_forwarded_header_ignored_by_default(self, monkeypatch):
        from app.ip_allowlist import IPAllowlist

        monkeypatch.delenv("TRUSTED_PROXY_HOPS", raising=False)
        assert IPAllowlist().get_client_ip(self._request("203.0.113.9", "10.0.0.1")) == "203.0.113.9"

    def test_rightmost_hop_used_behind_proxy(self, monkeypatch):
        from app.ip_allowlist import IPAllowlist

        monkeypatch.setenv("TRUSTED_PROXY_HOPS", "1")
        ip = IPAllowlist().get_client_ip(self._request("172.18.0.5", "10.0.0.1, 198.51.100.7"))
        assert ip == "198.51.100.7"

    def test_unknown_client_fails_closed(self):
        from app.ip_allowlist import IPAllowlist

        allow = IPAllowlist()
        allow.allowlist = ["10.0.0.0/8"]
        assert allow.is_allowed("unknown") is False
