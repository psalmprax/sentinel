"""Behaviour decided when stage and master were merged (2.6).

Each test pins one reconciliation: where the two branches built the same capability
differently, the merged behaviour is the one asserted here.
"""
import asyncio
import os
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.main import app, broker
from app.database import engine
from app.models import EventOutbox

client = TestClient(app)
MASTER = {"X-Sentinel-Key": os.environ["SENTINEL_API_KEY"]}


def txn(**overrides):
    body = {"transaction_id": f"TXN_{uuid.uuid4().hex[:10]}", "sender_id": "CUST_M", "receiver_id": "SHOP_M",
            "amount": 15_000.0, "currency": "NGN", "channel": "MOBILE", "location": "Abuja",
            "timestamp": "2026-01-01T10:00:00Z"}
    body.update(overrides)
    return body


# ───────────────────────── Idempotent scoring ─────────────────────────

class TestIdempotentScoring:
    def test_retry_returns_stored_decision_without_rescoring(self):
        body = txn()
        first = client.post("/v1/score", json=body, headers=MASTER).json()
        retry = client.post("/v1/score", json=body, headers=MASTER)
        assert retry.status_code == 200 and retry.headers["Idempotent-Replayed"] == "true"
        assert retry.json()["id"] == first["id"]  # same stored assessment, not a second one
        assert [r["code"] for r in retry.json()["reason_codes"]] == [r["code"] for r in first["reason_codes"]]

    def test_reused_id_with_other_parties_conflicts(self):
        body = txn()
        assert client.post("/v1/score", json=body, headers=MASTER).status_code == 200
        r = client.post("/v1/score", json={**body, "receiver_id": "SOMEONE_ELSE"}, headers=MASTER)
        assert r.status_code == 409


# ───────────────────────── Event outbox ─────────────────────────

class TestEventOutbox:
    def _pending(self, subject):
        with Session(engine) as session:
            return session.exec(select(EventOutbox).where(EventOutbox.subject == subject,
                                                          EventOutbox.published_at.is_(None))).all()

    def test_event_is_kept_when_nats_is_down(self):
        subject = f"sentinel.test.{uuid.uuid4().hex[:8]}"
        assert not broker.is_connected()
        asyncio.run(broker.publish_event(subject, {"transaction_id": "T-OUTBOX"}))
        rows = self._pending(subject)
        assert len(rows) == 1 and '"T-OUTBOX"' in rows[0].payload

    def test_flush_delivers_in_order_and_marks_published(self, monkeypatch):
        subject = f"sentinel.test.{uuid.uuid4().hex[:8]}"
        for n in range(3):
            asyncio.run(broker.publish_event(subject, {"transaction_id": f"T{n}"}))
        sent = []

        async def fake_send(subj, data, spool_on_failure=True):
            if subj == subject:
                sent.append(data["transaction_id"])
            return True

        monkeypatch.setattr(broker, "is_connected", lambda: True)
        monkeypatch.setattr(broker, "_send", fake_send)
        asyncio.run(broker.flush_outbox())
        assert sent == ["T0", "T1", "T2"]
        assert self._pending(subject) == []

    def test_flush_stops_at_first_failure(self, monkeypatch):
        subject = f"sentinel.test.{uuid.uuid4().hex[:8]}"
        for n in range(2):
            asyncio.run(broker.publish_event(subject, {"transaction_id": f"F{n}"}))

        async def failing_send(subj, data, spool_on_failure=True):
            return subj != subject

        monkeypatch.setattr(broker, "is_connected", lambda: True)
        monkeypatch.setattr(broker, "_send", failing_send)
        asyncio.run(broker.flush_outbox())
        rows = self._pending(subject)
        assert len(rows) == 2 and rows[0].attempts == 1 and rows[1].attempts == 0

    def test_readiness_reports_backlog_and_stays_ready_without_nats(self):
        body = client.get("/v1/ready").json()
        assert body["status"] in ("ready", "degraded")
        assert body["checks"]["database"] is True and "outbox_backlog" in body


# ───────────────────────── No simulated success in production ─────────────────────────

class TestProductionNeverSimulates:
    def test_core_banking_reversal_refused_in_production(self, monkeypatch):
        from app.integrations import NotConfiguredError, core_banking

        monkeypatch.delenv("CORE_BANKING_URL", raising=False)
        monkeypatch.setenv("ENV", "production")
        with pytest.raises(NotConfiguredError):
            asyncio.run(core_banking.reverse("TXN-1", "fraud"))
        with pytest.raises(NotConfiguredError):
            asyncio.run(core_banking.restrict("ACC-1", "fraud"))

    def test_core_banking_simulates_outside_production(self, monkeypatch):
        from app.integrations import core_banking

        monkeypatch.delenv("CORE_BANKING_URL", raising=False)
        monkeypatch.setenv("ENV", "test")
        assert asyncio.run(core_banking.reverse("TXN-1", "fraud"))["simulated"] is True

    def test_sms_not_pretended_in_production(self, monkeypatch):
        from app.integrations import NotConfiguredError, sms_gateway

        for var in ("SMS_PROVIDER", "NOTIFICATION_PROVIDER_URL", "NOTIFICATIONS_ENABLED"):
            monkeypatch.delenv(var, raising=False)
        monkeypatch.setenv("ENV", "production")
        with pytest.raises(NotConfiguredError):
            asyncio.run(sms_gateway.send("08030000000", "test"))

    def test_bank_notification_service_is_an_sms_provider(self, monkeypatch):
        from app.integrations import sms_gateway

        monkeypatch.setenv("SMS_PROVIDER", "http")
        monkeypatch.setenv("NOTIFICATION_PROVIDER_URL", "https://notify.bank.example")
        monkeypatch.setenv("NOTIFICATION_PROVIDER_API_KEY", "k")
        assert sms_gateway.provider == "http"

    def test_failed_reversal_keeps_the_case_open(self, monkeypatch):
        from app.integrations import ProviderError
        from app import core_banking_adapter

        body = txn(amount=4_900_000.0, receiver_id="ACC999", description="urgent transfer immediately")
        assert client.post("/v1/score", json=body, headers=MASTER).status_code == 200
        cases = client.get("/v1/admin/cases", params={"status": "pending"}, headers=MASTER).json()["cases"]
        case = next(c for c in cases if c["transaction_id"] == body["transaction_id"])

        async def boom(*_a, **_k):
            raise ProviderError("core banking is down")

        monkeypatch.setattr(core_banking_adapter.core_adapter, "reverse_transaction", boom)
        r = client.post(f"/v1/admin/cases/{case['investigation_id']}/resolve", params={"action": "REVERSE"},
                        headers=MASTER)
        assert r.status_code == 502
        cases = client.get("/v1/admin/cases", params={"status": "pending"}, headers=MASTER).json()["cases"]
        assert any(c["investigation_id"] == case["investigation_id"] for c in cases)


# ───────────────────────── Credentials ─────────────────────────

class TestCredentials:
    def test_oauth_client_credentials_token_authenticates(self):
        created = client.post("/v1/oauth/clients", params={"name": "bank-int", "scopes": ["score"],
                                                           "grant_types": ["client_credentials"]},
                              headers=MASTER)
        assert created.status_code == 200, created.text
        c = created.json()
        tok = client.post("/v1/oauth/token", data={"grant_type": "client_credentials", "client_id": c["client_id"],
                                                   "client_secret": c["client_secret"]})
        assert tok.status_code == 200, tok.text
        bearer = {"Authorization": f"Bearer {tok.json()['access_token']}"}
        assert client.post("/v1/score", json=txn(), headers=bearer).status_code == 200
        # A score-only token cannot administer.
        assert client.get("/v1/admin/api-keys/", headers=bearer).status_code == 403

    def test_oauth_client_registration_needs_admin(self):
        from app.api_key_manager import api_key_manager

        writer = api_key_manager.create_key(name="writer", scopes=["write"])
        r = client.post("/v1/oauth/clients", params={"name": "x"}, headers={"X-Sentinel-Key": writer["key"]})
        assert r.status_code == 403
        api_key_manager.revoke_key(writer["key_id"])

    def test_revocation_beats_the_verification_cache(self):
        from app.api_key_manager import api_key_manager

        key = api_key_manager.create_key(name="cached", scopes=["score"])
        h = {"X-Sentinel-Key": key["key"]}
        assert client.post("/v1/score", json=txn(), headers=h).status_code == 200  # now cached
        api_key_manager.revoke_key(key["key_id"])
        assert client.post("/v1/score", json=txn(), headers=h).status_code == 403


# ───────────────────────── Model promotion ─────────────────────────

def test_model_governance_routes_do_not_shadow_the_registry():
    paths = set(app.openapi()["paths"])
    assert "/v1/admin/models/{version}/retire" in paths
    # 2.10: the legacy artifact lifecycle is gone; the registry is the only model path
    assert not [p for p in paths if p.startswith("/v1/admin/model-artifacts")]
    assert "/v1/admin/models/{record_id}/retire" not in paths
    # and so is its code: the registry's champion is the only model anywhere in the app
    import importlib.util
    for legacy in ("ml_pipeline", "ensemble_scorer", "feature_engineering", "model_governance"):
        assert importlib.util.find_spec(f"app.{legacy}") is None, legacy


def test_four_eyes_promotion_in_production(monkeypatch):
    from app.model_registry import ModelVersion, model_registry

    with Session(engine) as session:
        mv = ModelVersion(version=f"v-{uuid.uuid4().hex[:6]}", status="candidate", algorithm="logreg",
                          created_by="alice", metrics='{"gate": {"passed": true}}')
        session.add(mv)
        session.commit()
        version = mv.version
        monkeypatch.setenv("ENV", "production")
        with pytest.raises(PermissionError):
            model_registry.promote(session, version, "alice")
        assert model_registry.promote(session, version, "bob").status == "champion"
        model_registry.retire(session, version)
