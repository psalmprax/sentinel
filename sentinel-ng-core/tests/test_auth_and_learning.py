"""
Auth upgrade (managed per-client keys) and realtime learning loop tests.
"""
import os

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.api_key_manager import api_key_manager

client = TestClient(app)
HEADERS = {"X-Sentinel-Key": os.getenv("SENTINEL_API_KEY", "test-only-api-key")}


def _txn_payload(txn_id="TXN_AUTH_1"):
    return {
        "transaction_id": txn_id, "amount": 1000.0, "currency": "NGN",
        "sender_id": "S1", "receiver_id": "R1", "channel": "WEB",
        "timestamp": "2024-03-20T10:00:00Z",
    }


class TestManagedApiKeys:
    def test_managed_key_authenticates_scoring(self):
        created = api_key_manager.create_key(name="bank-a", tenant_id="T1", scopes=["read", "write"])
        r = client.post("/v1/score", json=_txn_payload("TXN_AUTH_MGD"), headers={"X-Sentinel-Key": created["key"]})
        assert r.status_code == 200
        # Cleanup so cache doesn't leak across tests
        api_key_manager.revoke_key(created["key_id"])

    def test_revoked_key_rejected(self):
        created = api_key_manager.create_key(name="bank-b", scopes=["read"])
        key, key_id = created["key"], created["key_id"]
        assert client.post("/v1/score", json=_txn_payload("TXN_AUTH_R1"), headers={"X-Sentinel-Key": key}).status_code == 200
        api_key_manager.revoke_key(key_id)
        r = client.post("/v1/score", json=_txn_payload("TXN_AUTH_R2"), headers={"X-Sentinel-Key": key})
        assert r.status_code == 403

    def test_read_scope_blocked_from_administering_keys(self):
        created = api_key_manager.create_key(name="limited", scopes=["read"])
        r = client.post("/v1/admin/api-keys/?name=escalation", headers={"X-Sentinel-Key": created["key"]})
        assert r.status_code == 403
        assert r.json()["detail"] == "SCOPE_REQUIRED:admin"

    def test_admin_scope_can_administer_keys(self):
        admin = api_key_manager.create_key(name="key-admin", scopes=["read", "write", "admin"])
        r = client.post("/v1/admin/api-keys/?name=child-key&scopes=read",
                        headers={"X-Sentinel-Key": admin["key"]})
        assert r.status_code == 200
        api_key_manager.revoke_key(r.json()["key_id"])

    def test_master_key_still_works_and_garbage_rejected(self):
        assert client.get("/v1/jurisdiction", headers=HEADERS).status_code == 200
        assert client.get("/v1/jurisdiction", headers={"X-Sentinel-Key": "sk_bogus"}).status_code in (403,)


class TestRealtimeLearningLoop:
    def test_promotion_updates_serving_model_and_persists(self, monkeypatch, tmp_path):
        """A promoted challenger must be the model the scorer actually serves."""
        from app import ml_pipeline, realtime_trainer as rt_module

        # Isolate persistence location for this test run.
        monkeypatch.setattr(ml_pipeline, "MODEL_PATH", tmp_path / "m.pkl")
        monkeypatch.setattr(ml_pipeline, "METADATA_PATH", tmp_path / "meta.json")

        rt = rt_module.RealtimeTrainer()
        assert rt.trainer is ml_pipeline.fraud_trainer  # serving singleton shared

        features_list = [
            {name: float((i * 3 + j) % 7) / 7.0 for j, name in enumerate(ml_pipeline.FEATURE_NAMES)}
            for i in range(60)
        ]
        labels = [i % 2 for i in range(60)]
        for f, l in zip(features_list, labels):
            rt.add_labeled_sample(f, bool(l))
        result = rt.retrain(force=True)

        assert result["status"] == "success"
        if result["promoted"]:
            assert ml_pipeline.fraud_trainer.data_source == "realtime_feedback"
            # Persisted artifact carries provenance too.
            import pickle
            with open(tmp_path / "m.pkl", "rb") as fh:
                assert pickle.load(fh)["data_source"] == "realtime_feedback"

    def test_buffer_threshold_schedules_background_retrain(self, monkeypatch):
        from app import realtime_trainer as rt_module

        rt = rt_module.RealtimeTrainer()
        monkeypatch.setattr(rt, "batch_size", 3)
        calls = {"n": 0}

        def fake_retrain(force=False):
            calls["n"] += 1
            return {"status": "success"}

        monkeypatch.setattr(rt, "retrain", fake_retrain)
        outcomes = []
        for i in range(3):
            outcomes.append(rt.add_labeled_sample({"f": float(i)}, i % 2 == 0))

        assert outcomes[-1] is not None and outcomes[-1]["status"] in ("scheduled", "skipped_retrain_in_progress")
        deadline = __import__("time").monotonic() + 5
        while calls["n"] == 0 and __import__("time").monotonic() < deadline:
            __import__("time").sleep(0.05)
        assert calls["n"] >= 1
        assert rt.is_retraining is False