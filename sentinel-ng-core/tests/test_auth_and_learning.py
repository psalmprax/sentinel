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
        created = api_key_manager.create_key(name="bank-a", tenant_id="T1", scopes=["score", "read"])
        r = client.post("/v1/score", json=_txn_payload("TXN_AUTH_MGD"), headers={"X-Sentinel-Key": created["key"]})
        assert r.status_code == 200
        # Cleanup so cache doesn't leak across tests
        api_key_manager.revoke_key(created["key_id"])

    def test_revoked_key_rejected(self):
        created = api_key_manager.create_key(name="bank-b", scopes=["score"])
        key, key_id = created["key"], created["key_id"]
        assert client.post("/v1/score", json=_txn_payload("TXN_AUTH_R1"), headers={"X-Sentinel-Key": key}).status_code == 200
        api_key_manager.revoke_key(key_id)
        r = client.post("/v1/score", json=_txn_payload("TXN_AUTH_R2"), headers={"X-Sentinel-Key": key})
        assert r.status_code == 403

    def test_read_scope_blocked_from_administering_keys(self):
        created = api_key_manager.create_key(name="limited", scopes=["read"])
        r = client.post("/v1/admin/api-keys/?name=escalation", headers={"X-Sentinel-Key": created["key"]})
        assert r.status_code == 403
        assert "'admin' permission" in r.json()["detail"]

    def test_admin_scope_can_administer_keys(self):
        admin = api_key_manager.create_key(name="key-admin", scopes=["read", "write", "admin"])
        r = client.post("/v1/admin/api-keys/?name=child-key&scopes=read",
                        headers={"X-Sentinel-Key": admin["key"]})
        assert r.status_code == 201
        api_key_manager.revoke_key(r.json()["key_id"])

    def test_master_key_still_works_and_garbage_rejected(self):
        assert client.get("/v1/jurisdiction", headers=HEADERS).status_code == 200
        assert client.get("/v1/jurisdiction", headers={"X-Sentinel-Key": "sk_bogus"}).status_code in (403,)


