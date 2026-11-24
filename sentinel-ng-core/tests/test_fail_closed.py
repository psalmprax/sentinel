"""
Fail-closed behavior tests for de-faked integrations.

Covers: USSD velocity/IMSI, chain-analysis screening, KYC watchlist
screening (including live scoring-path wiring), federation request-reply,
the LSTM real-history endpoint, and gateway policy honesty.
"""
import json
import os

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.ussd_adapter import USSDAdapter
from app.crypto_monitor import CryptoScorer
from app.kyc_screening import kyc_service
from app.federation_service import FederationService
from app.models import Transaction

client = TestClient(app)
API_KEY = os.getenv("SENTINEL_API_KEY", "test-only-api-key")
HEADERS = {"X-Sentinel-Key": API_KEY}


# ──────────────────── USSD Adapter ────────────────────

def test_ussd_velocity_is_real_and_deterministic():
    adapter = USSDAdapter()
    results = [
        adapter.verify_ussd_session({"msisdn": "2348012345678"})
        for _ in range(6)
    ]
    # First five sessions stay under the default threshold of 5; the sixth crosses it.
    assert all("USSD_VELOCITY_STORM" not in r["flags"] for r in results[:5])
    assert "USSD_VELOCITY_STORM" in results[5]["flags"]
    assert results[5]["risk_score"] >= 30


def test_ussd_sim_swap_unavailable_when_provider_missing(monkeypatch):
    monkeypatch.setenv("USSD_IMSI_PROVIDER_URL", "")
    monkeypatch.setenv("USSD_IMSI_PROVIDER_API_KEY", "")
    adapter = USSDAdapter()
    result = adapter.verify_ussd_session({
        "msisdn": "2348098765432",
        "imsi": "432109876543210",
    })
    assert "SIM_SWAP_CHECK_UNAVAILABLE" in result["flags"]
    assert "SIM_SWAP_DETECTED" not in result["flags"]
    assert result["decision"] != "BLOCK"


def test_ussd_sim_swap_detected_on_registered_imsi_mismatch(monkeypatch):
    adapter = USSDAdapter()
    monkeypatch.setattr(adapter, "_get_registered_imsi", lambda msisdn: "111111111111111")
    result = adapter.verify_ussd_session({
        "msisdn": "2348000000000",
        "imsi": "222222222222222",
    })
    assert result["decision"] == "BLOCK"
    assert "SIM_SWAP_DETECTED" in result["flags"]
    assert result["risk_score"] >= 85


# ──────────────────── Crypto / Chain Analysis ────────────────────

def test_crypto_wallet_screening_fails_closed_without_provider(monkeypatch):
    monkeypatch.setattr(CryptoScorer, "__init__", lambda self: None)
    scorer = CryptoScorer.__new__(CryptoScorer)
    scorer.chain_provider_configured = False
    scorer.vasp_reputation = {}
    result = scorer.score_crypto_request({"wallet_address": "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", "asset": "BTC"})
    assert any(f.startswith("CHAIN_INTEL_UNAVAILABLE") for f in result["flags"])
    assert "SANCTIONED_WALLET_MATCH" not in result["flags"]


def test_crypto_static_rules_still_apply(monkeypatch):
    scorer = CryptoScorer.__new__(CryptoScorer)
    scorer.chain_provider_configured = False
    scorer.vasp_reputation = {}
    result = scorer.score_crypto_request({
        "wallet_address": "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
        "asset": "XMR",
        "vasp_jurisdiction": "IR",
    })
    assert "HIGH_RISK_CRYPTO_VASP" in result["flags"]
    assert "PRIVACY_ASSET_ANOMALY" in result["flags"]


def test_crypto_wallet_hit_from_provider(monkeypatch):
    class FakeResponse:
        status_code = 200
        def json(self):
            return {"is_sanctioned": True, "risk_score": 90}

    scorer = CryptoScorer.__new__(CryptoScorer)
    scorer.chain_provider_configured = True
    scorer.vasp_reputation = {}

    class FakeClient:
        def __init__(self, *a, **k):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
        def get(self, *a, **k):
            return FakeResponse()

    import app.crypto_monitor as cm
    monkeypatch.setattr(cm.httpx, "Client", FakeClient)
    monkeypatch.setattr(cm.cache, "get_json", lambda key: None)
    monkeypatch.setattr(cm.cache, "set_json", lambda *a, **k: True)

    result = scorer.score_crypto_request({"wallet_address": "bc1q9h7garjhj3hdfpwmdzhnuyc0ntvxlqk8qjg5ta", "asset": "BTC"})
    assert "SANCTIONED_WALLET_MATCH" in result["flags"]
    assert result["recommendation"] == "BLOCK"


# ──────────────────── KYC Screening + Scoring Path ────────────────────

def test_kyc_demo_watchlist_hits_in_development():
    result = kyc_service.screen_account("ACC-SANCTIONED-001")
    assert result.available is True
    assert result.is_sanctioned is True
    assert "SANCTIONS_HIT" in result.flags
    assert result.risk_boost >= 50


def test_kyc_unavailable_in_production(monkeypatch):
    from app import kyc_screening
    monkeypatch.setattr(kyc_screening, "_IS_PRODUCTION", True)
    monkeypatch.setattr(kyc_screening, "WATCHLISTS", {})
    monkeypatch.setattr(kyc_screening, "WATCHLIST_ERROR", "KYC_WATCHLIST_SOURCE_NOT_CONFIGURED")
    result = kyc_service.screen_transaction("S1", "R1")
    assert result.available is False
    assert "KYC_SCREENING_UNAVAILABLE" in result.flags
    assert result.risk_boost == 0


def test_scoring_path_applies_kyc_flags():
    payload = {
        "transaction_id": "TXN_KYC_WIRE_1",
        "amount": 1000.0,
        "currency": "NGN",
        "sender_id": "PLAIN_SENDER",
        "receiver_id": "ACC-SANCTIONED-001",
        "location": "Lagos",
        "channel": "WEB",
        "description": "payment",
        "timestamp": "2024-03-20T10:00:00Z",
    }
    response = client.post("/v1/score", json=payload, headers=HEADERS)
    assert response.status_code == 200
    body = response.json()
    assert "SANCTIONS_HIT" in body["flags"]
    assert body["risk_score"] >= 50


# ──────────────────── Federation Request-Reply ────────────────────

class _FakeBroker:
    def __init__(self, replies=None, connected=True):
        self.replies = replies or {}
        self._connected = connected
        self.subjects = []

    def is_connected(self):
        return self._connected

    async def request(self, subject, data, timeout_seconds=3.0):
        self.subjects.append(subject)
        reply = self.replies.get(subject)
        if reply is None:
            raise TimeoutError(subject)
        return reply


class _FakeNode:
    def __init__(self):
        pass


class _FakeBank:
    def __init__(self, bank_code):
        self.bank_code = bank_code


def _fake_session_with_nodes(codes):
    """Session stub whose exec returns (node, bank) tuples like the Bank join."""
    class _FakeExec:
        def all(self):
            return [(_FakeNode(), _FakeBank(code)) for code in codes]

    class _FakeSession:
        def exec(self, statement):
            return _FakeExec()

    return _FakeSession()


def test_federation_reports_unavailable_without_broker(monkeypatch):
    service = FederationService(broker=None)
    result = _run(service.query_account_cross_bank(
        _fake_session_with_nodes(["GTB"]), 1, "ACC_X", "ZENITH"
    ))
    assert result["status"] == "FEDERATION_UNAVAILABLE"
    assert result["mule_cluster_hits"] == 0
    assert "error" in result


def test_federation_skips_nodes_without_bank_code(monkeypatch):
    """Regression: nodes whose bank row lacks a code must not be silently
    counted as queried-and-unanswered; they are excluded before dispatch."""
    broker = _FakeBroker(connected=True)
    service = FederationService(broker=broker)

    class _BrokenExec:
        def all(self):
            return [(_FakeNode(), _FakeBank(None))]

    class _BrokenSession:
        def exec(self, statement):
            return _BrokenExec()

    result = _run(service.query_account_cross_bank(_BrokenSession(), 1, "ACC_X", "ZENITH"))
    assert result["banks_queried"] == 0
    assert broker.subjects == []


def test_federation_aggregates_peer_responses(monkeypatch):
    broker = _FakeBroker(replies={
        "federation.query.GTB": {"mule_cluster_hits": 2, "known_alerts": ["A1"]},
    })
    service = FederationService(broker=broker)

    result = _run(service.query_account_cross_bank(
        _fake_session_with_nodes(["GTB", "UBA"]), 1, "ACC_Y", "ZENITH"
    ))
    assert result["status"] == "COMPLETED"
    assert result["banks_responded"] == 1
    assert result["mule_cluster_hits"] == 2
    assert result["known_alerts"] == ["A1"]
    assert broker.subjects == ["federation.query.GTB", "federation.query.UBA"]


def test_federation_reports_no_responses_when_all_timeout():
    broker = _FakeBroker(connected=True)
    service = FederationService(broker=broker)

    result = _run(service.query_account_cross_bank(
        _fake_session_with_nodes(["GTB"]), 1, "ACC_Z", "ZENITH"
    ))
    assert result["status"] == "NO_FEDERATION_RESPONSES"


def _run(coro):
    import asyncio
    return asyncio.new_event_loop().run_until_complete(coro)


# ──────────────────── LSTM Real History Endpoint ────────────────────

def test_lstm_endpoint_requires_history():
    response = client.post("/v1/admin/ml/lstm/score?account_id=NO_HISTORY_ACC", headers=HEADERS)
    assert response.status_code == 422
    assert response.json()["detail"]["error"] == "INSUFFICIENT_TRANSACTION_HISTORY"


def test_lstm_endpoint_scores_real_history():
    for i in range(3):
        txn = {
            "transaction_id": f"TXN_LSTM_{i}",
            "amount": 5000.0 * (i + 1),
            "currency": "NGN",
            "sender_id": "LSTM_HISTORY_ACC",
            "receiver_id": f"RECV_{i}",
            "channel": ["WEB", "ATM", "MOBILE"][i],
            "timestamp": f"2024-03-2{i}T10:00:00Z",
        }
        resp = client.post("/v1/score", json=txn, headers=HEADERS)
        assert resp.status_code == 200

    response = client.post("/v1/admin/ml/lstm/score?account_id=LSTM_HISTORY_ACC", headers=HEADERS)
    assert response.status_code == 200
    body = response.json()
    assert body["account_id"] == "LSTM_HISTORY_ACC"
    assert body["sequence_size"] == 3
    assert "lstm_raw_output" in body
    assert "patterns_detected" in body
    assert "sequence_score" in body


# ──────────────────── Gateway Policy Honesty ────────────────────

def test_gateway_policy_result_is_not_a_backend_response():
    from app.api_gateway import APIGateway
    gateway = APIGateway()
    result = gateway.process_request("/v1/score", "POST", api_key=API_KEY)
    assert "routed_to" not in result
    assert "data" not in result
    assert result["policy_decision"] == "ACCEPTED"
