import pytest
from fastapi.testclient import TestClient
from app.main import app
import os

client = TestClient(app)
API_KEY = os.getenv("SENTINEL_API_KEY", "test-only-api-key")
HEADERS = {"X-Sentinel-Key": API_KEY}

def test_root():
    response = client.get("/")
    assert response.status_code == 200
    assert "SentinelNG Core" in response.json()["system"]

def test_health():
    response = client.get("/v1/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"

def test_ready_reports_dependency_state():
    response = client.get("/v1/ready")
    assert response.status_code in (200, 503)
    assert response.json()["status"] in ("ready", "degraded", "not_ready")
    assert "checks" in response.json()

def test_score_unauthorized():
    response = client.post("/v1/score", json={"transaction_id": "test"})
    assert response.status_code == 403

def test_score_authorized():
    payload = {
        "transaction_id": "TXN_TEST_123",
        "amount": 50000.0,
        "currency": "NGN",
        "sender_id": "SENDER_001",
        "receiver_id": "RECEIVER_001",
        "location": "Lagos, Nigeria",
        "channel": "WEB",
        "description": "Test scoring",
        "timestamp": "2024-03-20T10:00:00Z"
    }
    response = client.post("/v1/score", json=payload, headers=HEADERS)
    assert response.status_code == 200
    assert "risk_score" in response.json()
    assert response.json()["transaction_id"] == "TXN_TEST_123"

def test_investigate_authorized():
    response = client.get("/v1/investigate/TXN_TEST_123?score=15&flags=MULE_ACCOUNT", headers=HEADERS)
    assert response.status_code == 200
    assert "narrative" in response.json()
    assert response.json()["status"] == "COMPLETED"

def test_metrics():
    response = client.get("/metrics")
    assert response.status_code == 200
    assert "http_requests_total" in response.text

# Insider risk and login takeover: tests/test_v29_rebuilt_areas.py
