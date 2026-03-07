
import pytest
from fastapi.testclient import TestClient
from app.main import app
import os

client = TestClient(app)

def test_diagnose_auth_and_ip():
    print("\n" + "="*50)
    print("BEGIN 403 DIAGNOSTIC")
    print("="*50)
    
    # Check Environment
    print(f"ENV: SENTINEL_API_KEY='{os.getenv('SENTINEL_API_KEY')}'")
    print(f"ENV: ENV='{os.getenv('ENV')}'")
    print(f"ENV: IP_ALLOWLIST='{os.getenv('IP_ALLOWLIST')}'")
    
    # 1. Test Root (Bypasses Key, hits IP Middleware)
    res_root = client.get("/")
    print(f"GET /: Status={res_root.status_code}")
    if res_root.status_code == 403:
        print(f"403 DETAIL (Root): {res_root.json()}")

    # 2. Test Scoring (Hits Key & IP Middleware)
    API_KEY = os.getenv("SENTINEL_API_KEY", "2348000000101")
    HEADERS = {"X-Sentinel-Key": API_KEY}
    payload = {
        "transaction_id": "DIAG_001",
        "amount": 100.0,
        "sender_id": "A",
        "receiver_id": "B",
        "channel": "WEB",
        "timestamp": "2026-03-07T02:00:00Z"
    }
    res_score = client.post("/v1/score", json=payload, headers=HEADERS)
    print(f"POST /v1/score (Key='{API_KEY}'): Status={res_score.status_code}")
    if res_score.status_code == 403:
        print(f"403 DETAIL (Score): {res_score.json()}")
        
    print("="*50)
    print("END 403 DIAGNOSTIC")
    print("="*50)
    assert res_root.status_code == 200
    assert res_score.status_code == 200
