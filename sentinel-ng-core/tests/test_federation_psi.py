"""Bank-to-bank private set intersection over HTTP: a querier with its own secret scalar talks to a responder
(the app, through an in-process ASGI transport) with a different one."""
import asyncio
import base64
import json
import os
import time
import uuid

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session

from app import federation_psi as fp
from app.database import engine
from app.main import app

client = TestClient(app)
MASTER = {"X-Sentinel-Key": os.environ["SENTINEL_API_KEY"]}
SECRET = "s" * 40


@pytest.fixture
def federation(monkeypatch):
    monkeypatch.setenv("FEDERATION_MEMBER_ID", "BANKA")
    monkeypatch.setenv("FEDERATION_BANK_CODE", "EXBKNGLA")
    monkeypatch.setenv("FEDERATION_PSI_SCALAR", base64.b64encode(b"\x07" * 32).decode())
    monkeypatch.setenv("FEDERATION_PEERS", json.dumps({"BANKA": {"url": "http://bank-a", "secret": SECRET,
                                                                  "name": "Bank A"}}))
    fp._snapshot_cache.update(at=0.0, value=None)
    fp._limiter._calls.clear()
    monkeypatch.setattr(fp, "querier", fp.Querier(transport=httpx.ASGITransport(app=app)))
    yield
    fp._snapshot_cache.update(at=0.0, value=None)


def _confirmed_mule(account, bank_code="GTBINGLA", direction="outflow"):
    from app.models import InvestigationReport

    txn_id = f"T_{uuid.uuid4().hex[:10]}"
    r = client.post("/v1/score", headers=MASTER, json={
        "transaction_id": txn_id, "sender_id": f"C{uuid.uuid4().hex[:6]}", "receiver_id": account, "amount": 5000.0,
        "channel": "MOBILE", "timestamp": "2026-11-01T10:00:00Z", "receiver_bank_code": bank_code,
        "direction": direction})
    assert r.status_code == 200, r.text
    with Session(engine) as s:
        s.add(InvestigationReport(transaction_id=txn_id, narrative="Confirmed mule", liability_assignment="x",
                                  status="REVERSED_BY_ANALYST"))
        s.commit()


def test_membership_across_banks_without_revealing_accounts(federation):
    mule = f"ACC{uuid.uuid4().hex[:8]}"
    _confirmed_mule(mule)
    _confirmed_mule(f"OUR{uuid.uuid4().hex[:6]}", direction="inflow")      # our own customer: our bank code
    r = client.post("/v1/federation/check", params={"bank_code": "gtbingla", "account": mule.lower()}, headers=MASTER)
    assert r.status_code == 200, r.text
    assert r.json()["peers"] == {"BANKA": True} and r.json()["threat_level"] == "HIGH"
    clean = client.post("/v1/federation/check", params={"bank_code": "GTBINGLA", "account": "ACC-CLEAN-1"},
                        headers=MASTER).json()
    assert clean["peers"] == {"BANKA": False} and clean["threat_level"] == "LOW"
    # The snapshot carries only blinded points
    snap = json.dumps(fp._snapshot_cache["value"])
    assert mule not in snap and "GTBINGLA" not in snap


def test_peer_requests_must_be_signed_and_fresh(federation):
    path = "/v1/federation/psi/snapshot"
    assert client.get(path).status_code == 401
    good = fp.sign(SECRET, "BANKA", "GET", path, b"")
    assert client.get(path, headers=good).status_code == 200
    forged = fp.sign("x" * 40, "BANKA", "GET", path, b"")
    assert client.get(path, headers=forged).status_code == 401
    stale = fp.sign(SECRET, "BANKA", "GET", path, b"", timestamp=str(int(time.time()) - 3600))
    assert client.get(path, headers=stale).status_code == 401
    unknown = fp.sign(SECRET, "BANKZ", "GET", path, b"")
    assert client.get(path, headers=unknown).status_code == 401


def test_evaluate_is_rate_limited_and_validated(federation, monkeypatch):
    path = "/v1/federation/psi/evaluate"

    def call(elements):
        body = json.dumps({"elements": elements}).encode()
        return client.post(path, content=body, headers={**fp.sign(SECRET, "BANKA", "POST", path, body),
                                                        "Content-Type": "application/json"})
    point = base64.b64encode(fp.Scalar().blind("X:1")).decode()
    assert call([point]).status_code == 200
    assert call(["not-base64!"]).status_code == 422
    assert call([point] * 101).status_code == 422                  # batches are capped
    monkeypatch.setenv("FEDERATION_EVALUATE_PER_MINUTE", "3")
    fp._limiter._calls.clear()
    assert call([point] * 3).status_code == 200
    assert call([point]).status_code == 429


def test_an_unreachable_peer_is_reported_not_treated_as_clear(federation, monkeypatch):
    monkeypatch.setenv("FEDERATION_PEERS", json.dumps({
        "BANKA": {"url": "http://bank-a", "secret": SECRET},
        "BANKB": {"url": "http://bank-b-down", "secret": SECRET}}))

    async def router(request: httpx.Request):
        if request.url.host == "bank-b-down":
            raise httpx.ConnectError("unreachable")
        return await httpx.ASGITransport(app=app).handle_async_request(request)

    class Mixed(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request):
            return await router(request)
    monkeypatch.setattr(fp, "querier", fp.Querier(transport=Mixed()))
    result = client.post("/v1/federation/check", params={"bank_code": "B", "account": "1"}, headers=MASTER).json()
    assert result["peers"]["BANKB"] is None and result["unavailable"] == ["BANKB"]


def test_configuration_errors_in_production(monkeypatch):
    monkeypatch.setenv("ENV", "production")
    monkeypatch.setenv("FEDERATION_PEERS", json.dumps({"BANKB": {"url": "http://b", "secret": "short"}}))
    monkeypatch.delenv("FEDERATION_PSI_SCALAR", raising=False)
    errors = fp.configuration_errors()
    assert "FEDERATION_PEERS.BANKB.secret must be 32+ characters" in errors
    assert "FEDERATION_PEERS.BANKB.url must be https:// in production" in errors
    assert any("FEDERATION_PSI_SCALAR" in e for e in errors)


def test_reblinding_is_cached_per_snapshot_version(federation):
    q = fp.querier
    asyncio.run(q.check(["GTBINGLA:A1"]))
    version = q._reblinded["BANKA"][0]
    asyncio.run(q.check(["GTBINGLA:A2"]))
    assert q._reblinded["BANKA"][0] == version


def test_investigator_tool_includes_live_peer_answers(federation):
    from app.mpc_federation import MPCFederationService

    mule = f"ACC{uuid.uuid4().hex[:8]}"
    _confirmed_mule(mule)
    result = asyncio.run(MPCFederationService("BANKA").query_peer_banks(f"GTBINGLA:{mule}"))
    assert result["queried_banks"] == ["BANKA"]
    assert any(r["source"] == "BANKA" and r["result"] == "CONFIRMED_FRAUDSTER" for r in result["responses"])
    assert result["aggregated_result"] == "FRAUDSTER_DETECTED"
