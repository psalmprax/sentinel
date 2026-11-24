"""Mapping-driven core banking: the bank's own paths and field names, checked against a mock API."""
import json
import os

import httpx
import pytest
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)
MASTER = {"X-Sentinel-Key": os.environ["SENTINEL_API_KEY"]}
TEMPLATE = os.path.join(os.path.dirname(__file__), "..", "..", "docs", "core-banking", "mapping.template.json")


@pytest.fixture
def core(monkeypatch, tmp_path):
    from app import integrations

    calls = []

    def bank_api(request: httpx.Request) -> httpx.Response:            # the bank's middleware, mocked
        calls.append((request.method, request.url.path, request.content and json.loads(request.content)))
        if request.url.path == "/esb/customers/by-account/0123456789":
            return httpx.Response(200, json={"data": {
                "accountNumber": "0123456789", "accountCategory": "personal", "firstName": "Ada", "lastName": "Obi",
                "dateOfBirth": "1991-04-02", "gender": "F", "mobileNumber": "+2348031234567",
                "emailAddress": "ada@example.com", "idType": "passport", "idNumber": "A1234567",
                "idIssuingCountry": "NG", "address": {"street": "4 Marina", "city": "Lagos", "state": "LA",
                                                     "countryCode": "NG"}}})
        if request.url.path.startswith("/esb/customers/by-account/"):
            return httpx.Response(404, json={"error": "not found"})
        if request.url.path.endswith("/restrictions"):
            return httpx.Response(201, json={"data": {"referenceNumber": "PND-778"}})
        return httpx.Response(500)

    monkeypatch.setattr(integrations, "transport_override", httpx.MockTransport(bank_api))
    monkeypatch.setenv("CORE_BANKING_URL", "https://bank.example/esb")
    monkeypatch.setenv("CORE_BANKING_MAPPING", os.path.abspath(TEMPLATE))
    return calls


def test_template_is_valid_and_covers_every_operation(core):
    r = client.get("/v1/admin/integrations/core-banking/mapping", headers=MASTER).json()
    assert r["problems"] == [] and all(r["operations_mapped"].values())


def test_profile_and_contact_come_from_the_banks_own_fields(core):
    r = client.post("/v1/admin/integrations/core-banking/test", headers=MASTER,
                    json={"operation": "profile", "account_id": "0123456789"})
    assert r.status_code == 200, r.text
    holder = r.json()["result"]["holder"]
    assert holder["first_name"] == "Ada" and holder["address"]["city"] == "Lagos"
    assert holder["identification"]["number"] == "A1234567"
    missing = client.post("/v1/admin/integrations/core-banking/test", headers=MASTER,
                          json={"operation": "profile", "account_id": "999"})
    assert missing.json()["found"] is False


def test_restriction_uses_the_mapped_path_and_body(core):
    import asyncio

    from app.integrations import core_banking

    result = asyncio.run(core_banking.restrict("0123456789", "suspected mule"))
    assert result["reference"] == "PND-778" and not result["simulated"]
    method, path, body = core[-1]
    assert (method, path) == ("POST", "/esb/accounts/0123456789/restrictions")
    assert body == {"accountNumber": "0123456789", "restrictionType": "PND", "narration": "suspected mule"}


def test_mapping_problems_are_reported(monkeypatch, tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"operations": {"restrict": {"method": "FETCH", "path": "accounts/{acct}"},
                                              "teleport": {"method": "GET", "path": "/x"}}}))
    monkeypatch.setenv("CORE_BANKING_MAPPING", str(bad))
    problems = client.get("/v1/admin/integrations/core-banking/mapping", headers=MASTER).json()["problems"]
    assert any("teleport" in p for p in problems) and any("method" in p for p in problems)
    assert any("path must start" in p for p in problems) and any("acct" in p for p in problems)
