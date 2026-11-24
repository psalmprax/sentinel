"""Chargebacks are stored per bank, follow their lifecycle, and refuse invalid transitions with proper errors."""
import os
import uuid

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)
MASTER = {"X-Sentinel-Key": os.environ["SENTINEL_API_KEY"]}


def bank_admin(tenant):
    r = client.post("/v1/admin/api-keys/", params={"name": f"adm-{tenant}", "scopes": "admin", "tenant_id": tenant},
                    headers=MASTER)
    return {"X-Sentinel-Key": r.json()["key"]}


def file(headers=MASTER, **overrides):
    params = {"transaction_id": f"TXN{uuid.uuid4().hex[:8]}", "card_scheme": "verve", "reason_code": "V01",
              "amount": 25_000, **overrides}
    return client.post("/v1/admin/chargebacks", params=params, headers=headers)


def test_lifecycle_is_stored_and_survives_a_fresh_service():
    r = file(card_scheme="Visa", reason_code="10.4", amount=50_000)
    assert r.status_code == 201, r.text
    cb = r.json()
    assert cb["status"] == "FIRST_CHARGEBACK" and cb["card_scheme"] == "visa" and cb["representment_deadline"]

    import app.chargeback as module
    assert not hasattr(module, "chargeback_manager")      # no in-process store left to lose
    assert client.get(f"/v1/admin/chargebacks/{cb['chargeback_id']}", headers=MASTER).json()["amount"] == 50_000

    rep = client.post(f"/v1/admin/chargebacks/{cb['chargeback_id']}/representment", headers=MASTER,
                      json={"evidence": {"receipt": "signed delivery note"}, "representment_amount": 50_000})
    assert rep.status_code == 200 and rep.json()["status"] == "REPRESENTMENT" and rep.json()["evidence_count"] == 1
    done = client.post(f"/v1/admin/chargebacks/{cb['chargeback_id']}/resolve", params={"winner": "ISSUER"},
                       headers=MASTER)
    assert done.status_code == 200 and done.json()["status"] == "WON_BY_ISSUER"
    assert [e["event"] for e in done.json()["timeline"]] == ["FIRST_CHARGEBACK", "REPRESENTMENT", "RESOLVED"]


def test_a_resolved_chargeback_cannot_be_resolved_again():
    cb = file().json()
    stats_before = client.get("/v1/admin/chargebacks", headers=MASTER).json()["stats"]
    assert client.post(f"/v1/admin/chargebacks/{cb['chargeback_id']}/resolve", params={"winner": "ACCEPTED"},
                       headers=MASTER).status_code == 200
    again = client.post(f"/v1/admin/chargebacks/{cb['chargeback_id']}/resolve", params={"winner": "ISSUER"},
                        headers=MASTER)
    assert again.status_code == 409
    stats = client.get("/v1/admin/chargebacks", headers=MASTER).json()["stats"]
    # recovered once, not twice
    assert round(stats["total_amount_recovered"] - stats_before["total_amount_recovered"], 2) == 25_000


def test_bad_requests_get_proper_status_codes():
    assert file(card_scheme="amex").status_code == 422
    cb = file().json()
    assert client.post(f"/v1/admin/chargebacks/{cb['chargeback_id']}/resolve", params={"winner": "SOMEONE"},
                       headers=MASTER).status_code == 422
    assert client.get("/v1/admin/chargebacks/CB-NOPE", headers=MASTER).status_code == 404
    assert client.post("/v1/admin/chargebacks/CB-NOPE/resolve", params={"winner": "ISSUER"},
                       headers=MASTER).status_code == 404


def test_ids_do_not_repeat():
    ids = {file().json()["chargeback_id"] for _ in range(5)}
    assert len(ids) == 5


def test_a_bank_sees_only_its_own_chargebacks():
    a, b = bank_admin(f"CA{uuid.uuid4().hex[:5]}"), bank_admin(f"CB{uuid.uuid4().hex[:5]}")
    cb = file(headers=a).json()
    assert client.get(f"/v1/admin/chargebacks/{cb['chargeback_id']}", headers=b).status_code == 404
    assert client.post(f"/v1/admin/chargebacks/{cb['chargeback_id']}/resolve", params={"winner": "ACQUIRER"},
                       headers=b).status_code == 404
    listed = client.get("/v1/admin/chargebacks", headers=b).json()
    assert cb["chargeback_id"] not in {c["chargeback_id"] for c in listed["chargebacks"]}
    assert listed["stats"]["total_filed"] == 0
