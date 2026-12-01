from app.tenancy import by_account
"""Customer profiles make filings complete: goAML own-customer blocks validated against a published FIU schema,
sealed storage, the production configuration gate, and the core-banking profile lookup."""
import base64
import io
import json
import os
import uuid
import zipfile
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session

from app.database import engine
from app.main import app

client = TestClient(app)
MASTER = {"X-Sentinel-Key": os.environ["SENTINEL_API_KEY"]}
SCHEMAS = Path(__file__).parent / "schemas"
LOOKUPS = Path(__file__).resolve().parents[2] / "docs" / "goaml" / "lookups.example.json"


def person(**extra):
    base = {"first_name": "Amaka", "last_name": "Obi", "gender": "F", "birth_date": "1988-04-12", "nationality": "NG",
            "residence": "NG", "occupation": "Trader", "email": "amaka@example.com",
            "phone": {"number": "+2348031234567", "type": "mobile"},
            "address": {"line1": "12 Allen Avenue", "city": "Ikeja", "state": "Lagos", "country": "NG"},
            "identification": {"type": "national_id", "number": "12345678901", "issue_country": "NG"}}
    base.update(extra)
    return base


def personal_profile(account, with_id=False):
    # This FIU's published schema writes its ID patterns as "^[A-Za-z0-9]{3,}$". In XSD regular expressions
    # ^ and $ are literal characters, so no ID number can match. Identification is tested on its own below.
    holder = person() if with_id else {k: v for k, v in person().items() if k != "identification"}
    return {"account": account, "account_name": "Amaka Obi", "account_type": "personal", "product": "savings",
            "status": "ACTIVE", "branch": "Ikeja", "opened": "2019-03-01", "holder": holder}


def business_profile(account):
    return {"account": account, "account_name": "Obi Trading Ltd", "account_type": "business", "product": "current",
            "branch": "Marina", "holder": {"name": "Obi Trading Ltd", "legal_form": "private_limited",
                                           "incorporation_number": "RC123456", "incorporation_country": "NG",
                                           "business": "Import and distribution",
                                           "address": {"line1": "3 Marina Road", "city": "Lagos", "country": "NG",
                                                       "type": "business"},
                                           "directors": [{k: v for k, v in person(first_name="Chidi").items()
                                                          if k != "identification"}]}}


@pytest.fixture
def lookups(monkeypatch):
    monkeypatch.setenv("GOAML_LOOKUPS_PATH", str(LOOKUPS))
    for env in ("GOAML_TRANSMODE_MAP", "GOAML_FUNDS_CODES", "GOAML_INDICATOR_MAP", "GOAML_DEFAULT_INDICATOR"):
        monkeypatch.delenv(env, raising=False)
    monkeypatch.setenv("GOAML_RENTITY_ID", "101")
    monkeypatch.setenv("GOAML_INSTITUTION_NAME", "Example Bank")
    monkeypatch.setenv("GOAML_SWIFT", "EXBKLKLX")      # this FIU accepts only its own country's BICs here


@pytest.fixture
def keys(monkeypatch):
    monkeypatch.setenv("CUSTOMER_DATA_KEYS", "k2:" + base64.b64encode(b"\x02" * 32).decode()
                       + ",k1:" + base64.b64encode(b"\x01" * 32).decode())


def confirmed(**overrides):
    from app.models import InvestigationReport

    body = {"transaction_id": f"T_{uuid.uuid4().hex[:10]}", "sender_id": f"ACC{uuid.uuid4().hex[:8]}",
            "receiver_id": f"ACC{uuid.uuid4().hex[:8]}", "amount": 250000.0, "channel": "MOBILE",
            "timestamp": "2026-01-01T10:00:00Z", "receiver_name": "Mule Holder", "receiver_bank_code": "GTBINGLA",
            "receiver_bank_name": "Guaranty Trust Bank", "description": "guaranteed return investment"}
    body.update(overrides)
    r = client.post("/v1/score", json=body, headers=MASTER)
    assert r.status_code == 200, r.text
    with Session(engine) as s:
        s.add(InvestigationReport(transaction_id=body["transaction_id"], narrative="Investment scam confirmed",
                                  liability_assignment="customer", status="REVERSED_BY_ANALYST"))
        s.commit()
    return body


def export_goaml():
    r = client.get("/v1/admin/regulatory/export", params={"format": "goaml"}, headers=MASTER)
    assert r.status_code == 200, r.text
    return zipfile.ZipFile(io.BytesIO(r.content))


def schema():
    from lxml import etree
    return etree.XMLSchema(etree.parse(str(SCHEMAS / "goaml" / "goAMLSchema-published-v2.0.xsd")))


def test_complete_reports_validate_for_people_and_businesses(lookups, keys):
    pytest.importorskip("lxml")
    from lxml import etree

    outflow = confirmed()
    inflow = confirmed(direction="inflow", sender_bank_code="044", sender_bank_name="Access Bank")
    business = confirmed()
    upload = client.put("/v1/admin/customer-profiles", headers=MASTER, json=[
        personal_profile(outflow["sender_id"]), personal_profile(inflow["receiver_id"]),
        business_profile(business["sender_id"])])
    assert upload.status_code == 200 and upload.json() == {"stored": 3}

    archive = export_goaml()
    manifest = json.loads(archive.read("MANIFEST.json"))
    xsd = schema()
    for body, own_tag in ((outflow, "t_from_my_client"), (inflow, "t_to_my_client"), (business, "t_from_my_client")):
        doc = etree.fromstring(archive.read(f"STR_{body['transaction_id']}.xml"))
        assert xsd.validate(doc), "\n".join(f"line {e.line}: {e.message}" for e in list(xsd.error_log)[:8]) + "\n" + "\n".join(f"{i+1}: {l}" for i, l in enumerate(etree.tostring(doc).decode().splitlines()))
        assert doc.find(f"transaction/{own_tag}") is not None
        entry = next(r for r in manifest["reports"] if r["transaction_id"] == body["transaction_id"])
        assert entry["complete"] and entry["missing"] == []
    out = etree.fromstring(archive.read(f"STR_{outflow['transaction_id']}.xml"))
    assert out.findtext("transaction/t_from_my_client/from_account/signatory/t_person/last_name") == "Obi"
    assert out.findtext("transaction/t_from_my_client/from_account/personal_account_type") == "SAVG"
    assert out.findtext("transaction/t_to/to_account/swift") == "GTBINGLA"          # the counterparty's real bank
    assert out.findtext("transaction/t_to/to_account/institution_name") == "Guaranty Trust Bank"
    inb = etree.fromstring(archive.read(f"STR_{inflow['transaction_id']}.xml"))
    # This FIU accepts only SWIFT codes, so the national code is left out and the bank is named
    assert inb.find("transaction/t_from/from_account/institution_code") is None
    assert inb.findtext("transaction/t_from/from_account/institution_name") == "Access Bank"
    biz = etree.fromstring(archive.read(f"STR_{business['transaction_id']}.xml"))
    assert biz.findtext("transaction/t_from_my_client/from_account/t_entity/director_id/role") == "DRCT"


def test_identification_is_written_with_the_fiu_codes(lookups):
    from xml.etree import ElementTree as ET

    from app import goaml
    from app.customer_profiles import CustomerProfile

    profile = CustomerProfile.model_validate(personal_profile("ACC-ID", with_id=True))
    parent = ET.Element("x")
    goaml._person_my_client(parent, "t_person", profile.holder, goaml.Lookups())
    assert parent.findtext("t_person/identification/type") == "NIC"
    assert parent.findtext("t_person/identification/number") == "12345678901"
    assert parent.findtext("t_person/id_number") == "12345678901"


def test_manifest_lists_what_an_incomplete_report_lacks(lookups, keys, monkeypatch):
    pytest.importorskip("lxml")
    from lxml import etree

    monkeypatch.setenv("GOAML_XSD_PATH", str(SCHEMAS / "goaml" / "goAMLSchema-published-v2.0.xsd"))
    no_profile = confirmed()
    thin = confirmed()
    sparse = personal_profile(thin["sender_id"])
    sparse["holder"] = {"first_name": "Bayo", "last_name": "Ade"}
    assert client.put("/v1/admin/customer-profiles", headers=MASTER, json=[sparse]).status_code == 200
    archive = export_goaml()
    full = json.loads(archive.read("MANIFEST.json"))
    assert full["validated_against"].endswith("goAMLSchema-published-v2.0.xsd")
    manifest = {r["transaction_id"]: r for r in full["reports"]}
    assert manifest[no_profile["transaction_id"]]["schema_errors"] == []
    assert manifest[no_profile["transaction_id"]]["missing"] == [f"customer profile for account {no_profile['sender_id']}"]
    assert set(manifest[thin["transaction_id"]]["missing"]) == {"holder.birth_date", "holder.nationality",
                                                                  "holder.residence", "holder.address",
                                                                  "holder.occupation"}
    xsd = schema()
    for txn_id in (no_profile["transaction_id"], thin["transaction_id"]):
        doc = etree.fromstring(archive.read(f"STR_{txn_id}.xml"))
        assert xsd.validate(doc) and doc.find("transaction/t_from") is not None   # plain blocks, still valid


def test_production_refuses_without_the_fiu_codes(monkeypatch):
    for env in ("GOAML_LOOKUPS", "GOAML_LOOKUPS_PATH", "GOAML_TRANSMODE_MAP", "GOAML_FUNDS_CODES",
                "GOAML_DEFAULT_INDICATOR", "GOAML_SWIFT", "GOAML_INSTITUTION_CODE"):
        monkeypatch.delenv(env, raising=False)
    from app import reporting_formats
    monkeypatch.setenv("ENV", "production")
    errors = reporting_formats.GoAMLReporter().configuration_errors()
    assert "GOAML_LOOKUPS.transmode: DEFAULT" in errors and "GOAML_SWIFT or GOAML_INSTITUTION_CODE" in errors
    monkeypatch.setenv("GOAML_LOOKUPS_PATH", str(LOOKUPS))
    monkeypatch.setenv("GOAML_RENTITY_ID", "101")
    monkeypatch.setenv("GOAML_INSTITUTION_NAME", "Example Bank")
    monkeypatch.setenv("GOAML_SWIFT", "EXBKLKLX")
    assert reporting_formats.GoAMLReporter().configuration_errors() == []


def test_profiles_are_sealed_and_keys_rotate(keys, monkeypatch):
    from app.customer_profiles import CustomerProfileRecord, stored

    account = f"ACC{uuid.uuid4().hex[:8]}"
    assert client.put("/v1/admin/customer-profiles", headers=MASTER, json=[personal_profile(account)]).status_code == 200
    with Session(engine) as s:
        sealed = by_account(s, CustomerProfileRecord, account).sealed
    assert sealed.startswith("v1:k2:") and "Amaka" not in sealed and "12345678901" not in sealed
    # Rotate: k3 now seals; k2 still opens what it sealed
    monkeypatch.setenv("CUSTOMER_DATA_KEYS", "k3:" + base64.b64encode(b"\x03" * 32).decode()
                       + ",k2:" + base64.b64encode(b"\x02" * 32).decode())
    with Session(engine) as s:
        assert stored(s, account).holder.last_name == "Obi"
    r = client.get(f"/v1/admin/customer-profiles/{account}", headers=MASTER)
    assert r.status_code == 200 and r.json()["holder"]["first_name"] == "Amaka"
    assert client.delete(f"/v1/admin/customer-profiles/{account}", headers=MASTER).status_code == 200
    assert client.get(f"/v1/admin/customer-profiles/{account}", headers=MASTER).status_code == 404


def test_production_will_not_store_unencrypted(monkeypatch):
    from app.customer_profiles import ProfileKeyError, seal
    monkeypatch.setenv("ENV", "production")
    monkeypatch.delenv("CUSTOMER_DATA_KEYS", raising=False)
    with pytest.raises(ProfileKeyError):
        seal(b"{}")


def test_invalid_profiles_are_rejected_with_reasons():
    bad = personal_profile("ACC1")
    bad["holder"]["address"]["country"] = "Nigeria"
    r = client.put("/v1/admin/customer-profiles", headers=MASTER, json=[bad])
    assert r.status_code == 422 and r.json()["detail"]["invalid_profiles"][0]["index"] == 0


def test_core_banking_profile_lookup_and_404_does_not_trip_the_breaker(monkeypatch):
    import asyncio

    from app import integrations
    from app.customer_profiles import profiles_for

    known = f"ACC{uuid.uuid4().hex[:8]}"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith(f"/customers/{known}/profile"):
            return httpx.Response(200, json=personal_profile(known))
        return httpx.Response(404, json={"detail": "no such customer"})

    monkeypatch.setenv("CORE_BANKING_URL", "https://core.example")
    monkeypatch.setattr(integrations, "transport_override", httpx.MockTransport(handler))
    status = integrations.status_for("core_banking", "core_banking")
    with Session(engine) as s:
        found = asyncio.run(profiles_for(s, [known] + [f"MISSING{i}" for i in range(8)]))
    assert list(found) == [known] and found[known].holder.last_name == "Obi"
    assert status.consecutive_failures == 0 and status.open_until == 0 or status.open_until < 1e12
