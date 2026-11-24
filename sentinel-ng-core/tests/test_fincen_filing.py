"""FinCEN SAR: subjects from customer profiles stay schema-valid, and the preflight catches what BSA E-Filing
would reject."""
import base64
import os
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session

from app.database import engine
from app.fincen_preflight import configuration_errors, preflight
from app.main import app

client = TestClient(app)
MASTER = {"X-Sentinel-Key": os.environ["SENTINEL_API_KEY"]}
XSD = Path(__file__).parent / "schemas" / "fincen" / "EFL_SARXBatchSchema.xsd"
FILER = dict(FILER_TIN="384712956", TRANSMITTER_TCC="PTCC1234", FILER_NAME="Example Bank NA", CITY="Springfield",
             STATE="IL", ZIP="62701", STREET="1 Main St", PHONE="2175550100")


@pytest.fixture
def filer(monkeypatch):
    for k, v in FILER.items():
        monkeypatch.setenv(f"FINCEN_{k}", v)
    monkeypatch.setenv("CUSTOMER_DATA_KEYS", "k1:" + base64.b64encode(b"\x05" * 32).decode())


def _mule_case(account):
    from app.models import InvestigationReport

    txn_id = f"T_{uuid.uuid4().hex[:10]}"
    r = client.post("/v1/score", headers=MASTER, json={
        "transaction_id": txn_id, "sender_id": "VICTIM-1", "receiver_id": account, "amount": 9500.0,
        "currency": "USD", "channel": "ACH", "timestamp": "2026-10-01T10:00:00Z", "direction": "inflow"})
    assert r.status_code == 200, r.text
    with Session(engine) as s:
        s.add(InvestigationReport(transaction_id=txn_id, narrative="Our customer received scam proceeds.",
                                  liability_assignment="x", status="REVERSED_BY_ANALYST"))
        s.commit()
    return txn_id


def test_known_subject_is_written_from_the_profile_and_validates(filer):
    pytest.importorskip("lxml")
    from lxml import etree

    account = f"MULE{uuid.uuid4().hex[:8]}"
    _mule_case(account)
    profile = {"account": account, "account_type": "personal", "holder": {
        "first_name": "John", "middle_name": "Q", "last_name": "Doe", "gender": "M", "birth_date": "1990-02-03",
        "tax_number": "512-34-6789", "email": "jd@example.com", "phone": {"number": "+1 217 555 0199"},
        "address": {"line1": "9 Elm St", "city": "Peoria", "state": "IL", "postcode": "61602", "country": "US"},
        "identification": {"type": "drivers_licence", "number": "D1234567", "issue_country": "US"}}}
    assert client.put("/v1/admin/customer-profiles", headers=MASTER, json=[profile]).status_code == 200
    r = client.get("/v1/admin/regulatory/export", params={"format": "fincen"}, headers=MASTER)
    assert r.status_code == 200, r.text
    schema = etree.XMLSchema(etree.parse(str(XSD)))
    doc = etree.fromstring(r.content)
    assert schema.validate(doc), "\n".join(e.message for e in list(schema.error_log)[:8])
    ns = {"f": "www.fincen.gov/base"}
    subject = [p for p in doc.findall("f:Activity/f:Party", ns)
               if p.findtext("f:ActivityPartyTypeCode", namespaces=ns) == "33"
               and p.findtext("f:PartyName/f:RawEntityIndividualLastName", namespaces=ns) == "Doe"][0]
    assert subject.findtext("f:IndividualBirthDateText", namespaces=ns) == "19900203"
    assert subject.findtext("f:Address/f:RawZIPCode", namespaces=ns) == "61602"
    codes = {i.findtext("f:PartyIdentificationTypeCode", namespaces=ns) for i in subject.findall("f:PartyIdentification", ns)}
    assert codes == {"1", "5"}
    assert preflight(r.content) == []


def test_preflight_catches_what_bsa_efiling_rejects(filer, monkeypatch):
    _mule_case(f"MULE{uuid.uuid4().hex[:8]}")
    monkeypatch.setenv("FINCEN_FILER_TIN", "123456789")
    xml = client.get("/v1/admin/regulatory/export", params={"format": "fincen"}, headers=MASTER).content
    problems = preflight(xml)
    assert any("invalid TIN" in p for p in problems)
    bad = xml.replace(b'ActivityCount="', b'ActivityCount="9')
    assert any("ActivityCount" in p for p in preflight(bad))


def test_production_refuses_a_batch_that_would_be_rejected(filer, monkeypatch):
    _mule_case(f"MULE{uuid.uuid4().hex[:8]}")
    monkeypatch.setenv("FINCEN_FILER_TIN", "000000000")
    monkeypatch.setenv("ENV", "production")
    r = client.get("/v1/admin/regulatory/export", params={"format": "fincen"}, headers=MASTER)
    assert r.status_code == 503 and "FINCEN_FILER_TIN" in str(r.json())       # caught by the configuration gate


def test_configuration_errors(monkeypatch):
    for k in FILER:
        monkeypatch.delenv(f"FINCEN_{k}", raising=False)
    assert "FINCEN_TRANSMITTER_TCC" in configuration_errors()
    for k, v in FILER.items():
        monkeypatch.setenv(f"FINCEN_{k}", v)
    assert configuration_errors() == []
    monkeypatch.setenv("FINCEN_ZIP", "6270")
    assert configuration_errors() == ["FINCEN_ZIP (5 or 9 digits)"]
