"""Identity numbers and phone numbers outside Nigeria: validation, E.164, and onboarding with them."""
import os
import uuid

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.national_ids import TYPES, validate
from app.phones import e164

client = TestClient(app)
MASTER = {"X-Sentinel-Key": os.environ["SENTINEL_API_KEY"]}


@pytest.mark.parametrize("id_type,number,expected", [
    ("NG_BVN", "222 111 33344", "22211133344"),
    ("GH_GHANA_CARD", "gha 123456789 0", "GHA-123456789-0"),
    ("KE_NATIONAL_ID", "12345678", "12345678"),
    ("KE_KRA_PIN", "A123456789Z", "A123456789Z"),
    ("ZA_ID", "800101 5009 087", "8001015009087"),
    ("EG_NATIONAL_ID", "29001011234567", "29001011234567"),
    ("TZ_NIDA", "19900101-12345-00001-23", "19900101123450000123"),
    ("RW_NID", "1199080012345678", "1199080012345678"),
    ("BR_CPF", "529.982.247-25", "52998224725"),
    ("MX_CURP", "HEGG560427MVZRRL04", "HEGG560427MVZRRL04"),
    ("US_SSN", "123-45-6789", "123456789"),
    ("UK_NINO", "AB 12 34 56 C", "AB123456C"),
    ("IN_PAN", "abcde1234f", "ABCDE1234F"),
])
def test_valid_numbers_are_normalised(id_type, number, expected):
    assert validate(id_type, number)[1] == expected


@pytest.mark.parametrize("id_type,number", [
    ("ZA_ID", "8001015009088"),          # Luhn digit wrong
    ("ZA_ID", "8013015009087"),          # month 13
    ("EG_NATIONAL_ID", "29001019934567"),  # governorate 99
    ("EG_NATIONAL_ID", "49001011234567"),  # century digit 4
    ("BR_CPF", "529.982.247-26"),
    ("BR_CPF", "111.111.111-11"),
    ("MX_CURP", "HEGG560427MVZRRL05"),
    ("US_SSN", "666-45-6789"),
    ("US_SSN", "900-45-6789"),
    ("UK_NINO", "GB123456C"),
    ("GH_GHANA_CARD", "GHA-12345678-0"),
    ("TZ_NIDA", "19901301123450000123"),  # month 13
    ("NG_BVN", "1234"),
])
def test_invalid_numbers_are_refused(id_type, number):
    with pytest.raises(ValueError):
        validate(id_type, number)


def test_raw_aadhaar_is_refused_and_a_vault_key_is_required():
    with pytest.raises(ValueError, match="Data Vault"):
        validate("IN_AADHAAR", "234567890123")
    with pytest.raises(ValueError, match="Data Vault"):
        validate("IN_AADHAAR_REF", "234567890123")
    assert validate("IN_AADHAAR_REF", "vault-ref-8f2a91c4")[1] == "vault-ref-8f2a91c4"


def test_passport_needs_a_country():
    with pytest.raises(ValueError, match="id_country"):
        validate("PASSPORT", "A1234567")
    assert validate("PASSPORT", "a1234567", "sn")[1:] == ("A1234567", "SN")


def test_every_type_is_listed_with_its_checks():
    r = client.get("/v1/identity/id-types", headers=MASTER)
    assert r.status_code == 200, r.text
    listed = {t["id_type"] for t in r.json()["id_types"]}
    assert listed == set(TYPES)


@pytest.mark.parametrize("number,region,expected", [
    ("0803 123 4567", "NG", "+2348031234567"),
    ("+234 803 123 4567", "ZA", "+2348031234567"),      # international form ignores the home country
    ("024 412 3456", "GH", "+233244123456"),
    ("0712 345678", "KE", "+254712345678"),
    ("072 123 4567", "ZA", "+27721234567"),
    ("77 123 45 67", "SN", "+221771234567"),
    ("(11) 91234-5678", "BR", "+5511912345678"),
    ("07911 123456", "GB", "+447911123456"),
])
def test_phones_become_e164(number, region, expected):
    assert e164(number, region) == expected


def test_unparseable_phone_falls_back_to_digits():
    assert e164("12", "NG") == "12"
    assert e164("") == ""


def _onboard(body):
    base = {"email": "user@example.com", "device_id": f"D-{uuid.uuid4().hex[:8]}", "ip_address": "102.89.0.1"}
    return client.post("/v1/identity/onboard", headers=MASTER, json={**base, **body})


def test_onboarding_with_a_south_african_id_and_repeat_detection(monkeypatch):
    monkeypatch.setenv("BANK_COUNTRY", "ZA")
    yy = 70 + uuid.uuid4().int % 29
    stem = f"{yy:02d}0101{uuid.uuid4().int % 10000:04d}08"
    za = next(stem + str(d) for d in range(10) if validate_ok("ZA_ID", stem + str(d)))
    phone = f"082{uuid.uuid4().int % 10**7:07d}"
    first = _onboard({"id_type": "ZA_ID", "id_number": za, "phone": phone})
    assert first.status_code == 200, first.text
    body = first.json()
    assert body["id_type"] == "ZA_ID" and body["identity_verified"] is False
    assert not any(f.startswith("BVN_") for f in body["flags"])
    for _ in range(2):
        last = _onboard({"id_type": "ZA_ID", "id_number": za, "phone": phone}).json()
    assert "IDENTITY_REPEAT_OPENINGS" in last["flags"]
    # The same number written internationally by another identity is the same phone
    other = _onboard({"id_type": "PASSPORT", "id_number": f"P{uuid.uuid4().int % 10**7:07d}", "id_country": "MZ",
                      "phone": "+27 " + phone[1:]}).json()
    assert "PHONE_SHARED_IDENTITIES" in other["flags"]
    assert "IDENTITY_NOT_VERIFIABLE_HERE:PASSPORT" in other["flags"]


def validate_ok(id_type, number):
    try:
        validate(id_type, number)
        return True
    except ValueError:
        return False


def test_onboarding_refuses_bad_or_missing_identity():
    assert _onboard({"phone": "0803"}).status_code == 422
    r = _onboard({"id_type": "BR_CPF", "id_number": "111.111.111-11", "phone": "11912345678"})
    assert r.status_code == 422 and "CPF" in r.text
    assert _onboard({"id_type": "IN_AADHAAR", "id_number": "234567890123", "phone": "9876543210"}).status_code == 422


def test_bvn_alone_still_works():
    r = _onboard({"bvn": "2" + str(uuid.uuid4().int)[:10], "phone": "08031234567"})
    assert r.status_code == 200 and r.json()["id_type"] == "NG_BVN"


def test_block_list_matches_a_phone_in_either_form(monkeypatch):
    from app.lists import normalise

    monkeypatch.setenv("BANK_COUNTRY", "GH")
    assert normalise("phone", "0244123456") == normalise("phone", "+233 24 412 3456") == "+233244123456"


def test_onboarding_needs_a_valid_key():
    r = client.post("/v1/identity/onboard", headers={"X-Sentinel-Key": "wrong"}, json={
        "bvn": "22211133344", "email": "a@example.com", "phone": "0803", "device_id": "d", "ip_address": "1.1.1.1"})
    assert r.status_code in (401, 403)
