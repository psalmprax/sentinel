"""3-D Secure risk-based authentication for the issuer's ACS: EMV AReq in, transStatus out."""
import os
import uuid

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)
MASTER = {"X-Sentinel-Key": os.environ["SENTINEL_API_KEY"]}


def areq(**overrides):
    body = {"threeDSServerTransID": str(uuid.uuid4()), "messageVersion": "2.2.0", "deviceChannel": "02",
            "messageCategory": "01", "acctNumber": "4111111111111111", "purchaseAmount": "1999",
            "purchaseCurrency": "978", "purchaseExponent": "2", "purchaseDate": "20260101103000",
            "merchantName": "Example Shop", "mcc": "5732", "merchantCountryCode": "276", "acquirerBIN": "412345",
            "acquirerMerchantID": "M-0001", "browserIP": "198.51.100.7", "browserUserAgent": "Mozilla/5.0",
            "browserLanguage": "de-DE", "cardholderName": "Jane Roe"}
    body.update(overrides)
    return body


def post(body):
    r = client.post("/v1/3ds/authentication-risk", json=body, headers=MASTER)
    assert r.status_code == 200, r.text
    return r.json()


def test_low_risk_browser_payment_is_frictionless():
    result = post(areq(purchaseCurrency="566", purchaseAmount="1500000"))      # NGN 15,000: the reporting currency
    assert result["transStatus"] == "Y" and result["transStatusReason"] is None
    assert result["sentinelAction"] == "APPROVE"


def test_foreign_currency_without_a_rate_is_challenged_not_guessed():
    result = post(areq(purchaseCurrency="116"))               # KHR: no test configures a riel rate
    assert result["transStatus"] == "C"
    assert "FX_RATE_UNAVAILABLE" in {r["code"] for r in result["reasonCodes"]}


def test_card_number_is_never_stored():
    from sqlmodel import Session, select

    from app.database import engine
    from app.models import Transaction

    body = areq()
    post(body)
    with Session(engine) as s:
        txn = s.exec(select(Transaction).where(Transaction.transaction_id == f"3DS-{body['threeDSServerTransID']}")).one()
    assert "4111111111111111" not in txn.model_dump_json()
    assert txn.sender_id.startswith("CARD-") and txn.currency == "EUR" and txn.amount == 19.99
    assert txn.receiver_country == "DE" and txn.channel == "CARD"


def test_merchant_flags_push_to_challenge_and_requestor_mandate_is_respected():
    risky = post(areq(purchaseCurrency="566", acctInfo={"suspiciousAccActivity": "02", "chAccAgeInd": "02", "shipAddressUsageInd": "01"},
                      billAddrCountry="276", shipAddrCountry="566"))
    codes = {r["code"] for r in risky["reasonCodes"]}
    assert {"3DS_SUSPICIOUS_ACCOUNT_ACTIVITY", "3DS_NEW_SHIPPING_ADDRESS", "3DS_BILLING_SHIPPING_COUNTRY_DIFFER"} <= codes
    assert risky["transStatus"] in ("C", "R") and risky["riskScore"] >= 60
    mandated = post(areq(purchaseCurrency="566", threeDSRequestorChallengeInd="04"))
    assert mandated["transStatus"] == "C"
    data_only = post(areq(purchaseCurrency="566", threeDSRequestorChallengeInd="06"))
    assert data_only["transStatus"] == "I"


def test_merchant_initiated_cannot_be_challenged():
    from app import threeds_rba
    from app.models import Action

    request = threeds_rba.AReq(**areq(deviceChannel="03"))
    assert threeds_rba.decide(40, Action.REVIEW.value, False, request) == {
        "transStatus": "N", "transStatusReason": "11", "note": "Merchant-initiated and not low risk"}
    assert threeds_rba.decide(5, Action.APPROVE.value, False, request)["transStatus"] == "Y"


def test_suspected_fraud_and_policy_refusals_are_rejected_with_reasons():
    from app import threeds_rba
    from app.models import Action

    request = threeds_rba.AReq(**areq())
    assert threeds_rba.decide(95, Action.FREEZE.value, False, request)["transStatusReason"] == "11"
    assert threeds_rba.decide(10, Action.APPROVE.value, True, request) == {
        "transStatus": "R", "transStatusReason": "12", "note": "A payment-control policy refuses this payment"}


def test_malformed_areqs_are_rejected():
    assert client.post("/v1/3ds/authentication-risk", json=areq(acctNumber="4111-1111"), headers=MASTER).status_code == 422
    for code in ("999", "000"):                               # XXX "no currency", and no such code
        assert client.post("/v1/3ds/authentication-risk", json=areq(purchaseCurrency=code),
                           headers=MASTER).status_code == 422
    assert client.post("/v1/3ds/authentication-risk", json=areq(deviceChannel="05"), headers=MASTER).status_code == 422


def test_production_needs_the_pan_key(monkeypatch):
    from fastapi import HTTPException

    from app import threeds_rba
    monkeypatch.setenv("ENV", "production")
    monkeypatch.delenv("THREEDS_PAN_KEY", raising=False)
    try:
        threeds_rba.pan_token("4111111111111111")
        raise AssertionError("expected 503")
    except HTTPException as exc:
        assert exc.status_code == 503
    monkeypatch.setenv("THREEDS_PAN_KEY", "p" * 40)
    first = threeds_rba.pan_token("4111111111111111")
    assert first == threeds_rba.pan_token("4111111111111111") and "4111" not in first
