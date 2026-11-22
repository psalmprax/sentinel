"""
Jurisdiction-pack tests.

Verifies that country rails are routed through the active pack, that
capability gaps return explicit 501s (never fabricated success), and that
the neutral endpoints map correctly onto the Nigeria adapters.
"""
import os

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.jurisdictions import get_jurisdiction, use_pack, _load_pack
from app.jurisdictions.base import JurisdictionPack

client = TestClient(app)
HEADERS = {"X-Sentinel-Key": os.getenv("SENTINEL_API_KEY", "test-only-api-key")}


@pytest.fixture(autouse=True)
def restore_default_pack():
    """Keep global pack state clean between tests."""
    original = get_jurisdiction()
    yield
    use_pack(original)


# ──────────────────── Registry ────────────────────

def test_default_pack_is_nigeria_with_all_capabilities():
    pack = get_jurisdiction()
    assert pack.code == "ng"
    assert pack.default_currency == "NGN"
    assert all(pack.capabilities.values())


def test_unknown_jurisdiction_rejected():
    with pytest.raises(ValueError, match="Unknown SENTINEL_JURISDICTION"):
        _load_pack("zz")


def test_empty_capability_pack_reports_gaps():
    pack = JurisdictionPack(code="xx", name="Testland", default_currency="USD")
    assert not any(pack.capabilities.values())


# ──────────────────── Discovery ────────────────────

def test_discovery_endpoint_reflects_active_pack():
    response = client.get("/v1/jurisdiction", headers=HEADERS)
    assert response.status_code == 200
    body = response.json()
    assert body["code"] == "ng"
    assert body["capabilities"]["identity_verification"] is True


# ──────────────────── Capability gaps → explicit 501 ────────────────────

class TestCapabilityGaps:
    def setup_method(self):
        use_pack(JurisdictionPack(code="xx", name="Testland", default_currency="USD"))

    def test_identity_verify_returns_501(self):
        r = client.post("/v1/identity/verify", json={"id_number": "123"}, headers=HEADERS)
        assert r.status_code == 501
        assert r.json()["detail"] == "NOT_SUPPORTED_IN_JURISDICTION"

    def test_fraud_lookup_returns_501(self):
        r = client.post("/v1/intel/fraud/lookup", json={"account": "ACC1"}, headers=HEADERS)
        assert r.status_code == 501

    def test_fraud_report_returns_501(self):
        payload = {"transaction_id": "T1", "amount": 10, "parties": {"sender": "A", "receiver": "B"}, "reason": "test"}
        r = client.post("/v1/intel/fraud/report", json=payload, headers=HEADERS)
        assert r.status_code == 501

    def test_name_inquiry_returns_501(self):
        r = client.get("/v1/payments/name-inquiry/0123456789", headers=HEADERS)
        assert r.status_code == 501

    def test_regulatory_export_returns_501(self):
        r = client.get("/v1/admin/regulatory/export", headers=HEADERS)
        assert r.status_code == 501

    def test_discovery_lists_missing_capabilities(self):
        body = client.get("/v1/jurisdiction", headers=HEADERS).json()
        assert all(enabled is False for enabled in body["capabilities"].values())


# ──────────────────── Nigeria pack delegation ────────────────────

@pytest.mark.asyncio
async def test_ng_identity_maps_bvn_result(monkeypatch):
    from app import nibss_adapter
    from app.nibss_adapter import BVNDetails, BVNVerificationResult

    async def fake_verify(bvn, fingerprint=None, face=None, phone=None):
        return BVNVerificationResult(
            is_verified=True,
            bvn_details=BVNDetails(
                bvn=bvn, first_name="Ada", last_name="Obi", date_of_birth="1990-01-01",
                phone_number="2348012345678", registration_date="2020-01-01",
                gender="F", nationality="NG", state_of_origin="Lagos", lga_of_origin="Ikeja",
            ),
            match_score=0.98,
        )

    monkeypatch.setattr(nibss_adapter.bvn_verifier, "verify", fake_verify)

    pack = get_jurisdiction()
    result = await pack.identity.verify_identity("22222222222")
    assert result.is_verified is True
    assert result.match_score == 0.98
    assert result.attributes["first_name"] == "Ada"


@pytest.mark.asyncio
async def test_ng_fraud_lookup_maps_flagged_fields(monkeypatch):
    from app import nibss_adapter
    from app.nibss_adapter import FraudCheckResult

    async def fake_lookup(account, include_history=False):
        return FraudCheckResult(is_blacklisted=True, fraud_type="MULE_ACCOUNT", report_count=3)

    monkeypatch.setattr(nibss_adapter.fraud_db, "lookup", fake_lookup)

    result = await get_jurisdiction().fraud_intel.fraud_lookup("ACC999")
    assert result.is_flagged is True
    assert result.category == "MULE_ACCOUNT"
    assert result.report_count == 3


@pytest.mark.asyncio
async def test_ng_unconfigured_nip_maps_to_unavailable(monkeypatch):
    from app import nibss_adapter

    async def fake_query(account_number, bank_code=None):
        return {"status": "NOT_CONFIGURED"}

    monkeypatch.setattr(nibss_adapter.nip_adapter, "query_account", fake_query)

    result = await get_jurisdiction().name_inquiry.confirm_name("0123456789")
    assert result.available is False
    assert result.error == "NAME_INQUIRY_PROVIDER_NOT_CONFIGURED"


# ──────────────────── Neutral endpoints on the live app ────────────────────

def test_identity_endpoint_end_to_end(monkeypatch):
    from app import nibss_adapter
    from app.nibss_adapter import BVNVerificationResult

    async def fake_verify(bvn, fingerprint=None, face=None, phone=None):
        return BVNVerificationResult(is_verified=True)

    monkeypatch.setattr(nibss_adapter.bvn_verifier, "verify", fake_verify)

    r = client.post("/v1/identity/verify", json={"id_number": "22222222222"}, headers=HEADERS)
    assert r.status_code == 200
    assert r.json()["is_verified"] is True


def test_regulatory_export_streams_csv(monkeypatch):
    from app import cbn_reporter

    monkeypatch.setattr(cbn_reporter, "generate_cbn_f102_csv", lambda session, start_date=None, end_date=None: "a,b\n1,2")

    r = client.get("/v1/admin/regulatory/export", headers=HEADERS)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/csv")
    assert "a,b" in r.text


def test_scoring_threshold_is_configurable():
    """Amount thresholds are market-configurable rules."""
    from app.scorers import Scorer
    from app.models import Transaction

    scorer = Scorer(mule_accounts=set(), blacklisted_locations=set())
    txn = Transaction(
        transaction_id="TXN_THRESH_1", amount=750.0, currency="USD",
        sender_id="S1", receiver_id="R1", channel="WEB", timestamp="2024-03-20T10:00:00Z",
    )
    # Default NGN thresholds: 750 is unremarkable.
    score_low, flags_low = scorer.calculate_risk(txn)
    assert "HIGH_VALUE_TRANSACTION" not in flags_low

    # A market with smaller denominations lowers the bar (SCORING_HIGH_VALUE_THRESHOLD seeds the
    # analyst-tunable high_amount_threshold rule).
    from app.rules_engine import defaults
    _, flags_high = scorer.calculate_risk(txn, rules={**defaults(), "high_amount_threshold": 500.0,
                                                      "medium_amount_threshold": 250.0})
    assert "HIGH_VALUE_TRANSACTION" in flags_high
