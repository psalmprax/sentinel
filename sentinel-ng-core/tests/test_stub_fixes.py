"""
Stub-fix regression tests: real signals into sub-scorers, voiceprint
enrollment, IP-intel/onboarding-burst detection, and honest federation
response binding.
"""
import json
import os

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.models import Transaction
from app.scorers import Scorer

client = TestClient(app)
HEADERS = {"X-Sentinel-Key": os.getenv("SENTINEL_API_KEY", "test-only-api-key")}


def _txn(**overrides) -> Transaction:
    base = {
        "transaction_id": "TXN_STUB_1",
        "sender_id": "S1",
        "receiver_id": "R1",
        "amount": 1000.0,
        "currency": "NGN",
        "channel": "WEB",
        "timestamp": "2024-03-20T10:00:00Z",
    }
    base.update(overrides)
    return Transaction(**base)


@pytest.fixture()
def clean_scorer():
    return Scorer(mule_accounts=set(), blacklisted_locations=set())


# ──────────────────── Fix 1: no fabricated inputs to sub-scorers ────────────────────

class TestRealSignalWiring:
    def test_onboarding_without_video_signals_skips_deepfake_check(self, clean_scorer):
        score, flags = clean_scorer.calculate_risk(_txn(channel="MOBILE_ONBOARDING"))
        assert "FACIAL_LANDMARK_INSTABILITY_DETECTED" not in flags
        assert "GAN_GENERATED_TEXTURE_PATTERN" not in flags

    @pytest.mark.experimental
    def test_onboarding_with_real_jitter_signal_fires(self, clean_scorer):
        _, flags = clean_scorer.calculate_risk(_txn(
            channel="MOBILE_ONBOARDING",
            video_facial_jitter=0.9,
            video_blink_rate_bpm=12.0,
        ))
        assert "FACIAL_LANDMARK_INSTABILITY_DETECTED" in flags

    def test_crypto_privacy_coin_needs_real_asset(self, clean_scorer):
        # Without an asset signal the privacy-coin rule must NOT assume BTC.
        _, flags = clean_scorer.calculate_risk(_txn(description="buy crypto now"))
        assert "PRIVACY_ASSET_ANOMALY" not in flags

    def test_crypto_privacy_coin_detected_when_declared(self, clean_scorer):
        _, flags = clean_scorer.calculate_risk(_txn(description="crypto transfer", crypto_asset="XMR"))
        assert "PRIVACY_ASSET_ANOMALY" in flags

    def test_terminal_without_tenure_does_not_invent_bust_out(self, clean_scorer):
        # Previously every terminal got tenure_days=1; bust-out required a
        # fabricated brand-new terminal plus volume.
        _, flags = clean_scorer.calculate_risk(_txn(channel="POS", terminal_id="T1", amount=900000))
        assert "MERCHANT_BUST_OUT_PATTERN" not in flags

    def test_terminal_tenure_respected_when_supplied(self, clean_scorer):
        # A one-day-old terminal taking a reportable amount (NGN 5,000,000) within the hour
        _, flags = clean_scorer.calculate_risk(_txn(
            channel="POS", terminal_id="T2", amount=6_000_000, terminal_tenure_days=1,
        ))
        assert "MERCHANT_BUST_OUT_PATTERN" in flags
        _, flags = clean_scorer.calculate_risk(_txn(
            channel="POS", terminal_id="T3", amount=900_000, terminal_tenure_days=1,
        ))
        assert "MERCHANT_BUST_OUT_PATTERN" not in flags


# ──────────────────── Fix 2: voiceprint enrollment ────────────────────

class TestVoiceEnrollment:
    ACCOUNT = "VOICE_ENROLL_ACC"

    def _enroll(self, hash_value):
        r = client.post(
            f"/v1/biometrics/voice/enroll?account_id={self.ACCOUNT}&voiceprint_hash={hash_value}",
            headers=HEADERS,
        )
        assert r.status_code == 200

    def test_enroll_endpoint_stores_voiceprint(self):
        self._enroll("deadbeef" * 4)
        from app.voice_biometrics import voice_scorer
        assert voice_scorer._get_stored_voiceprint(self.ACCOUNT) == "deadbeef" * 4

    def test_mismatch_detected_against_enrolled_voiceprint(self):
        from app.voice_biometrics import voice_scorer
        self._enroll("aaaa" * 8)
        result = voice_scorer.analyze_voice_sample(self.ACCOUNT, {"voiceprint_hash": "bbbb" * 8})
        assert "SPEAKER_IDENTITY_MISMATCH" in result["flags"]
        assert result["risk_score"] >= 60

    def test_matching_voiceprint_passes(self):
        from app.voice_biometrics import voice_scorer
        self._enroll("cccc" * 8)
        result = voice_scorer.analyze_voice_sample(self.ACCOUNT, {"voiceprint_hash": "cccc" * 8})
        assert "SPEAKER_IDENTITY_MISMATCH" not in result["flags"]

    def test_unenrolled_account_reports_unavailable_not_match(self):
        from app.voice_biometrics import voice_scorer
        result = voice_scorer.analyze_voice_sample("NEVER_ENROLLED_ACC", {"voiceprint_hash": "dddd" * 8})
        assert "SPEAKER_IDENTITY_MISMATCH" not in result["flags"]
        assert "VOICE_SPEAKER_CHECK_UNAVAILABLE" in result["flags"]

    def test_no_longer_derives_voiceprint_from_account_id(self):
        """The old stub was md5('voice:'+account_id); that must be gone."""
        from app.voice_biometrics import voice_scorer
        import hashlib
        legacy = hashlib.md5(f"voice:{self.ACCOUNT}".encode()).hexdigest()[:16]
        assert voice_scorer._get_stored_voiceprint(self.ACCOUNT) != legacy or \
            voice_scorer._get_stored_voiceprint(self.ACCOUNT) is None


# ──────────────────── Fix 3: IP intel + onboarding burst ────────────────────

class TestIdentityInfrastructure:
    @pytest.mark.asyncio
    async def test_ip_intel_unconfigured_is_explicit(self, monkeypatch):
        from app import identity_scorer as mod
        monkeypatch.setattr(mod, "IP_INTEL_API_URL", "")
        verdict = await mod.identity_scorer._check_ip_intel("8.8.8.8")
        assert verdict["available"] is False
        assert verdict["error"] == "IP_INTEL_PROVIDER_NOT_CONFIGURED"

    @pytest.mark.asyncio
    async def test_private_ip_short_circuits(self):
        from app.identity_scorer import identity_scorer
        verdict = await identity_scorer._check_ip_intel("10.1.2.3")
        assert verdict["available"] is False
        assert verdict["error"] == "IP_PRIVATE_RANGE"

    @pytest.mark.asyncio
    async def test_vpn_flagged_via_provider(self, monkeypatch):
        from app import identity_scorer as mod

        class FakeResponse:
            status_code = 200
            def json(self):
                return {"is_vpn": True}

        class FakeClient:
            def __init__(self, *a, **k): pass
            async def __aenter__(self): return self
            async def __aexit__(self, *a): return False
            async def get(self, *a, **k): return FakeResponse()

        monkeypatch.setattr(mod.httpx, "AsyncClient", FakeClient)
        monkeypatch.setattr(mod, "IP_INTEL_API_URL", "https://ipintel.example")
        monkeypatch.setattr(mod, "IP_INTEL_API_KEY", "k")

        verdict = await mod.identity_scorer._check_ip_intel("8.8.4.4")
        assert verdict["available"] is True
        assert verdict["anonymous"] is True

    @pytest.mark.asyncio
    async def test_dead_substring_check_gone_and_provider_wired(self, monkeypatch):
        """An IP containing 'VPN' text must no longer trigger the flag by itself."""
        from app import identity_scorer as mod
        monkeypatch.setattr(mod, "IP_INTEL_API_URL", "")
        score, flags, _ = await mod.identity_scorer.score_onboarding(
            bvn="12345678901", email="a@b.com", phone="2348000000000",
            device_id="d1", ip_address="VPN_PROXY_HOSTNAME",
        )
        assert "ANONYMOUS_IP_SOURCE" not in flags
        assert any(f.startswith("IP_INTEL_UNAVAILABLE") for f in flags)

    @pytest.mark.asyncio
    async def test_onboarding_burst_detected_after_threshold(self, monkeypatch):
        from app.identity_scorer import identity_scorer
        ip = f"203.0.113.{id(object()) % 250}"  # unique-ish per run
        results = [
            await identity_scorer.score_onboarding(
                bvn="12345678901", email="x@example.com", phone="2348000000001",
                device_id=f"d{i}", ip_address=ip,
            )
            for i in range(7)
        ]
        assert all("ONBOARDING_VELOCITY_BURST" not in flags for _, flags, _ in results[:5])
        assert all("ONBOARDING_VELOCITY_BURST" in flags for _, flags, _ in results[5:])


# ──────────────────── Fix 4: honest federation response binding ────────────────────

class TestFederationBinding:
    def _service_and_query(self):
        from app.mpc_federation import MPCFederationService, QueryType
        service = MPCFederationService(my_bank_code="SENTINEL")
        query = service.create_query("GTB", QueryType.FRAUDSTER_CHECK, "ACC999")
        return service, query

    def test_demo_lookup_is_deterministic_not_random(self):
        service, query = self._service_and_query()
        answers = {
            service.process_query(query, "GTB", account_identifier="ACC999").commitment_response
            for _ in range(5)
        }
        assert answers == {"1"}  # ACC999 is a confirmed fraudster in the demo store

    def test_unknown_account_resolves_clear_not_random(self):
        service, query = self._service_and_query()
        response = service.process_query(query, "GTB", account_identifier="UNKNOWN_XYZ")
        assert response.commitment_response == "0"

    def test_production_refuses_lookup(self, monkeypatch):
        from app.mpc_federation import MPCFederationService, QueryType
        monkeypatch.setenv("ENV", "production")
        service = MPCFederationService(my_bank_code="SENTINEL")
        query = service.create_query("GTB", QueryType.FRAUDSTER_CHECK, "ACC999")
        with pytest.raises(RuntimeError):
            service.process_query(query, "GTB", account_identifier="ACC999")

    def test_hmac_binding_detects_tampering(self, monkeypatch):
        from app.mpc_federation import FederationResponseBinder
        monkeypatch.setenv("FEDERATION_RESPONSE_SECRET", "s" * 32)

        proof = FederationResponseBinder.generate_proof("commitment-abc", False)
        assert FederationResponseBinder.verify_proof(proof, "commitment-abc", False)

        forged = dict(proof)
        forged["result_bit"] = "1"  # attacker flips CLEAR → FRAUDSTER
        assert not FederationResponseBinder.verify_proof(forged, "commitment-abc", True)

    def test_verify_response_rejects_flipped_result(self, monkeypatch):
        from app.mpc_federation import MPCFederationService, QueryType
        monkeypatch.setenv("FEDERATION_RESPONSE_SECRET", "s" * 32)
        service, query = self._service_and_query()

        legit = service.process_query(query, "GTB", account_identifier="ACC999")
        is_valid, description = service.verify_response(legit, query)
        assert is_valid and description == "CONFIRMED_FRAUDSTER"

        # Tampered response: result flipped but original MAC kept
        tampered_proof = json.loads(legit.proof)
        tampered_proof["result_bit"] = "0"
        legit.proof = json.dumps(tampered_proof)
        legit.commitment_response = "0"
        is_valid, description = service.verify_response(legit, query)
        assert not is_valid

    def test_production_requires_shared_secret_for_verification(self, monkeypatch):
        from app.mpc_federation import FederationResponseBinder
        monkeypatch.delenv("FEDERATION_RESPONSE_SECRET", raising=False)
        monkeypatch.setenv("ENV", "production")
        proof = FederationResponseBinder.generate_proof("c1", True)
        assert not FederationResponseBinder.verify_proof(proof, "c1", True)
