"""Second 2.6 review round: OAuth hardening, signed federation, confirmation of payee,
NIBSS unavailability, KYC reload and hard mode, audited exports, shared drift monitoring,
the bounded pattern graph, and per-bank scoring through the live pipeline."""
import asyncio
import json
import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.database import engine
from app.main import app

client = TestClient(app)
MASTER = {"X-Sentinel-Key": os.environ["SENTINEL_API_KEY"]}


def txn(**overrides):
    body = {"transaction_id": f"TXN_{uuid.uuid4().hex[:10]}", "sender_id": f"CUST_{uuid.uuid4().hex[:6]}",
            "receiver_id": "SHOP_A", "amount": 15_000.0, "currency": "NGN", "channel": "MOBILE",
            "location": "Lagos", "timestamp": "2026-01-01T10:00:00Z"}
    body.update(overrides)
    return body


# ───────────────────────── OAuth ─────────────────────────

class TestOAuth:
    def _client(self, scopes=("score",), grants=("client_credentials",)):
        r = client.post("/v1/oauth/clients", params={"name": "int", "scopes": list(scopes),
                                                     "grant_types": list(grants)}, headers=MASTER)
        assert r.status_code == 200, r.text
        return r.json()

    def _token(self, c, **extra):
        return client.post("/v1/oauth/token", data={"grant_type": "client_credentials", "client_id": c["client_id"],
                                                    "client_secret": c["client_secret"], **extra})

    def test_secrets_and_tokens_are_stored_hashed(self):
        from app.oauth2 import OAuthAccessToken, OAuthClient

        c = self._client()
        tok = self._token(c).json()["access_token"]
        with Session(engine) as s:
            row = s.exec(select(OAuthClient).where(OAuthClient.client_id == c["client_id"])).one()
            assert c["client_secret"] not in json.dumps(row.model_dump())
            assert s.exec(select(OAuthAccessToken).where(OAuthAccessToken.access_token == tok)).first() is None

    def test_wrong_secret_is_401_and_not_cached(self):
        c = self._client()
        r = client.post("/v1/oauth/token", data={"grant_type": "client_credentials", "client_id": c["client_id"],
                                                 "client_secret": "nope"})
        assert r.status_code == 401
        ok = self._token(c)
        assert ok.status_code == 200 and ok.headers.get("cache-control") == "no-store"

    def test_grant_and_scope_are_enforced(self):
        c = self._client()
        assert client.post("/v1/oauth/token", data={"grant_type": "refresh_token", "refresh_token": "x",
                                                    "client_id": c["client_id"],
                                                    "client_secret": c["client_secret"]}).status_code == 400
        assert self._token(c, scope="admin").status_code == 400

    def test_caller_cannot_grant_scopes_it_lacks(self):
        from app.api_key_manager import api_key_manager

        key = api_key_manager.create_key(name="adm-lite", scopes=["admin", "score"])
        try:
            r = client.post("/v1/oauth/clients", params={"name": "x", "scopes": ["export"]},
                            headers={"X-Sentinel-Key": key["key"]})
            assert r.status_code in (403, 422), r.text
        finally:
            api_key_manager.revoke_key(key["key_id"])

    def test_revoke_and_deactivate(self):
        c = self._client()
        tok = self._token(c).json()["access_token"]
        bearer = {"Authorization": f"Bearer {tok}"}
        assert client.post("/v1/score", json=txn(), headers=bearer).status_code == 200
        assert client.post("/v1/oauth/revoke", data={"token": tok, "client_id": c["client_id"],
                                                     "client_secret": c["client_secret"]}).status_code == 200
        assert client.post("/v1/score", json=txn(), headers=bearer).status_code in (401, 403)

        tok2 = self._token(c).json()["access_token"]
        assert client.delete(f"/v1/oauth/clients/{c['client_id']}", headers=MASTER).status_code == 200
        assert client.post("/v1/score", json=txn(), headers={"Authorization": f"Bearer {tok2}"}).status_code in (401, 403)
        assert self._token(c).status_code == 401

    def test_refresh_rotates_and_expires(self):
        from app.oauth2 import OAuthAccessToken, oauth2_service

        c = oauth2_service.create_client("web", ["https://bank.example/cb"], ["read"],
                                         ["authorization_code", "refresh_token"])
        code = oauth2_service.authorize(c["client_id"], "https://bank.example/cb", "code", "read", "s", "u1")["code"]
        first = oauth2_service.token("authorization_code", code=code, client_id=c["client_id"],
                                     client_secret=c["client_secret"], redirect_uri="https://bank.example/cb")
        # Codes are single use.
        assert oauth2_service.token("authorization_code", code=code, client_id=c["client_id"],
                                    client_secret=c["client_secret"],
                                    redirect_uri="https://bank.example/cb")["error"] == "invalid_grant"
        second = oauth2_service.token("refresh_token", refresh_token=first["refresh_token"],
                                      client_id=c["client_id"], client_secret=c["client_secret"])
        assert second["access_token"] != first["access_token"]
        assert oauth2_service.validate_token(first["access_token"]) is None
        assert oauth2_service.token("refresh_token", refresh_token=first["refresh_token"], client_id=c["client_id"],
                                    client_secret=c["client_secret"])["error"] == "invalid_grant"
        with Session(engine) as s:
            row = s.exec(select(OAuthAccessToken).where(
                OAuthAccessToken.refresh_token == oauth2_service.hash_secret(second["refresh_token"]))).one()
            row.refresh_expires_at = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
            s.add(row)
            s.commit()
        assert oauth2_service.token("refresh_token", refresh_token=second["refresh_token"], client_id=c["client_id"],
                                    client_secret=c["client_secret"])["error"] == "invalid_grant"


# ───────────────────────── Federation signing ─────────────────────────

class TestFederationCrypto:
    def test_sign_verify_and_tamper(self, monkeypatch):
        from app import federation_crypto as fc

        monkeypatch.setenv("FEDERATION_SHARED_KEY", "k" * 40)
        msg = fc.sign({"account_id": "ACC1", "risk": 80})
        assert fc.verify(msg)
        assert not fc.verify({**msg, "risk": 10})
        monkeypatch.setenv("FEDERATION_SHARED_KEY", "other" * 10)
        assert not fc.verify(msg)

    def test_reply_is_bound_to_the_query(self, monkeypatch):
        from app import federation_crypto as fc

        monkeypatch.setenv("FEDERATION_SHARED_KEY", "k" * 40)
        query = fc.sign({"account_id": "ACC1"})
        reply = fc.sign({"found": True}, in_reply_to=query["nonce"])
        assert fc.verify(reply, in_reply_to=query["nonce"])
        assert not fc.verify(reply, in_reply_to=fc.sign({"account_id": "ACC2"})["nonce"])

    def test_stale_message_refused(self, monkeypatch):
        from app import federation_crypto as fc

        monkeypatch.setenv("FEDERATION_SHARED_KEY", "k" * 40)
        msg = fc.sign({"x": 1})
        monkeypatch.setattr(fc, "MAX_AGE_SECONDS", -1)
        assert not fc.verify(msg)

    def test_production_without_key_refuses(self, monkeypatch):
        from app import federation_crypto as fc

        monkeypatch.delenv("FEDERATION_SHARED_KEY", raising=False)
        monkeypatch.setenv("ENV", "production")
        assert not fc.configured()
        with pytest.raises(fc.FederationNotConfigured):
            fc.sign({"x": 1})


# ───────────────────────── Confirmation of payee ─────────────────────────

class TestNameMatch:
    @pytest.mark.parametrize("expected,actual,verdict", [
        ("Adaeze Okafor", "OKAFOR ADAEZE", "MATCH"),
        ("Mrs. Adaeze N. Okafor", "Adaeze Ngozi Okafor", "MATCH"),
        ("Adaeze Okafr", "Adaeze Okafor", "CLOSE_MATCH"),
        ("Musa Bello", "Adaeze Okafor", "NO_MATCH"),
    ])
    def test_verdicts(self, expected, actual, verdict):
        from app.jurisdictions.base import name_match

        assert name_match(expected, actual)["verdict"] == verdict

    def test_name_inquiry_endpoint_returns_a_verdict(self, monkeypatch):
        from app.jurisdictions import get_jurisdiction
        from app.nibss_adapter import nip_adapter

        if get_jurisdiction().code.lower() != "ng":
            pytest.skip("Nigerian pack only")

        async def found(account_number, bank_code=None):
            return {"account_number": account_number, "valid": True, "account_name": "OKAFOR ADAEZE NGOZI"}
        monkeypatch.setattr(nip_adapter, "query_account", found)
        r = client.get("/v1/payments/name-inquiry/0123456789", params={"expected_name": "Musa Bello"}, headers=MASTER)
        assert r.status_code == 200, r.text
        assert r.json()["match"]["verdict"] == "NO_MATCH" and r.json()["matched"] is False

    def test_no_expected_name_no_verdict(self):
        from app.jurisdictions.base import name_match

        assert name_match(None, "Adaeze Okafor") is None


# ───────────────────────── NIBSS unavailability ─────────────────────────

class TestNIBSSUnavailable:
    def test_unconfigured_providers_are_unavailable_not_unknown(self, monkeypatch):
        from app.nibss_adapter import bvn_verifier, nip_adapter

        monkeypatch.setattr(bvn_verifier, "api_key", "")
        monkeypatch.setattr(nip_adapter, "api_key", "")
        assert asyncio.run(bvn_verifier.verify("22222222222")).available is False
        assert asyncio.run(nip_adapter.get_transaction_status("RRN1"))["status"] == "UNAVAILABLE"
        assert client.post("/v1/nibss/bvn/verify", params={"bvn": "22222222222"}, headers=MASTER).status_code == 503
        assert client.get("/v1/nibss/nip/name-inquiry/0123456789", headers=MASTER).status_code == 503
        assert client.get("/v1/nibss/nip/status/RRN1", headers=MASTER).status_code == 503

    def test_provider_failure_is_unavailable(self, monkeypatch):
        from app import nibss_adapter

        class Broken:
            async def request(self, *a, **k):
                raise ConnectionError("down")
        monkeypatch.setattr(nibss_adapter, "_client", lambda *a, **k: Broken())
        monkeypatch.setattr(nibss_adapter.nip_adapter, "api_key", "k")
        monkeypatch.setattr(nibss_adapter.nip_adapter, "api_url", "https://nip.example")
        out = asyncio.run(nibss_adapter.nip_adapter.query_account("0123456789"))
        assert out["status"] == "UNAVAILABLE" and out["error"]


# ───────────────────────── KYC ─────────────────────────

class TestKYCHardMode:
    def test_score_is_503_when_screening_is_down_in_hard_mode(self, monkeypatch):
        from app import kyc_screening

        def down(*a, **k):
            raise kyc_screening.ScreeningUnavailableError("down")
        monkeypatch.setattr(kyc_screening.kyc_service, "screen_account", down)
        r = client.post("/v1/score", json=txn(), headers=MASTER)
        assert r.status_code == 503 and "SCREENING_UNAVAILABLE" in r.text

    def test_changed_list_is_picked_up_and_broken_update_kept(self, monkeypatch, tmp_path):
        from app import kyc_screening as k

        path = tmp_path / "lists.json"
        path.write_text(json.dumps({"sanctions": ["SANC_A"], "pep": [], "known_fraud": []}))
        monkeypatch.setenv("KYC_WATCHLIST_PATH", str(path))
        monkeypatch.setattr(k, "WATCHLISTS", {})
        monkeypatch.setattr(k, "_last_reload_attempt", 0.0)
        monkeypatch.setattr(k, "_last_change_check", 0.0)
        monkeypatch.setattr(k, "_RELOAD_INTERVAL_SECONDS", 0)
        assert "SANC_A" in k._ensure_watchlists()["sanctions"]

        path.write_text(json.dumps({"sanctions": ["SANC_B"], "pep": [], "known_fraud": []}))
        os.utime(path, (1, 2_000_000_000))
        assert "SANC_B" in k._ensure_watchlists()["sanctions"]

        path.write_text("{broken")
        os.utime(path, (1, 2_000_000_100))
        assert "SANC_B" in k._ensure_watchlists()["sanctions"]


# ───────────────────────── Regulatory export ─────────────────────────

class TestRegulatoryExport:
    def test_export_needs_admin_validates_dates_and_is_audited(self):
        from app.api_key_manager import api_key_manager
        from app.audit import AuditAction, AuditLog

        writer = api_key_manager.create_key(name="w", scopes=["write", "read"])
        try:
            r = client.get("/v1/admin/regulatory/export", headers={"X-Sentinel-Key": writer["key"]})
            assert r.status_code == 403
        finally:
            api_key_manager.revoke_key(writer["key_id"])
        assert client.get("/v1/admin/regulatory/export", params={"start_date": "yesterday"},
                          headers=MASTER).status_code == 422
        r = client.get("/v1/admin/regulatory/export", headers=MASTER)
        if r.status_code == 501:
            pytest.skip("jurisdiction has no regulatory return")
        assert r.status_code == 200
        with Session(engine) as s:
            assert s.exec(select(AuditLog).where(AuditLog.action == AuditAction.DATA_EXPORT.value)).first() is not None


# ───────────────────────── Shared drift monitoring ─────────────────────────

class TestChampionDrift:
    def test_reference_edges_and_shares(self):
        from app.drift_monitor import DriftMonitor

        X = [[float(i), 0.0] for i in range(1000)]
        edges = DriftMonitor.reference_edges(X, ["a", "b"])
        assert len(edges["a"]) > 3 and len(edges["b"]) == 1
        shares = DriftMonitor.reference_shares(X, ["a", "b"], edges)
        assert abs(sum(shares["a"]) - 1) < 1e-6 and max(shares["b"]) > 0.99

    def test_champion_drift_from_stored_decisions(self):
        from app.drift_monitor import drift_monitor
        from app.model_registry import ModelVersion, featurize, feature_names

        for _ in range(60):
            assert client.post("/v1/score", json=txn(amount=15_000.0), headers=MASTER).status_code == 200
        codes = []
        names = feature_names(codes)
        X = [featurize(a, "2026-01-01T10:00:00Z", "MOBILE", [], codes) for a in range(1_000, 2_000_000, 2_000)]
        from app.drift_monitor import DriftMonitor
        edges = DriftMonitor.reference_edges(X, names)
        ref = {"codes": codes, "edges": edges, "shares": DriftMonitor.reference_shares(X, names, edges),
               "n_samples": len(X)}
        with Session(engine) as s:
            for old in s.exec(select(ModelVersion).where(ModelVersion.status == "champion")).all():
                old.status = "archived"
                s.add(old)
            mv = ModelVersion(version=f"m-test-{uuid.uuid4().hex[:6]}", status="champion", algorithm="test",
                              metrics=json.dumps({"drift_reference": ref}))
            s.add(mv)
            s.commit()
            try:
                status = drift_monitor.status(s)
                assert status["status"] == "MONITORING" and status["source"].startswith("champion:")
                amount = next(f for f in status["features"] if "amount" in f["feature"])
                assert amount["served_samples"] >= 50
                # The served amounts all sit in one bucket: a real shift.
                assert amount["alert"] is True
                r = client.get("/v1/admin/drift/status", headers=MASTER)
                assert r.status_code == 200 and r.json()["source"] == status["source"]
            finally:
                s.delete(mv)
                s.commit()

    def test_listing_hides_the_reference(self):
        from app.model_registry import ModelVersion, as_dict

        d = as_dict(ModelVersion(version="v", status="candidate", algorithm="x",
                                 metrics=json.dumps({"model": {}, "drift_reference": {"edges": {}}})))
        assert "drift_reference" not in d["metrics"] and d["has_drift_reference"] is True


# ───────────────────────── Bounded graph ─────────────────────────

class TestBoundedGraph:
    def test_graph_stays_within_bounds(self, monkeypatch):
        from app.graph_network import FraudGraphAnalyzer

        monkeypatch.setattr(FraudGraphAnalyzer, "MAX_EDGES", 100)
        g = FraudGraphAnalyzer()
        now = datetime.now(timezone.utc).isoformat()
        for i in range(1000):
            g.add_transaction(f"S{i % 37}", f"R{i % 53}", 100.0, now, f"T{i}")
        assert len(g.edges) <= 100
        assert sum(n.out_degree for n in g.nodes.values()) == len(g.edges)
        assert g.edges[-1].transaction_id == "T999"
        g.analyze_all_patterns()

    def test_old_edges_are_dropped(self, monkeypatch):
        from app.graph_network import FraudGraphAnalyzer

        monkeypatch.setattr(FraudGraphAnalyzer, "MAX_EDGES", 20)
        g = FraudGraphAnalyzer()
        old = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
        for i in range(15):
            g.add_transaction("OLD_S", "OLD_R", 1.0, old, f"O{i}")
        now = datetime.now(timezone.utc).isoformat()
        for i in range(10):
            g.add_transaction("NEW_S", "NEW_R", 1.0, now, f"N{i}")
        assert "OLD_S" not in g.nodes and all(e.transaction_id.startswith("N") for e in g.edges)


# ───────────────────────── Per-bank scoring ─────────────────────────

class TestTenantScore:
    def test_tenant_score_uses_the_live_pipeline(self):
        from app.models import RiskAssessment, Transaction

        code = f"T{uuid.uuid4().hex[:6]}"
        r = client.post("/v1/tenant/banks", params={"bank_code": code, "bank_name": "Test Bank", "activate": True},
                        headers=MASTER)
        assert r.status_code == 201, r.text
        bank = {"X-Sentinel-Key": r.json()["api_key"]}
        t = txn()
        params = {k: t[k] for k in ("transaction_id", "sender_id", "receiver_id", "amount", "channel")}
        first = client.post("/v1/tenant/score", params=params, headers=bank)
        assert first.status_code == 200, first.text
        body = first.json()
        assert "reason_codes" in body or "reasons" in body or "decision_id" in body or "risk_score" in body
        assert first.headers.get("deprecation") is None
        with Session(engine) as s:
            stored = s.exec(select(Transaction).where(Transaction.transaction_id == t["transaction_id"])).one()
            assert getattr(stored, "tenant_id", code) == code
            assert s.exec(select(RiskAssessment).where(
                RiskAssessment.transaction_id == t["transaction_id"])).first() is not None
        again = client.post("/v1/tenant/score", params=params, headers=bank)
        assert again.status_code == 200 and again.headers.get("idempotent-replayed") == "true"
        assert again.json()["risk_score"] == body["risk_score"]


# ───────────────────────── Gateway rate limit ─────────────────────────

class TestGatewayRateLimit:
    def test_local_window_enforces_the_limit(self, monkeypatch):
        from app.api_gateway import RateLimitTier, SlidingWindowRateLimiter

        limiter = SlidingWindowRateLimiter()
        monkeypatch.setattr(limiter, "_redis", lambda: None)
        client_id = f"c-{uuid.uuid4().hex[:6]}"
        allowed = sum(limiter.is_allowed(client_id, RateLimitTier.FREE) for _ in range(150))
        assert allowed == 100 and limiter.get_remaining(client_id, RateLimitTier.FREE) == 0

    def test_shared_window_is_atomic_across_replicas(self):
        """Eight 'replicas' hammering one client: exactly the limit gets through."""
        import threading

        import redis as redis_lib

        from app.api_gateway import RateLimitTier, SlidingWindowRateLimiter

        url = os.getenv("TEST_REDIS_URL")
        if not url:
            pytest.skip("TEST_REDIS_URL not set")
        try:
            r = redis_lib.from_url(url, decode_responses=True)
            r.ping()
        except Exception:
            pytest.skip("Redis not reachable")
        replicas = [SlidingWindowRateLimiter() for _ in range(8)]
        for limiter in replicas:
            limiter._redis = lambda r=r: r
        client_id = f"c-{uuid.uuid4().hex[:6]}"
        results = []

        def hammer(limiter):
            for _ in range(40):
                results.append(limiter.is_allowed(client_id, RateLimitTier.FREE))
        threads = [threading.Thread(target=hammer, args=(lim,)) for lim in replicas]
        [t.start() for t in threads]
        [t.join() for t in threads]
        assert sum(results) == 100
        assert replicas[0].get_remaining(client_id, RateLimitTier.FREE) == 0


# ───────────────────────── Onboarding ─────────────────────────

class TestOnboardingBVN:
    def test_unreachable_nibss_is_not_a_failed_bvn(self, monkeypatch):
        from app.identity_scorer import identity_scorer
        from app.nibss_adapter import BVNVerificationResult

        async def down(*a, **k):
            return BVNVerificationResult(is_verified=False, available=False, error="NIBSS_TIMEOUT")

        async def no_ip_intel(ip):
            return {"available": True, "anonymous": False, "error": None}
        monkeypatch.setattr(identity_scorer.bvn_verifier, "verify", down)
        monkeypatch.setattr(identity_scorer, "_check_ip_intel", no_ip_intel)
        score, flags, verified = asyncio.run(identity_scorer.score_onboarding(
            bvn="22222222222", phone="08030000000", email="a@bank.example", device_id="D1",
            ip_address=f"10.9.{uuid.uuid4().int % 250}.1"))
        assert "BVN_VERIFICATION_UNAVAILABLE:NIBSS_TIMEOUT" in flags
        assert "BVN_VERIFICATION_FAILED" not in flags and verified is False
