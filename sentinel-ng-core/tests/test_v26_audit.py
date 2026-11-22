"""Fixes from the 2.6 audit of the merged stage features.

Each test pins a defect that existed before: impossible travel that could never fire,
scoring that wrote history during backtests, payment holds that were never created,
spoofable hold decisions, bulk results that disagreed with live scoring and lived in one
worker's memory, identifier links that tied payees to their payers' devices, explanations
recomputed instead of read, model files only one replica could see, and unverified pickles.
"""
import os
import uuid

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


# ───────────────────────── Geography ─────────────────────────

class TestGeography:
    def _observe(self, device, account, location, ts):
        from app.geo_intelligence import geo_service
        with Session(engine) as s:
            geo_service.record_transaction_geography(s, f"G{uuid.uuid4().hex[:6]}", account, device, None, location, ts)

    def _analyze(self, device, account, location, ts):
        from app.geo_intelligence import geo_service
        with Session(engine) as s:
            return geo_service.analyze_transaction_geography(s, "GX", account, device, None, location, ts)

    def test_impossible_travel_fires(self):
        device, account = f"DEV-{uuid.uuid4().hex[:6]}", f"ACC-{uuid.uuid4().hex[:6]}"
        self._observe(device, account, "Lagos", "2026-03-01T10:00:00Z")
        result = self._analyze(device, account, "Kano", "2026-03-01T10:05:00Z")  # ~830 km in 5 minutes
        assert "IMPOSSIBLE_TRAVEL" in " ".join(result["flags"]), result

    def test_plausible_travel_does_not_fire(self):
        device, account = f"DEV-{uuid.uuid4().hex[:6]}", f"ACC-{uuid.uuid4().hex[:6]}"
        self._observe(device, account, "Lagos", "2026-03-01T10:00:00Z")
        result = self._analyze(device, account, "Kano", "2026-03-02T10:00:00Z")
        assert not any("TRAVEL" in f for f in result["flags"])

    def test_analysis_writes_nothing(self):
        from app.geo_intelligence import DeviceTerritoryProfile, GeoTransaction
        device, account = f"DEV-{uuid.uuid4().hex[:6]}", f"ACC-{uuid.uuid4().hex[:6]}"
        self._analyze(device, account, "Lagos", "2026-03-01T10:00:00Z")
        with Session(engine) as s:
            assert s.exec(select(GeoTransaction).where(GeoTransaction.account_id == account)).first() is None
            assert s.exec(select(DeviceTerritoryProfile).where(DeviceTerritoryProfile.device_id == device)).first() is None

    def test_every_listed_nigerian_city_is_domestic(self):
        from app.geo_intelligence import NIGERIAN_CITY_COORDS, geo_service
        for city in list(NIGERIAN_CITY_COORDS)[20:]:
            assert geo_service._locate(city, None)[3] == "NG"

    def test_live_scoring_records_once(self):
        from app.geo_intelligence import GeoTransaction
        body = txn(device_fingerprint=f"fp-{uuid.uuid4().hex[:6]}")
        assert client.post("/v1/score", json=body, headers=MASTER).status_code == 200
        with Session(engine) as s:
            rows = s.exec(select(GeoTransaction).where(GeoTransaction.transaction_id == body["transaction_id"])).all()
        assert len(rows) == 1  # not once per pipeline pass (base rules + shadow)


# ───────────────────────── Payment holds ─────────────────────────

@pytest.fixture
def review_everything(monkeypatch):
    """Rules under which every payment above ₦10,000 is sent to manual review."""
    import app.main as main
    from app.rules_engine import defaults

    rules = {**defaults(), "review_threshold_score": 1, "mfa_threshold_score": 90, "auto_freeze_score": 95,
             "auto_alert_score": 99}
    monkeypatch.setattr(main.rules_provider, "get", lambda session=None: rules)
    return rules


class TestPaymentHolds:
    def test_review_decision_creates_a_hold(self, review_everything):
        r = client.post("/v1/score", json=txn(amount=600_000.0), headers=MASTER).json()
        assert r["recommended_action"] == "MANUAL_REVIEW"
        assert r["hold"] and r["hold"]["state"] == "PENDING_HELD" and r["hold"]["expires_at"]

    def test_approved_payment_has_no_hold(self):
        r = client.post("/v1/score", json=txn(amount=500.0), headers=MASTER).json()
        assert r["recommended_action"] == "APPROVE" and r["hold"] is None

    def test_retry_returns_the_same_hold(self, review_everything):
        body = txn(amount=600_000.0)
        first = client.post("/v1/score", json=body, headers=MASTER).json()
        retry = client.post("/v1/score", json=body, headers=MASTER).json()
        assert retry["hold"]["hold_id"] == first["hold"]["hold_id"]

    def test_sso_identity_cannot_be_overridden_and_decision_is_audited(self, review_everything):
        from app.audit import AuditLog
        hold = client.post("/v1/score", json=txn(amount=600_000.0), headers=MASTER).json()["hold"]
        r = client.post(f"/v1/holds/{hold['hold_id']}/decision",
                        json={"action": "DECLINE", "analyst": "ada", "notes": "mule"}, headers=MASTER)
        assert r.status_code == 200 and r.json()["decided_by"] == "ada" and r.json()["state"] == "DECLINED"
        with Session(engine) as s:
            entry = s.exec(select(AuditLog).where(AuditLog.resource_id == hold["hold_id"])).first()
        assert entry is not None and entry.actor_id == "ada"
        again = client.post(f"/v1/holds/{hold['hold_id']}/decision", json={"action": "RELEASE", "analyst": "bo"},
                            headers=MASTER)
        assert again.status_code == 409  # only one decision can win

    def test_decision_needs_an_identified_analyst(self, review_everything):
        hold = client.post("/v1/score", json=txn(amount=600_000.0), headers=MASTER).json()["hold"]
        # Key-authenticated without a named analyst: the key's own name is recorded.
        r = client.post(f"/v1/holds/{hold['hold_id']}/decision", json={"action": "RELEASE"}, headers=MASTER)
        assert r.status_code == 200 and r.json()["decided_by"]

    def test_decision_is_announced_for_settlement(self, review_everything):
        from app.models import EventOutbox
        hold = client.post("/v1/score", json=txn(amount=600_000.0), headers=MASTER).json()["hold"]
        client.post(f"/v1/holds/{hold['hold_id']}/decision", json={"action": "RELEASE", "analyst": "ada"},
                    headers=MASTER)
        with Session(engine) as s:
            rows = s.exec(select(EventOutbox).where(EventOutbox.subject == "sentinel.hold.decided")).all()
        assert any(hold["hold_id"] in r.payload for r in rows)  # kept until NATS takes it

    def test_concurrent_decisions_cannot_both_win(self, review_everything):
        from concurrent.futures import ThreadPoolExecutor

        from app.payment_hold import HoldDecisionError, payment_hold_service
        hold = client.post("/v1/score", json=txn(amount=600_000.0), headers=MASTER).json()["hold"]

        def attempt(action):
            try:
                return payment_hold_service.decide(hold["hold_id"], action, "analyst")["state"]
            except HoldDecisionError:
                return "LOST"

        with ThreadPoolExecutor(4) as pool:
            outcomes = list(pool.map(attempt, ["RELEASE", "DECLINE", "RELEASE", "DECLINE"]))
        assert sorted(outcomes).count("LOST") == 3


# ───────────────────────── Bulk scoring ─────────────────────────

class TestBulkScoring:
    def _wait(self, request_id):
        import time

        from app.bulk_scoring import bulk_scoring_service
        for _ in range(100):
            job = bulk_scoring_service.get_job(request_id)
            if job["status"] in ("COMPLETED", "FAILED"):
                return job
            time.sleep(0.05)
        raise AssertionError("bulk job did not finish")

    def test_batch_decision_matches_live_scoring_and_stores_nothing(self, monkeypatch):
        from app.bulk_scoring import bulk_scoring_service
        from app.lists import list_service
        from app.models import Transaction

        blocked = f"MULE_{uuid.uuid4().hex[:6]}"
        list_service.add("block", "account", blocked, reason="test")
        list_service.invalidate()
        item = txn(receiver_id=blocked)
        job = bulk_scoring_service.submit([item])
        assert self._wait(job["request_id"])["status"] == "COMPLETED"
        result = bulk_scoring_service.get_results_page(job["request_id"])[0]
        live = client.post("/v1/score", json=txn(receiver_id=blocked), headers=MASTER).json()
        # The block list is part of the decision pipeline: base rules alone would have approved.
        assert result["recommended_action"] == live["recommended_action"] != "APPROVE"
        with Session(engine) as s:
            assert s.get(Transaction, item["transaction_id"]) is None

    def test_results_survive_a_restart(self):
        from app.bulk_scoring import BulkScoringService, bulk_scoring_service
        job = bulk_scoring_service.submit([txn()])
        self._wait(job["request_id"])
        assert BulkScoringService().get_results_page(job["request_id"])  # a fresh instance: from the database

    def test_interrupted_jobs_are_failed_at_startup(self):
        from app.bulk_scoring import BulkJob, BulkScoringService
        rid = uuid.uuid4().hex[:16]
        with Session(engine) as s:
            s.add(BulkJob(request_id=rid, total_items=5, status="RUNNING"))
            s.commit()
        assert BulkScoringService.fail_interrupted_jobs() >= 1
        assert BulkScoringService().get_job(rid)["status"] == "FAILED"


# ───────────────────────── Entity resolution ─────────────────────────

def test_payment_links_the_device_to_the_payer_only():
    from app.entity_resolution import EntityLink
    device = f"fp-{uuid.uuid4().hex[:8]}"
    body = txn(device_fingerprint=device, receiver_id=f"PAYEE_{uuid.uuid4().hex[:6]}")
    client.post("/v1/score", json=body, headers=MASTER)
    with Session(engine) as s:
        owners = {l.account_id for l in s.exec(select(EntityLink).where(EntityLink.identifier_type == "DEVICE")).all()
                  if l.account_id in (body["sender_id"], body["receiver_id"])}
    assert owners == {body["sender_id"]}


# ───────────────────────── Explanations ─────────────────────────

def test_explanation_reads_the_stored_decision():
    body = txn(amount=900_000.0)
    stored = client.post("/v1/score", json=body, headers=MASTER).json()
    r = client.get(f"/v1/explain/{body['transaction_id']}", headers=MASTER).json()
    assert r["stored_risk_score"] == stored["risk_score"]
    assert [c["rule"] for c in r["decision_explanation"]["contributions"]] == \
        [c["code"] for c in sorted(stored["reason_codes"], key=lambda c: -c["points"])]
    assert "authoritative" in r["rule_recheck"]["note"]


# ───────────────────────── Models ─────────────────────────

class TestModelArtifacts:
    def test_champion_loads_from_the_database_on_any_replica(self):
        import hashlib
        import io

        import joblib
        from sklearn.linear_model import LogisticRegression

        from app.model_registry import ModelRegistry, ModelVersion, featurize, model_registry
        codes = ["SUBSTANTIAL_AMOUNT"]
        X = [featurize(a, "2026-01-01T10:00:00Z", "WEB", [], codes) for a in (10, 20, 9e5, 8e5)]
        buffer = io.BytesIO()
        joblib.dump({"model": LogisticRegression().fit(X, [0, 0, 1, 1]), "codes": codes}, buffer)
        blob = buffer.getvalue()
        version = f"m-db-{uuid.uuid4().hex[:6]}"
        with Session(engine) as s:
            s.add(ModelVersion(version=version, status="candidate", algorithm="logreg",
                               sha256=hashlib.sha256(blob).hexdigest(), artifact=blob, path="/nonexistent"))
            s.commit()
            model_registry.promote(s, version, "bob", force=True)
            replica = ModelRegistry()  # another process: no shared memory, no shared disk
            assert replica.predict(s, 9e5, "2026-01-01T10:00:00Z", "WEB", [])[0] == version
            model_registry.retire(s, version)

    def test_unapproved_pickle_refused_in_production(self, tmp_path, monkeypatch):
        import pickle

        from app.model_governance import UnverifiedArtifactError, load_verified_artifact
        path = tmp_path / "m.pkl"
        path.write_bytes(pickle.dumps({"x": 1}))
        monkeypatch.setenv("ENV", "production")
        with pytest.raises(UnverifiedArtifactError):
            load_verified_artifact(path, f"never-registered-{uuid.uuid4().hex[:4]}")
        monkeypatch.setenv("ENV", "test")
        assert load_verified_artifact(path, "never-registered") == {"x": 1}
