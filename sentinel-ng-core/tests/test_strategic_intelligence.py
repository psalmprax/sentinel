import asyncio
import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlmodel import Session, select

from app.database import engine
from app.models import Transaction
from app.session_intel import SessionSignal
from app.graph_store import GraphEdge
from app.security import required_scope
from app.strategic_intelligence import (
    DiscoveryEvidence,
    DiscoveryPattern,
    PeerPatternIn,
    PeerPatternRelease,
    PrivacyRelease,
    _account_token,
    _canonical,
    _device_network_features,
    _federated_pattern_matches,
    require_federation_platform,
    assess_transaction,
    _novelty_features,
    _pattern_key,
    _session_features,
    _temporal_graph_features,
    _upsert_discovery,
    export_daily_release,
    ingest_peer_release,
)
from pydantic import ValidationError


@pytest.fixture(autouse=True)
def _strategic_test_environment(monkeypatch):
    monkeypatch.setenv("ENV", "testing")


def _transaction(transaction_id, sender, receiver, amount=100.0, **extra):
    now = datetime.now(timezone.utc)
    values = dict(
        transaction_id=transaction_id,
        sender_id=sender,
        receiver_id=receiver,
        amount=amount,
        currency="EUR",
        channel="MOBILE",
        timestamp=now.isoformat(),
        scored_at=now.isoformat(),
    )
    values.update(extra)
    return Transaction(**values)


def test_strategic_scoring_is_opt_in_until_bank_calibration():
    from app.rules_engine import RULE_SPECS

    assert RULE_SPECS["strategic_intelligence_enabled"].default is False


def test_novelty_uses_only_prior_account_history_and_robust_amount_deviation():
    now = datetime.now(timezone.utc)
    with Session(engine) as session:
        for i in range(25):
            row = _transaction(f"BASE-{i}", "CUSTOMER-1", f"PAYEE-{i % 3}", 100.0,
                               device_fingerprint=f"old-device-{i % 3}",
                               scored_at=(now - timedelta(days=10, minutes=i)).isoformat())
            session.add(row)
        session.commit()
        current = _transaction("CURRENT", "CUSTOMER-1", "NEVER-PAID", 250_000.0,
                                channel="WEB", device_fingerprint="brand-new-device")
        features, diagnostics = _novelty_features(session, current, now)
    assert diagnostics["history_count"] == 25
    assert "AMOUNT_OUTLIER" in features
    assert "NEW_CHANNEL" in features
    assert "NEW_BENEFICIARY" in features
    assert "DEVICE_ROTATION" in features


def test_novelty_abstains_until_minimum_history():
    now = datetime.now(timezone.utc)
    with Session(engine) as session:
        for i in range(5):
            session.add(_transaction(f"SMALL-{i}", "NEW-CUSTOMER", "P1", 50.0,
                                      scored_at=(now - timedelta(days=1)).isoformat()))
        session.commit()
        features, diagnostics = _novelty_features(
            session, _transaction("SMALL-CURRENT", "NEW-CUSTOMER", "P2", 500.0), now)
    assert features == []
    assert diagnostics["baseline"] == "INSUFFICIENT_HISTORY"


def test_discovery_pseudonymises_accounts_and_promotes_only_after_k_accounts_and_days(monkeypatch):
    monkeypatch.setenv("STRATEGIC_INTEL_HMAC_KEY", "test-discovery-hmac-key-0123456789abcdef")
    features = ["AMOUNT_OUTLIER", "NEW_CHANNEL"]
    now = datetime(2026, 12, 1, 10, tzinfo=timezone.utc)
    with Session(engine) as session:
        pattern = None
        for index in range(3):
            pattern = _upsert_discovery(session, SimpleNamespace(sender_id=f"PRIVATE-ACCOUNT-{index}"),
                                        features, now)
        for index in range(3, 5):
            pattern = _upsert_discovery(session, SimpleNamespace(sender_id=f"PRIVATE-ACCOUNT-{index}"),
                                        features, now + timedelta(days=1))
        session.commit()
        stored = session.exec(select(DiscoveryEvidence)).all()
        assert len(stored) == 5
        assert all(len(e.account_token) == 64 for e in stored)
        assert all(f"PRIVATE-ACCOUNT-{i}" not in e.account_token for i in range(5))
        persisted = session.exec(select(DiscoveryPattern)).one()
        assert persisted.status == "CANDIDATE"
        assert persisted.distinct_accounts == 5
        assert persisted.active_days == 2
        assert persisted.pattern_key == _pattern_key(features)


def test_discovery_records_at_most_one_contribution_per_account_pattern_day(monkeypatch):
    monkeypatch.setenv("STRATEGIC_INTEL_HMAC_KEY", "test-discovery-hmac-key-0123456789abcdef")
    features = ["AMOUNT_OUTLIER", "NEW_CHANNEL"]
    account = SimpleNamespace(sender_id="SAME-ACCOUNT")
    day_one = datetime(2026, 12, 1, 10, tzinfo=timezone.utc)
    day_two = day_one + timedelta(days=1)
    with Session(engine) as session:
        first = _upsert_discovery(session, account, features, day_one)
        second_same_day = _upsert_discovery(session, account, features, day_one + timedelta(hours=5))
        third_next_day = _upsert_discovery(session, account, features, day_two)
        session.commit()
        evidence = session.exec(select(DiscoveryEvidence)).all()
        pattern = session.exec(select(DiscoveryPattern)).one()
    assert first is not None and second_same_day is not None and third_next_day is not None
    assert len(evidence) == 2
    assert {row.observed_day for row in evidence} == {"2026-12-01", "2026-12-02"}
    assert pattern.observations == 2
    assert pattern.distinct_accounts == 1
    assert pattern.active_days == 2


def test_discovery_does_not_store_account_evidence_without_hmac_key(monkeypatch):
    monkeypatch.delenv("STRATEGIC_INTEL_HMAC_KEY", raising=False)
    assert _account_token("ACCOUNT-123") is None
    with Session(engine) as session:
        result = _upsert_discovery(session, SimpleNamespace(sender_id="ACCOUNT-123"),
                                   ["AMOUNT_OUTLIER", "NEW_CHANNEL"], datetime.now(timezone.utc))
        assert result is None
        assert session.exec(select(DiscoveryEvidence)).all() == []


def test_session_anomaly_requires_prior_sessions_and_multiple_metric_deviations():
    now = datetime.now(timezone.utc)
    with Session(engine) as session:
        for i in range(8):
            session.add(SessionSignal(
                session_id=f"PRIOR-SESSION-{i}",
                account_id="BEHAVIOUR-CUSTOMER",
                created_at=(now - timedelta(days=i + 1)).isoformat(),
                signals=json.dumps({
                    "session_duration_ms": 10_000,
                    "focus_changes": 0,
                    "hidden_ms": 0,
                    "longest_pause_ms": 500,
                    "beneficiary_typing": {"mean_interval_ms": 200},
                }),
            ))
        session.commit()
        features = _session_features(
            session,
            SimpleNamespace(sender_id="BEHAVIOUR-CUSTOMER", session_id="CURRENT-SESSION"),
            {
                "session_duration_ms": 100_000,
                "focus_changes": 10,
                "hidden_ms": 180_000,
                "longest_pause_ms": 60_000,
                "beneficiary_typing": {"mean_interval_ms": 5_000},
            },
        )
    assert "SESSION_TIMING_SHIFT" in features
    assert "SESSION_FOCUS_SHIFT" in features
    assert "SESSION_TYPING_SHIFT" in features


def test_device_network_uses_sdk_session_device_id_when_transaction_has_none():
    now = datetime.now(timezone.utc)
    with Session(engine) as session:
        for i in range(3):
            session.add(SessionSignal(
                session_id=f"DEVICE-SESSION-{i}",
                account_id=f"DEVICE-ACCOUNT-{i}",
                device_id="sdk-device-shared",
                created_at=(now - timedelta(hours=i + 1)).isoformat(),
                signals="{}",
            ))
        session.commit()
        current = _transaction("SDK-DEVICE-CURRENT", "CURRENT-ACCOUNT", "PAYEE",
                               device_fingerprint=None)
        result = _device_network_features(session, current, now, {"_device_id": "sdk-device-shared"})
    assert result == ["SHARED_DEVICE_NETWORK"]


def test_assessment_emits_explainable_novel_pattern_reason(monkeypatch):
    monkeypatch.setenv("STRATEGIC_INTEL_HMAC_KEY", "test-discovery-hmac-key-0123456789abcdef")
    now = datetime.now(timezone.utc)
    with Session(engine) as session:
        for i in range(25):
            session.add(_transaction(
                f"ASSESS-BASE-{i}", "ASSESS-CUSTOMER", f"PAYEE-{i % 3}", 100.0,
                device_fingerprint=f"device-{i % 3}",
                scored_at=(now - timedelta(days=10, minutes=i)).isoformat(),
            ))
        session.commit()
        current = _transaction("ASSESS-CURRENT", "ASSESS-CUSTOMER", "NEW-PAYEE", 250_000.0,
                               channel="WEB", device_fingerprint="new-device")
        reasons = assess_transaction(session, current, None)
    novel = next(reason for reason in reasons if reason["code"] == "NOVEL_BEHAVIOUR_PATTERN")
    assert novel["points"] == 5.0
    assert "AMOUNT_OUTLIER" in novel["description"]
    assert novel["related"] == []


def test_federation_admin_requires_platform_credential_and_admin_scope():
    from types import SimpleNamespace
    bank_request = SimpleNamespace(state=SimpleNamespace(principal={"tenant_id": "BANK-A"}))
    platform_request = SimpleNamespace(state=SimpleNamespace(principal={"tenant_id": None}))
    empty_request = SimpleNamespace(state=SimpleNamespace(principal=None))
    with pytest.raises(HTTPException) as denied:
        asyncio.run(require_federation_platform(bank_request, "test-credential"))
    assert denied.value.status_code == 403
    assert asyncio.run(require_federation_platform(platform_request, "test-credential")) is None
    no_bank_request = SimpleNamespace(state=SimpleNamespace(principal={"tenant_id": "__none__"}))
    assert asyncio.run(require_federation_platform(no_bank_request, "test-credential")) is None
    with pytest.raises(HTTPException):
        asyncio.run(require_federation_platform(empty_request, "test-credential"))
    assert required_scope("GET", "/v1/admin/intelligence/patterns") == "admin"
    assert required_scope("GET", "/v1/admin/intelligence/federation/status") == "admin"
    assert required_scope("POST", "/v1/admin/intelligence/federation/ingest") == "admin"


def test_shared_device_and_temporal_fan_in_are_detected_within_tenant():
    now = datetime.now(timezone.utc)
    with Session(engine) as session:
        for i in range(3):
            session.add(_transaction(f"DEVICE-{i}", f"OTHER-{i}", f"SHOP-{i}", 40.0,
                                     device_fingerprint="shared-device",
                                     scored_at=(now - timedelta(hours=2)).isoformat()))
        for i in range(4):
            session.add(GraphEdge(
                transaction_id=f"EDGE-{i}", sender=f"UNRELATED-PAYER-{i}", receiver="COLLECTION-ACCOUNT",
                amount=80.0, channel="MOBILE", timestamp=(now - timedelta(hours=1)).isoformat(),
                created_at=(now - timedelta(hours=1)).isoformat(),
            ))
        session.commit()
        current = _transaction("INCOMING", "CURRENT-PAYER", "COLLECTION-ACCOUNT", 80.0,
                               device_fingerprint="shared-device")
        assert _device_network_features(session, current, now) == ["SHARED_DEVICE_NETWORK"]
        motifs = _temporal_graph_features(session, current, now)
    assert "TEMPORAL_FAN_IN" in motifs


def test_daily_federation_export_is_idempotent_k_suppressed_and_signed(monkeypatch):
    monkeypatch.setenv("FEDERATION_INTEL_MEMBER_ID", "BANK-LOCAL")
    monkeypatch.setenv("FEDERATION_INTEL_SIGNING_SECRET", "local-signing-secret-0123456789abcdef")
    monkeypatch.setenv("FEDERATION_INTEL_EPSILON", "0.4")
    monkeypatch.setenv("FEDERATION_INTEL_DAILY_BUDGET", "1.0")
    now = datetime(2026, 12, 6, 12, tzinfo=timezone.utc)
    big_key = _pattern_key(["AMOUNT_OUTLIER", "NEW_CHANNEL"])
    small_key = _pattern_key(["NEW_BENEFICIARY", "DEVICE_ROTATION"])
    with Session(engine) as session:
        session.add(DiscoveryPattern(pattern_key=big_key, feature_codes=json.dumps(["AMOUNT_OUTLIER", "NEW_CHANNEL"]),
                                     distinct_accounts=80, active_days=4, status="CANDIDATE"))
        session.add(DiscoveryPattern(pattern_key=small_key, feature_codes=json.dumps(["NEW_BENEFICIARY", "DEVICE_ROTATION"]),
                                     distinct_accounts=4, active_days=3, status="CANDIDATE"))
        for i in range(80):
            session.add(DiscoveryEvidence(pattern_key=big_key, account_token=f"{i + 1:064x}",
                                          observed_at=(now - timedelta(days=i % 3)).isoformat()))
        for i in range(4):
            session.add(DiscoveryEvidence(pattern_key=small_key, account_token=f"{1000 + i:064x}",
                                          observed_at=(now - timedelta(days=i % 2)).isoformat()))
        session.commit()
        first = export_daily_release(session, now)
        second = export_daily_release(session, now)
        releases = session.exec(select(PrivacyRelease)).all()
    assert first["signature"].startswith("sha256=")
    assert first["body"]["member"] == "BANK-LOCAL"
    assert [p["pattern_key"] for p in first["body"]["patterns"]] == [big_key]
    assert second["reused"] is True
    assert second["body"] == first["body"]
    assert len(releases) == 1
    assert releases[0].epsilon == 0.4


def test_federation_ingest_verifies_peer_signature_and_rejects_replay(monkeypatch):
    monkeypatch.setenv("FEDERATION_INTEL_MEMBER_ID", "BANK-LOCAL")
    peer_secret = "peer-bank-secret-0123456789abcdef"
    monkeypatch.setenv("FEDERATION_INTEL_PEERS", json.dumps({"BANK-PEER": peer_secret}))
    codes = ["AMOUNT_OUTLIER", "NEW_CHANNEL"]
    payload = PeerPatternIn(
        member="BANK-PEER",
        release_id="0123456789abcdef",
        generated_at=datetime.now(timezone.utc).isoformat(),
        epsilon=0.4,
        patterns=[{"pattern_key": _pattern_key(codes), "feature_codes": codes, "noisy_accounts": 20.0}],
        privacy={"mechanism": "Laplace",
                 "unit": "one_pattern_per_pseudonymous_account_per_release",
                 "contribution_cap": 1, "minimum_group_size": 5, "epsilon": 0.4},
    )
    signature = "sha256=" + hmac.new(peer_secret.encode(), _canonical(payload.model_dump()), hashlib.sha256).hexdigest()
    with Session(engine) as session:
        result = ingest_peer_release(session, payload, signature)
        assert result["accepted"] is True
        with pytest.raises(HTTPException) as duplicate:
            ingest_peer_release(session, payload, signature)
    assert duplicate.value.status_code == 409


def test_cumulative_privacy_budget_blocks_repeated_daily_releases(monkeypatch):
    monkeypatch.setenv("FEDERATION_INTEL_MEMBER_ID", "BANK-LOCAL")
    monkeypatch.setenv("FEDERATION_INTEL_SIGNING_SECRET", "local-signing-secret-0123456789abcdef")
    monkeypatch.setenv("FEDERATION_INTEL_EPSILON", "0.4")
    monkeypatch.setenv("FEDERATION_INTEL_DAILY_BUDGET", "1.0")
    monkeypatch.setenv("FEDERATION_INTEL_COMPOSITION_BUDGET", "0.5")
    monkeypatch.setenv("FEDERATION_INTEL_COMPOSITION_WINDOW_DAYS", "365")
    first_day = datetime(2026, 12, 6, 12, tzinfo=timezone.utc)
    next_day = first_day + timedelta(days=1)
    with Session(engine) as session:
        first = export_daily_release(session, first_day)
        assert first["reused"] is False
        with pytest.raises(HTTPException) as exhausted:
            export_daily_release(session, next_day)
    assert exhausted.value.status_code == 409
    assert "cumulative privacy budget" in exhausted.value.detail


def test_federation_peer_schema_requires_privacy_metadata_and_rejects_extra_pattern_fields():
    codes = ["AMOUNT_OUTLIER", "NEW_CHANNEL"]
    common = dict(
        member="BANK-PEER",
        release_id="0123456789abcdef",
        generated_at=datetime.now(timezone.utc).isoformat(),
        epsilon=0.4,
    )
    pattern = {"pattern_key": _pattern_key(codes), "feature_codes": codes, "noisy_accounts": 20.0}
    with pytest.raises(ValidationError):
        PeerPatternIn(**common, patterns=[pattern])
    with pytest.raises(ValidationError):
        PeerPatternIn(
            **common,
            patterns=[{**pattern, "account_ids": ["ACCOUNT-1"]}],
            privacy={"mechanism": "Laplace", "unit": "one_pattern_per_pseudonymous_account_per_release",
                     "contribution_cap": 1, "minimum_group_size": 5, "epsilon": 0.4},
        )


def test_federated_pattern_signal_requires_two_independent_peers():
    now = datetime.now(timezone.utc)
    key = _pattern_key(["AMOUNT_OUTLIER", "NEW_CHANNEL"])
    body = {"patterns": [{"pattern_key": key, "noisy_accounts": 25}]}
    with Session(engine) as session:
        session.add(PeerPatternRelease(member_id="BANK-A", release_id="release-a",
                                       generated_at=now.isoformat(), expires_at=(now + timedelta(hours=24)).isoformat(),
                                       payload=json.dumps(body)))
        assert _federated_pattern_matches(session, key, now) == []
        session.add(PeerPatternRelease(member_id="BANK-B", release_id="release-b",
                                       generated_at=now.isoformat(), expires_at=(now + timedelta(hours=24)).isoformat(),
                                       payload=json.dumps(body)))
        assert _federated_pattern_matches(session, key, now) == ["BANK-A", "BANK-B"]
