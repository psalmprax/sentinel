import json
from pathlib import Path
from datetime import datetime, timedelta, timezone
import pytest
from sqlmodel import SQLModel, Session, create_engine, select
from sqlalchemy import update
from sqlalchemy.exc import IntegrityError
from app.graph_store import GraphEdge
from app.migrations import prepare_legacy_tables
from app.consortium import (ConsortiumService, ConsortiumFeedReceipt, ConsortiumIndicator,
                            ConsortiumDispute, ConsortiumAggregate, sign)
from app.rules_engine import defaults, parse_value, validate_cross_field
from app.session_intel import SessionSignalsIn

from app.strategic_intelligence import (
    RobustNoveltyDetector, TemporalFraudGraph, adversarial_metrics,
    device_consistency, privacy_preserving_cohort_release, budgeted_privacy_release,
    PrivacyBudgetAccount, PrivacyBudgetRelease, PrivacyBudgetExceeded, population_stability_index, strategic_feature_drift,
    detect_coached_payment_sequence,
    StrategicEvidenceRecord, install_strategic_evidence_guard,
)


def test_novelty_requires_sufficient_reference_and_detects_new_pattern():
    detector = RobustNoveltyDetector(min_rows=10).fit([{"amount": 10 + i % 3, "velocity": 2} for i in range(20)])
    assert detector.score({"amount": 10, "velocity": 2}).unusual_features == ()
    result = detector.score({"amount": 500, "velocity": 2})
    assert result.available and result.unusual_features == ("amount",)
    assert result.score >= 80
    unavailable = RobustNoveltyDetector(min_rows=10).fit([{"amount": 1}] * 4).score({"amount": 999})
    assert not unavailable.available and unavailable.reason == "INSUFFICIENT_REFERENCE_HISTORY"


def test_device_intelligence_uses_multiple_independent_signals():
    result = device_consistency({"device_token": "new", "integrity_failed": True, "remote_access": True},
                               known_account_devices={"old"}, device_account_count=6)
    assert result.score >= 60
    assert {"ACCOUNT_DEVICE_CHANGE", "DEVICE_INTEGRITY_FAILED", "REMOTE_ACCESS_ACTIVE"} <= set(result.reasons)


def test_temporal_graph_is_tenant_isolated_and_finds_fan_in():
    graph = TemporalFraudGraph()
    found = []
    for i in range(5):
        found += graph.add("bank-a", f"payer-{i}", "mule", 1000 + i)
    assert any(x.code == "TEMPORAL_FAN_IN" for x in found)
    assert not graph.add("bank-b", "payer-x", "mule", 1006)


def test_privacy_release_suppresses_small_groups_and_bounds_noisy_mean():
    assert not privacy_preserving_cohort_release([0.2] * 5, epsilon=1)["released"]
    result = privacy_preserving_cohort_release([0.2] * 30, epsilon=1, secret=b"test-secret")
    assert result["released"] and 0 <= result["noisy_mean"] <= 1
    with pytest.raises(ValueError):
        privacy_preserving_cohort_release([0.2] * 30, epsilon=0)


def test_adversarial_metrics_at_fixed_alert_budget():
    result = adversarial_metrics(
        [1, 0, 1, 0], [0.9, 0.8, 0.7, 0.1], alert_budget=2,
        probabilities=[0.9, 0.8, 0.7, 0.1],
    )
    assert result["alerts"] == 2
    assert result["true_positives"] == 2
    assert result["false_positives"] == 0
    assert result["recall"] == 1.0


def _privacy_db():
    engine = create_engine("sqlite://")
    SQLModel.metadata.create_all(engine, tables=[
        PrivacyBudgetAccount.__table__, PrivacyBudgetRelease.__table__,
    ])
    return engine


def test_privacy_budget_is_tenant_scoped_and_release_idempotent():
    engine = _privacy_db()
    with Session(engine) as session:
        first = budgeted_privacy_release(session, "bank-a", "release-1", [0.2] * 30, epsilon=0.5)
        replay = budgeted_privacy_release(session, "bank-a", "release-1", [0.9] * 30, epsilon=0.5)
        other_bank = budgeted_privacy_release(session, "bank-b", "release-1", [0.3] * 30, epsilon=0.5)
        assert first["released"] and replay["replayed"]
        assert replay["noisy_mean"] == first["noisy_mean"]
        assert other_bank["released"]
        spent_a = session.exec(select(PrivacyBudgetAccount).where(
            PrivacyBudgetAccount.tenant_id == "bank-a")).one()
        spent_b = session.exec(select(PrivacyBudgetAccount).where(
            PrivacyBudgetAccount.tenant_id == "bank-b")).one()
        assert spent_a.epsilon_spent == pytest.approx(0.5)
        assert spent_b.epsilon_spent == pytest.approx(0.5)
    engine.dispose()


def test_privacy_budget_rejects_overspend_and_does_not_charge_suppressed_cohort():
    engine = _privacy_db()
    with Session(engine) as session:
        suppressed = budgeted_privacy_release(session, "bank-a", "small", [0.1] * 5, epsilon=0.5)
        assert not suppressed["released"]
        assert session.exec(select(PrivacyBudgetAccount)).first() is None
        budgeted_privacy_release(session, "bank-a", "r1", [0.2] * 30, epsilon=1.5)
        with pytest.raises(PrivacyBudgetExceeded):
            budgeted_privacy_release(session, "bank-a", "r2", [0.2] * 30, epsilon=0.75)
        account = session.exec(select(PrivacyBudgetAccount)).one()
        assert account.epsilon_spent == pytest.approx(1.5)
    engine.dispose()


def test_privacy_release_never_discloses_exact_cohort_size():
    result = privacy_preserving_cohort_release([0.2] * 37, epsilon=1)
    assert result["released"]
    assert "count" not in result
    assert "cohort_size_band" not in result


def test_benchmark_bootstrap_intervals_are_paired_and_reproducible():
    import importlib.util
    benchmark_path = Path(__file__).parents[2] / "scripts" / "run_strategic_benchmark.py"
    spec = importlib.util.spec_from_file_location("sentinel_strategic_benchmark", benchmark_path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    records = [
        {"label": label, "baseline_score": baseline, "candidate_score": candidate}
        for label, baseline, candidate in [
            (1, 0.9, 0.95), (0, 0.8, 0.2), (1, 0.7, 0.8),
            (0, 0.4, 0.3), (1, 0.3, 0.7), (0, 0.1, 0.1),
        ]
    ]
    first = module.bootstrap_delta_intervals(records, 0.33, replicates=100, seed=7)
    second = module.bootstrap_delta_intervals(records, 0.33, replicates=100, seed=7)
    assert first == second
    assert first["method"] == "paired_case_bootstrap_percentile"
    assert first["delta"]["precision"]["valid_replicates"] == 100
    assert first["delta"]["precision"]["lower_95"] is not None
    with pytest.raises(ValueError):
        module.bootstrap_delta_intervals(records, 0.33, replicates=10)


def test_synthetic_campaign_lab_covers_attacks_and_benign_negative_control():
    import importlib.util
    campaign_path = Path(__file__).parents[2] / "scripts" / "run_strategic_campaigns.py"
    spec = importlib.util.spec_from_file_location("sentinel_strategic_campaigns", campaign_path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    result = module.run_campaigns()
    assert result["synthetic"] is True
    assert result["all_expected_findings_present"] is True
    scenarios = {item["scenario"]: item for item in result["campaigns"]}
    assert "TEMPORAL_FAN_IN" in scenarios["mule_collection"]["observed_findings"]
    assert "TEMPORAL_CLOSED_CYCLE" in scenarios["three_account_cycle"]["observed_findings"]
    assert scenarios["low_and_slow_outside_window"]["observed_findings"] == []
    benign = scenarios["benign_merchant_high_volume"]
    assert benign["label"] == 0
    assert "TEMPORAL_FAN_IN" in benign["observed_findings"]
    assert "must not block" in benign["interpretation"]
    assert result["tenant_isolation"]["same_local_ids_allowed"] is True
    assert result["tenant_isolation"]["accepted_edges"] == 2


def test_frozen_adversarial_fixture_compares_models_at_equal_alert_budget():
    fixture = Path(__file__).parent / "fixtures" / "strategic_fraud_holdout_v1.json"
    payload = json.loads(fixture.read_text(encoding="utf-8"))
    records = payload["records"]
    assert payload["synthetic"] is True
    assert len(records) == 24
    labels = [r["label"] for r in records]
    budget = 6
    baseline = adversarial_metrics(labels, [r["baseline_score"] for r in records], alert_budget=budget)
    candidate = adversarial_metrics(labels, [r["candidate_score"] for r in records], alert_budget=budget)
    assert candidate["true_positives"] > baseline["true_positives"]
    assert candidate["alerts"] == baseline["alerts"] == budget

def test_temporal_graph_counts_distinct_counterparties_and_deduplicates():
    graph = TemporalFraudGraph()
    signals = []
    for i in range(4):
        signals += graph.add("bank-a", f"payer-{i}", "hub", 1000 + i, f"tx-{i}")
    # Repeated transactions by one payer cannot satisfy the five-payer motif.
    signals += graph.add("bank-a", "payer-0", "hub", 1005, "tx-repeat-1")
    signals += graph.add("bank-a", "payer-0", "hub", 1006, "tx-repeat-2")
    assert not any(signal.code == "TEMPORAL_FAN_IN" for signal in signals)
    signals += graph.add("bank-a", "payer-4", "hub", 1007, "tx-4")
    assert any(signal.code == "TEMPORAL_FAN_IN" for signal in signals)
    # Retries do not create duplicate edges or counterparties.
    assert graph.add("bank-a", "payer-4", "hub", 1008, "tx-4") == []


def test_temporal_graph_detects_three_account_closed_cycle():
    graph = TemporalFraudGraph()
    graph.add("bank-a", "account-a", "account-b", 4000, "cycle-1")
    graph.add("bank-a", "account-b", "account-c", 4010, "cycle-2")
    result = graph.add("bank-a", "account-c", "account-a", 4020, "cycle-3")
    assert any(signal.code == "TEMPORAL_CLOSED_CYCLE" for signal in result)


def test_attested_payment_sequence_requires_order_and_pressure_cue():
    event_sequence = [
        {"name": "PAYMENT_SCREEN_OPENED", "elapsed_ms": 0},
        {"name": "BENEFICIARY_ADDED", "elapsed_ms": 1000},
        {"name": "BENEFICIARY_DETAILS_ENTERED", "elapsed_ms": 4000},
        {"name": "AUTHENTICATION_STARTED", "elapsed_ms": 8000},
        {"name": "AUTHENTICATION_PASSED", "elapsed_ms": 12000},
        {"name": "PAYMENT_SUBMITTED", "elapsed_ms": 15000},
    ]
    payload = SessionSignalsIn(
        session_id="session-sequence-1", account_id="account-1",
        signals={
            "integrity": {"verified": True, "provider": "play_integrity",
                          "app_recognized": True, "device_integrity": True},
            "on_call": True, "event_sequence": event_sequence,
        },
    )
    finding = detect_coached_payment_sequence(payload.signals.model_dump())
    assert finding is not None
    assert finding["detector"] == "session_attack_sequence_v1"
    assert finding["flow_elapsed_ms"] == 14000
    assert finding["matched_events"] == [
        "BENEFICIARY_ADDED", "BENEFICIARY_DETAILS_ENTERED",
        "AUTHENTICATION_STARTED", "AUTHENTICATION_PASSED", "PAYMENT_SUBMITTED",
    ]
    assert finding["pressure_indicators"] == ["ON_CALL"]
    # The same client event sequence is not trusted without a verifier-issued verdict.
    unverified = payload.signals.model_dump()
    unverified["integrity"]["verified"] = False
    assert detect_coached_payment_sequence(unverified) is None
    # An ordinary sequence without a pressure/coaching cue is not promoted.
    unpressured = payload.signals.model_dump()
    unpressured["on_call"] = False
    assert detect_coached_payment_sequence(unpressured) is None


def test_session_event_schema_rejects_out_of_order_offsets_and_unknown_event_names():
    base = {"session_id": "session-sequence-2", "account_id": "account-2"}
    with pytest.raises(ValueError):
        SessionSignalsIn(**{**base, "signals": {"event_sequence": [
            {"name": "PAYMENT_SUBMITTED", "elapsed_ms": 10},
            {"name": "BENEFICIARY_ADDED", "elapsed_ms": 5},
        ]}})
    with pytest.raises(ValueError):
        SessionSignalsIn(**{**base, "signals": {"event_sequence": [
            {"name": "RAW_ACCOUNT_NUMBER_TYPED", "elapsed_ms": 10},
        ]}})
def test_graph_motifs_are_advisory_without_independent_corroboration():
    from app.decisioning import graph_motif_score
    # A legitimate high-volume shop has fan-in but no separate fraud evidence.
    score, corroborators = graph_motif_score("TEMPORAL_FAN_IN", "score", set())
    assert score == 0 and corroborators == []
    # Another graph motif or a generic high-value amount does not corroborate itself.
    score, corroborators = graph_motif_score(
        "TEMPORAL_FAN_IN", "score", {"HIGH_VALUE_TRANSACTION", "TEMPORAL_FAN_OUT"}
    )
    assert score == 0 and corroborators == []
    # Independent consortium / known-mule evidence allows a calibrated graph contribution.
    score, corroborators = graph_motif_score(
        "TEMPORAL_FAN_IN", "score", {"CONSORTIUM_REPORTED"}
    )
    assert score == 8 and corroborators == ["CONSORTIUM_REPORTED"]
    shadow_score, _ = graph_motif_score(
        "TEMPORAL_CLOSED_CYCLE", "shadow", {"ROUND_TRIP_CYCLE"}
    )
    assert shadow_score == 0


def test_reason_evidence_is_structured_without_raw_identifiers():
    from app.decisioning import _reason
    reason = _reason(
        "TEMPORAL_CLOSED_CYCLE", 0,
        evidence={"detector": "temporal_graph_v1", "motif": "TEMPORAL_CLOSED_CYCLE",
                  "distinct_counterparties_or_edges": 3},
    )
    assert reason["points"] == 0
    assert reason["evidence"]["detector"] == "temporal_graph_v1"
    assert "account-a" not in json.dumps(reason)


def test_temporal_graph_counterparty_thresholds_are_configurable():
    graph = TemporalFraudGraph(fan_in_threshold=3, fan_out_threshold=4)
    incoming = []
    for i in range(3):
        incoming += graph.add("bank-a", f"payer-{i}", "hub", 2000 + i, f"in-{i}")
    assert any(signal.code == "TEMPORAL_FAN_IN" for signal in incoming)
    outbound = []
    for i in range(3):
        outbound += graph.add("bank-a", "origin", f"payee-{i}", 3000 + i, f"out-{i}")
    assert not any(signal.code == "TEMPORAL_FAN_OUT" for signal in outbound)
    outbound += graph.add("bank-a", "origin", "payee-3", 3004, "out-3")
    assert any(signal.code == "TEMPORAL_FAN_OUT" for signal in outbound)


def test_temporal_graph_detects_rapid_pass_through_and_tenant_isolation():
    graph = TemporalFraudGraph()
    graph.add("bank-a", "origin", "intermediate", 1000, "incoming")
    graph.add("bank-a", "origin-2", "intermediate", 1050, "incoming-2")
    result = graph.add("bank-a", "intermediate", "destination", 1100, "outgoing")
    assert any(signal.code == "TEMPORAL_RAPID_PASS_THROUGH" for signal in result)
    assert not graph.add("bank-b", "origin", "intermediate", 1200, "same-local-id")



def _create_legacy_privacy_tables(engine, *, include_new=False):
    with engine.begin() as conn:
        for name in ("privacybudgetaccount", "privacy_budget_account"):
            if name == "privacy_budget_account" and not include_new:
                continue
            conn.exec_driver_sql(
                f'CREATE TABLE "{name}" ('
                'id INTEGER PRIMARY KEY AUTOINCREMENT, '
                'tenant_id VARCHAR(64) NOT NULL, period VARCHAR(7) NOT NULL, '
                'epsilon_spent FLOAT NOT NULL DEFAULT 0, max_epsilon FLOAT NOT NULL DEFAULT 2, '
                'updated_at VARCHAR NOT NULL DEFAULT "", '
                'CONSTRAINT uq_privacy_budget_tenant_period UNIQUE (tenant_id, period))'
            )
        for name in ("privacybudgetrelease", "privacy_budget_release"):
            if name == "privacy_budget_release" and not include_new:
                continue
            conn.exec_driver_sql(
                f'CREATE TABLE "{name}" ('
                'id INTEGER PRIMARY KEY AUTOINCREMENT, '
                'tenant_id VARCHAR(64) NOT NULL, release_id VARCHAR(128) NOT NULL, '
                'period VARCHAR(7) NOT NULL, epsilon FLOAT NOT NULL, '
                'result_json TEXT NOT NULL DEFAULT "{}", created_at VARCHAR NOT NULL DEFAULT "", '
                'CONSTRAINT uq_privacy_release_tenant_id UNIQUE (tenant_id, release_id))'
            )


def test_auto_schema_preparation_renames_legacy_privacy_tables_and_indexes():
    from sqlalchemy import inspect
    engine = create_engine("sqlite://")
    _create_legacy_privacy_tables(engine)
    with engine.begin() as conn:
        conn.exec_driver_sql(
            "INSERT INTO privacybudgetaccount (tenant_id, period, epsilon_spent, max_epsilon, updated_at) "
            "VALUES ('bank-a', '2026-12', 0.5, 2.0, '2026-12-01T00:00:00+00:00')"
        )
        conn.exec_driver_sql(
            "INSERT INTO privacybudgetrelease (tenant_id, release_id, period, epsilon, result_json, created_at) "
            "VALUES ('bank-a', 'release-1', '2026-12', 0.1, '{\"noisy_mean\":0.2}', '2026-12-01')"
        )
        conn.exec_driver_sql(
            "CREATE INDEX ix_privacybudgetaccount_tenant_id ON privacybudgetaccount (tenant_id)"
        )
    prepare_legacy_tables(engine)
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    assert "privacy_budget_account" in tables and "privacybudgetaccount" not in tables
    assert "privacy_budget_release" in tables and "privacybudgetrelease" not in tables
    index_names = {item["name"] for item in inspector.get_indexes("privacy_budget_account")}
    assert "ix_privacy_budget_account_tenant_id" in index_names
    with engine.connect() as conn:
        account = conn.exec_driver_sql(
            "SELECT epsilon_spent FROM privacy_budget_account WHERE tenant_id='bank-a'"
        ).scalar_one()
        release_count = conn.exec_driver_sql("SELECT COUNT(*) FROM privacy_budget_release").scalar_one()
    assert account == pytest.approx(0.5)
    assert release_count == 1
    engine.dispose()


def test_auto_schema_preparation_merges_dual_privacy_ledgers_without_resetting_budget():
    from sqlalchemy import inspect
    engine = create_engine("sqlite://")
    _create_legacy_privacy_tables(engine, include_new=True)
    with engine.begin() as conn:
        conn.exec_driver_sql(
            "INSERT INTO privacybudgetaccount (tenant_id, period, epsilon_spent, max_epsilon, updated_at) "
            "VALUES ('bank-a', '2026-12', 0.4, 2.0, '2026-12-01')"
        )
        conn.exec_driver_sql(
            "INSERT INTO privacy_budget_account (tenant_id, period, epsilon_spent, max_epsilon, updated_at) "
            "VALUES ('bank-a', '2026-12', 0.3, 1.5, '2026-12-02')"
        )
        conn.exec_driver_sql(
            "INSERT INTO privacybudgetaccount (tenant_id, period, epsilon_spent, max_epsilon, updated_at) "
            "VALUES ('bank-b', '2026-12', 0.2, 2.0, '2026-12-01')"
        )
        conn.exec_driver_sql(
            "INSERT INTO privacybudgetrelease (tenant_id, release_id, period, epsilon, result_json, created_at) "
            "VALUES ('bank-a', 'release-1', '2026-12', 0.1, '{\"noisy_mean\":0.2}', '2026-12-01')"
        )
        conn.exec_driver_sql(
            "INSERT INTO privacy_budget_release (tenant_id, release_id, period, epsilon, result_json, created_at) "
            "VALUES ('bank-a', 'release-1', '2026-12', 0.1, '{\"noisy_mean\":0.2}', '2026-12-01')"
        )
        conn.exec_driver_sql(
            "INSERT INTO privacybudgetrelease (tenant_id, release_id, period, epsilon, result_json, created_at) "
            "VALUES ('bank-b', 'release-2', '2026-12', 0.1, '{\"noisy_mean\":0.3}', '2026-12-02')"
        )
    prepare_legacy_tables(engine)
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    assert "privacybudgetaccount" not in tables
    assert "privacybudgetrelease" not in tables
    with engine.connect() as conn:
        bank_a_spent = conn.exec_driver_sql(
            "SELECT epsilon_spent, max_epsilon FROM privacy_budget_account "
            "WHERE tenant_id='bank-a' AND period='2026-12'"
        ).one()
        bank_b_spent = conn.exec_driver_sql(
            "SELECT epsilon_spent FROM privacy_budget_account WHERE tenant_id='bank-b'"
        ).scalar_one()
        releases = conn.exec_driver_sql("SELECT COUNT(*) FROM privacy_budget_release").scalar_one()
    assert bank_a_spent[0] == pytest.approx(0.7)
    assert bank_a_spent[1] == pytest.approx(1.5)
    assert bank_b_spent == pytest.approx(0.2)
    assert releases == 2
    engine.dispose()


def test_strategic_evidence_database_guard_rejects_update_and_delete():
    engine = create_engine("sqlite://")
    SQLModel.metadata.create_all(engine, tables=[StrategicEvidenceRecord.__table__])
    install_strategic_evidence_guard(engine)
    with Session(engine) as session:
        record = StrategicEvidenceRecord(
            assessment_id=1, transaction_id="txn-evidence-1", reason_index=0,
            reason_code="TEMPORAL_CLOSED_CYCLE", points=0,
            detector_version="temporal_graph_v1",
            evidence_json='{"motif":"TEMPORAL_CLOSED_CYCLE"}',
        )
        session.add(record)
        session.commit()
        record_id = record.id
        with pytest.raises(IntegrityError):
            session.exec(update(StrategicEvidenceRecord).where(
                StrategicEvidenceRecord.id == record_id).values(points=99))
            session.commit()
        session.rollback()
        with pytest.raises(IntegrityError):
            session.exec(select(StrategicEvidenceRecord).where(
                StrategicEvidenceRecord.id == record_id)).one()
            session.delete(record)
            session.commit()
        session.rollback()
        stored = session.exec(select(StrategicEvidenceRecord).where(
            StrategicEvidenceRecord.id == record_id)).one()
        assert stored.points == 0
        assert stored.evidence_json == '{"motif":"TEMPORAL_CLOSED_CYCLE"}'
    engine.dispose()

def test_privacy_budget_table_names_match_migration_contract():
    assert PrivacyBudgetAccount.__tablename__ == "privacy_budget_account"
    assert PrivacyBudgetRelease.__tablename__ == "privacy_budget_release"


def test_benchmark_reports_ranking_and_calibration_metrics():
    result = adversarial_metrics([1, 0, 1, 0], [0.9, 0.8, 0.7, 0.1], alert_budget=2, probabilities=[0.9, 0.8, 0.7, 0.1])
    assert result["average_precision"] == pytest.approx(5 / 6)
    assert result["roc_auc"] == pytest.approx(0.75)
    assert result["brier_score"] == pytest.approx(0.1875)
    assert 0 <= result["expected_calibration_error_10_bins"] <= 1

    risk_points = adversarial_metrics([1, 0], [90, 10], alert_budget=1)
    assert risk_points["average_precision"] == 1.0
    assert risk_points["brier_score"] is None
    assert risk_points["expected_calibration_error_10_bins"] is None
    assert risk_points["calibration_status"] == "NOT_SUPPLIED"


def test_consortium_hmac_rotation_keeps_active_and_previous_keys(monkeypatch):
    monkeypatch.setenv("CONSORTIUM_MEMBER_ID", "bank-a")
    monkeypatch.setenv("CONSORTIUM_KEY_ID", "key-2026")
    monkeypatch.setenv("CONSORTIUM_KEY", "active-shared-secret")
    monkeypatch.setenv("CONSORTIUM_PREVIOUS_KEYS", '{"key-2025":"previous-shared-secret"}')
    service = ConsortiumService()
    variants = service.indicators("account", "1234567890")
    assert [key_id for key_id, _ in variants] == ["key-2026", "key-2025"]
    assert service.indicator("account", "1234567890") == variants[0][1]
    assert len({digest for _, digest in variants}) == 2


def test_strategic_feature_drift_abstains_without_history_and_reports_stable_data():
    class FakeResult:
        def __init__(self, rows):
            self._rows = rows
        def all(self):
            return self._rows

    class FakeSession:
        def __init__(self, results):
            self.results = list(results)
        def exec(self, statement):
            return FakeResult(self.results.pop(0))

    empty = strategic_feature_drift(FakeSession([[], []]))
    assert empty["status"] == "INSUFFICIENT_HISTORY"
    assert empty["minimum_rows_per_window"] == 30

    reference = []
    current = []
    for i in range(60):
        hour = i % 24
        timestamp = f"2026-11-01T{hour:02d}:00:00+00:00"
        reference.append((1000.0 + (i % 7), timestamp, "WEB" if i % 2 else "MOBILE"))
        current.append((1000.0 + (i % 7), timestamp, "WEB" if i % 2 else "MOBILE"))
    result = strategic_feature_drift(FakeSession([reference, current]))
    assert result["status"] == "STABLE"
    assert result["policy"] == "DRIFT_IS_ADVISORY_ONLY"
    assert {item["feature"] for item in result["features"]} == {
        "log_amount", "hour_sin", "hour_cos", "channel_rarity"
    }


def test_population_stability_index_abstains_then_detects_material_drift():
    insufficient = population_stability_index([1, 2, 3], [100, 101, 102])
    assert not insufficient["available"]
    reference = [float(i) for i in range(100)]
    stable = population_stability_index(reference, reference)
    shifted = population_stability_index(reference, [float(i + 1000) for i in range(100)])
    assert stable["available"] and stable["status"] == "STABLE"
    assert shifted["status"] == "HIGH_DRIFT"
    assert shifted["psi"] > stable["psi"]

def test_shadow_first_detector_modes_are_seeded_and_validated():
    rules = defaults()
    assert rules["strategic_novelty_mode"] == "shadow"
    assert rules["strategic_device_mode"] == "shadow"
    assert rules["strategic_graph_mode"] == "shadow"
    assert rules["strategic_sequence_mode"] == "shadow"
    validate_cross_field(rules)
    assert parse_value("strategic_graph_mode", "score") == "score"
    with pytest.raises(ValueError):
        validate_cross_field({**rules, "strategic_graph_mode": "automatic"})
    with pytest.raises(ValueError):
        validate_cross_field({**rules, "strategic_sequence_mode": "automatic"})

def test_consortium_feed_uses_previous_signing_key_and_rejects_replay(monkeypatch):
    engine = create_engine("sqlite://")
    SQLModel.metadata.create_all(engine, tables=[
        ConsortiumFeedReceipt.__table__, ConsortiumIndicator.__table__,
        ConsortiumDispute.__table__, ConsortiumAggregate.__table__,
    ])
    monkeypatch.setenv("CONSORTIUM_MEMBER_ID", "bank-local")
    monkeypatch.setenv("CONSORTIUM_PEERS",
                       json.dumps([{"id": "peer-a", "secret": "new-secret",
                                    "previous_secrets": ["old-secret"]}]))
    service = ConsortiumService()
    body = {
        "member": "peer-a",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "feed_id": "feed-001",
        "full": True,
        "indicators": [],
        "privacy_aggregates": [{
            "metric": "confirmed_fraud_risk_score_mean",
            "release_id": "aggregate-001",
            "value": 0.4,
            "epsilon": 0.1,
            "mechanism": "LAPLACE_MEAN",
        }],
        "retracted": [],
    }
    signature = sign(body, "old-secret")
    with Session(engine) as session:
        first = service.ingest(session, body, signature)
        replay = service.ingest(session, body, signature)
        assert first["member"] == "peer-a"
        assert replay["replayed"] is True
        changed_aggregate = {
            **body,
            "feed_id": "feed-002",
            "generated_at": (datetime.now(timezone.utc) + timedelta(seconds=1)).isoformat(),
            "privacy_aggregates": [{
                "metric": "confirmed_fraud_risk_score_mean",
                "release_id": "aggregate-001",
                "value": 0.9,
                "epsilon": 0.1,
                "mechanism": "LAPLACE_MEAN",
            }],
        }
        changed_result = service.ingest(session, changed_aggregate,
                                        sign(changed_aggregate, "old-secret"))
        assert changed_result["privacy_aggregates_skipped"] == 1
        stored_aggregate = session.exec(select(ConsortiumAggregate).where(
            ConsortiumAggregate.reporter == "peer-a",
            ConsortiumAggregate.release_id == "aggregate-001")).one()
        assert stored_aggregate.value == pytest.approx(0.4)
        malformed = {**body, "feed_id": "feed-malformed",
                     "generated_at": (datetime.now(timezone.utc) + timedelta(seconds=2)).isoformat(),
                     "indicators": "not-a-list"}
        with pytest.raises(PermissionError):
            service.ingest(session, malformed, sign(malformed, "old-secret"))
        stale = {**body, "feed_id": "feed-stale",
                 "generated_at": (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()}
        with pytest.raises(PermissionError):
            service.ingest(session, stale, sign(stale, "old-secret"))
        naive_timestamp = {**body, "feed_id": "feed-naive",
                           "generated_at": datetime.now().replace(tzinfo=None).isoformat()}
        with pytest.raises(PermissionError):
            service.ingest(session, naive_timestamp, sign(naive_timestamp, "old-secret"))
    engine.dispose()

def test_persistent_graph_transaction_ids_are_unique_per_bank_not_globally():
    engine = create_engine("sqlite://")
    SQLModel.metadata.create_all(engine, tables=[GraphEdge.__table__])
    with Session(engine) as session:
        session.add_all([
            GraphEdge(transaction_id="same-local-id", sender="a1", receiver="b1", amount=10,
                      tenant_id="bank-a", timestamp="2026-01-01T00:00:00+00:00"),
            GraphEdge(transaction_id="same-local-id", sender="a2", receiver="b2", amount=20,
                      tenant_id="bank-b", timestamp="2026-01-01T00:00:00+00:00"),
        ])
        session.commit()
        assert len(session.exec(select(GraphEdge)).all()) == 2
        session.add(GraphEdge(transaction_id="same-local-id", sender="a3", receiver="b3", amount=30,
                              tenant_id="bank-a", timestamp="2026-01-01T00:00:00+00:00"))
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()
    engine.dispose()
