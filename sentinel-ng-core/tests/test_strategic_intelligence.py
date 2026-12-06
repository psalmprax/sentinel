import pytest

from app.strategic_intelligence import (
    RobustNoveltyDetector, TemporalFraudGraph, adversarial_metrics,
    device_consistency, privacy_preserving_cohort_release,
)


def test_novelty_requires_sufficient_reference_and_detects_new_pattern():
    detector = RobustNoveltyDetector(min_rows=10).fit([{"amount": 10 + i % 3, "velocity": 2} for i in range(20)])
    assert detector.score({"amount": 10, "velocity": 2}).unusual_features == ()
    result = detector.score({"amount": 500, "velocity": 2})
    assert result.available and result.unusual_features == ("amount",)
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
    result = adversarial_metrics([1, 0, 1, 0], [0.9, 0.8, 0.7, 0.1], alert_budget=2)
    assert result["alerts"] == 2
    assert result["true_positives"] == 2
    assert result["false_positives"] == 0
    assert result["recall"] == 1.0
