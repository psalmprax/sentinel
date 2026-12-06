import hashlib
from datetime import datetime, timedelta, timezone

import pytest

from app.adversarial_benchmark import (
    SCENARIOS,
    evaluate_at_equal_alert_budget,
    freeze_dataset,
    run_suite,
    transform,
)


def _rows(n=20):
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    rows = []
    for i in range(n):
        rows.append({
            "transaction_id": f"TX-{i:04d}",
            "sender_id": f"SENDER-{i % 4}",
            "receiver_id": f"PAYEE-{i % 3}",
            "amount": float(100 + i * 10),
            "channel": "MOBILE",
            "device_fingerprint": f"DEVICE-{i % 3}",
            "timestamp": (start + timedelta(days=i)).isoformat(),
            "label": 1 if i % 5 == 0 else 0,
            "incumbent_alert": 1 if i % 4 == 0 else 0,
        })
    return rows


def test_freeze_dataset_creates_disjoint_chronological_holdout():
    frozen = freeze_dataset(_rows(), "2026-01-10T00:00:00+00:00", "2026-01-14T00:00:00+00:00")
    manifest = frozen["manifest"]
    assert manifest["source_rows"] == 20
    assert manifest["train_rows"] == 9
    assert manifest["embargo_rows"] == 4
    assert manifest["holdout_rows"] == 6
    assert manifest["transaction_id_overlap"] == 0
    assert len(manifest["source_sha256"]) == 64


def test_freeze_dataset_rejects_time_leakage_and_duplicate_ids():
    with pytest.raises(ValueError):
        freeze_dataset(_rows(), "2026-01-20T00:00:00+00:00", "2026-01-10T00:00:00+00:00")
    rows = _rows()
    rows[1]["transaction_id"] = rows[0]["transaction_id"]
    with pytest.raises(ValueError):
        freeze_dataset(rows, "2026-01-10T00:00:00+00:00", "2026-01-14T00:00:00+00:00")


def test_attack_transformations_are_deterministic_and_do_not_mutate_source():
    source = _rows(8)
    original = [dict(row) for row in source]
    for scenario in SCENARIOS:
        first = transform(source, scenario, seed=41)
        second = transform(source, scenario, seed=41)
        assert first == second
    assert source == original


def test_amount_fragmentation_conserves_value_and_labels():
    source = _rows(4)
    attacked = transform(source, "amount_fragmentation", seed=5)
    assert len(attacked) >= len(source) * 2
    for original in source:
        parent = original["transaction_id"]
        fragments = [row for row in attacked if row["transaction_id"].startswith(parent + "#frag")]
        assert len(fragments) >= 2
        assert sum(row["amount"] for row in fragments) == pytest.approx(original["amount"])
        assert all(row["label"] == original["label"] for row in fragments)


def test_holdout_transformations_never_move_rows_back_into_training_or_embargo():
    source = _rows(20)
    floor = "2026-01-11T00:00:00+00:00"
    holdout = [row for row in source if row["timestamp"] >= floor]
    for scenario in ("amount_fragmentation", "time_jitter", "multi_axis_evasion"):
        attacked = transform(holdout, scenario, seed=3, floor_timestamp=floor)
        assert all(row["timestamp"] >= floor for row in attacked)


def test_fragmented_holdout_is_evaluated_once_per_original_payment():
    source = _rows(12)
    attacked = transform(source, "amount_fragmentation", seed=5)
    first_parent = hashlib.sha256(b"TX-0000").hexdigest()[:16]
    scores = [100.0 if row["adversarial_parent"] == first_parent else 0.0 for row in attacked]
    budget = sum(int(row["incumbent_alert"]) for row in source)
    report = evaluate_at_equal_alert_budget(attacked, scores, budget_alerts=budget)
    assert report["transformed_rows"] == len(attacked)
    assert report["holdout_rows"] == len(source)
    assert report["alerts"] == budget
    assert report["incumbent"] is not None
    assert report["incumbent_alert_count"] == budget
    assert report["incumbent_same_alert_budget"] is True
    assert report["fragment_aggregation"].startswith("one source payment")


def test_challenger_is_ranked_at_exact_incumbent_alert_budget():
    rows = _rows(20)
    scores = [float(i) for i in range(20)]
    report = evaluate_at_equal_alert_budget(rows, scores)
    assert report["alert_budget"] == sum(r["incumbent_alert"] for r in rows)
    assert report["alerts"] == report["alert_budget"]
    assert report["holdout_rows"] == 20
    assert "precision" in report and "recall" in report


def test_run_suite_is_reproducible_and_reports_every_scenario():
    rows = _rows(20)
    def scorer(payload):
        return {"risk_score": payload["amount"] / 1000.0 + (10 if payload["receiver_id"].startswith("PAYEE") else 0)}
    first = run_suite(rows, scorer, seed=9)
    second = run_suite(rows, scorer, seed=9)
    assert first["source_sha256"] == second["source_sha256"]
    assert [r["transformation_sha256"] for r in first["scenarios"]] == [
        r["transformation_sha256"] for r in second["scenarios"]]
    assert {r["scenario"] for r in first["scenarios"]} == set(SCENARIOS)


def test_invalid_scores_and_alert_budget_are_rejected():
    rows = _rows(4)
    with pytest.raises(ValueError):
        evaluate_at_equal_alert_budget(rows, [1.0, float("nan"), 2.0, 3.0], budget_alerts=1)
    with pytest.raises(ValueError):
        evaluate_at_equal_alert_budget(rows, [1.0] * 4, budget_alerts=5)
