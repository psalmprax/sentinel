#!/usr/bin/env python3
"""Evaluate exported Sentinel scores on a frozen labelled adversarial holdout.

Run from repository root:
  python scripts/run_strategic_benchmark.py
  python scripts/run_strategic_benchmark.py --input scored_holdout.json --output results.json

Input records must contain case_id, scenario, binary label, baseline_score and
candidate_score. Optional calibrated probabilities are supplied separately as
baseline_probability and candidate_probability. Never point a synthetic replay
at a production scoring endpoint.
"""
from __future__ import annotations

import argparse
import json
import math
import random
from pathlib import Path
import sys
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sentinel-ng-core"))
from app.strategic_intelligence import adversarial_metrics  # noqa: E402


def evaluate(records, score_key: str, fraction: float):
    labels = [int(r["label"]) for r in records]
    scores = [float(r[score_key]) for r in records]
    budget = min(len(records), max(0, math.ceil(len(records) * fraction)))
    probability_key = score_key.replace("_score", "_probability")
    probabilities = (
        [float(record[probability_key]) for record in records]
        if all(probability_key in record for record in records) else None
    )
    overall = adversarial_metrics(labels, scores, alert_budget=budget,
                                  probabilities=probabilities)
    by_scenario = {}
    for scenario in sorted({str(r["scenario"]) for r in records}):
        group = [r for r in records if str(r["scenario"]) == scenario]
        group_budget = min(len(group), max(0, math.ceil(len(group) * fraction)))
        group_probabilities = (
            [float(r[probability_key]) for r in group]
            if all(probability_key in r for r in group) else None
        )
        by_scenario[scenario] = adversarial_metrics(
            [int(r["label"]) for r in group],
            [float(r[score_key]) for r in group],
            alert_budget=group_budget,
            probabilities=group_probabilities,
        )
    return {"score_source": score_key, "overall": overall, "by_scenario": by_scenario}


def _percentile(values, probability: float):
    if not values:
        return None
    ordered = sorted(values)
    position = (len(ordered) - 1) * probability
    low = int(math.floor(position))
    high = int(math.ceil(position))
    if low == high:
        return float(ordered[low])
    weight = position - low
    return float(ordered[low] * (1.0 - weight) + ordered[high] * weight)


def bootstrap_delta_intervals(records, fraction: float, replicates: int = 1000,
                              seed: int = 42):
    """Paired, case-resampled percentile intervals for candidate-minus-baseline metrics."""
    if replicates < 100:
        raise ValueError("bootstrap replicates must be at least 100")
    if not records:
        raise ValueError("records must be non-empty")
    if not 0 < fraction <= 1:
        raise ValueError("fraction must be in (0, 1]")
    rng = random.Random(seed)
    n = len(records)
    deltas = {
        "precision": [], "recall": [], "false_positive_rate": [],
        "average_precision": [], "roc_auc": [], "brier_score": [],
        "expected_calibration_error_10_bins": [],
    }
    for _ in range(replicates):
        sample = [records[rng.randrange(n)] for _ in range(n)]
        labels = [int(row["label"]) for row in sample]
        budget = min(n, max(1, math.ceil(n * fraction)))
        baseline_probabilities = (
            [float(row["baseline_probability"]) for row in sample]
            if all("baseline_probability" in row for row in sample) else None
        )
        candidate_probabilities = (
            [float(row["candidate_probability"]) for row in sample]
            if all("candidate_probability" in row for row in sample) else None
        )
        baseline = adversarial_metrics(
            labels, [float(row["baseline_score"]) for row in sample],
            alert_budget=budget, probabilities=baseline_probabilities,
        )
        candidate = adversarial_metrics(
            labels, [float(row["candidate_score"]) for row in sample],
            alert_budget=budget, probabilities=candidate_probabilities,
        )
        for metric in deltas:
            left, right = baseline.get(metric), candidate.get(metric)
            # Recall and AP are undefined when a resample contains no positives; omit
            # those replicates instead of silently turning undefined into zero.
            if left is not None and right is not None:
                deltas[metric].append(float(right) - float(left))

    intervals = {}
    for metric, samples in deltas.items():
        intervals[metric] = {
            "valid_replicates": len(samples),
            "mean_delta": (sum(samples) / len(samples)) if samples else None,
            "lower_95": _percentile(samples, 0.025),
            "upper_95": _percentile(samples, 0.975),
        }
    return {
        "method": "paired_case_bootstrap_percentile",
        "replicates_requested": replicates,
        "seed": seed,
        "delta": intervals,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, default=ROOT / "sentinel-ng-core/tests/fixtures/strategic_fraud_holdout_v1.json")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--alert-fraction", type=float)
    parser.add_argument("--require-frozen-holdout", action="store_true",
                        help="Require a non-synthetic, declared frozen temporal holdout and provenance manifest.")
    parser.add_argument("--minimum-records", type=int, default=1)
    parser.add_argument("--bootstrap-replicates", type=int, default=1000,
                        help="Paired bootstrap resamples for 95%% confidence intervals (minimum 100).")
    parser.add_argument("--bootstrap-seed", type=int, default=42)
    args = parser.parse_args()
    payload = json.loads(args.input.read_text(encoding="utf-8"))
    records = payload.get("records")
    if not isinstance(records, list) or not records:
        parser.error("input must contain a non-empty records array")
    if args.minimum_records < 1 or len(records) < args.minimum_records:
        parser.error(f"dataset has {len(records)} records; minimum is {args.minimum_records}")
    if args.bootstrap_replicates < 100:
        parser.error("--bootstrap-replicates must be at least 100")
    synthetic = bool(payload.get("synthetic", False))
    frozen_manifest = (
        payload.get("synthetic") is False
        and payload.get("frozen_holdout") is True
        and payload.get("temporal_holdout") is True
        and bool(payload.get("data_provenance"))
        and bool(payload.get("label_definition"))
        and bool(payload.get("label_cutoff"))
        and bool(payload.get("training_cutoff"))
        and bool(payload.get("holdout_start"))
        and bool(payload.get("holdout_end"))
    )
    temporal_bounds = None
    if frozen_manifest:
        try:
            def parse_time(value):
                parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
                if parsed.tzinfo is None or parsed.utcoffset() is None:
                    raise ValueError("timestamps must include a timezone offset")
                return parsed.astimezone(timezone.utc)

            temporal_bounds = {
                "training_cutoff": parse_time(payload["training_cutoff"]),
                "holdout_start": parse_time(payload["holdout_start"]),
                "holdout_end": parse_time(payload["holdout_end"]),
                "label_cutoff": parse_time(payload["label_cutoff"]),
            }
            if not (temporal_bounds["training_cutoff"] < temporal_bounds["holdout_start"]
                    <= temporal_bounds["holdout_end"] < temporal_bounds["label_cutoff"]):
                frozen_manifest = False
                temporal_bounds = None
        except (TypeError, ValueError):
            frozen_manifest = False
            temporal_bounds = None
    if args.require_frozen_holdout and not frozen_manifest:
        parser.error("real frozen temporal holdout manifest required with ISO-8601 training_cutoff, "
                     "holdout_start, holdout_end and label_cutoff, ordered as "
                     "training_cutoff < holdout_start <= holdout_end < label_cutoff")
    fraction = args.alert_fraction if args.alert_fraction is not None else float(payload.get("alert_fraction", 0.25))
    if not 0 < fraction <= 1:
        parser.error("--alert-fraction must be in (0, 1]")
    required = {"case_id", "scenario", "label", "baseline_score", "candidate_score"}
    case_ids = set()
    probability_rows = 0
    for i, record in enumerate(records):
        if not isinstance(record, dict):
            parser.error(f"record {i} must be an object")
        missing = required - set(record)
        if missing:
            parser.error(f"record {i} missing fields: {sorted(missing)}")
        if not isinstance(record["case_id"], str) or not record["case_id"].strip():
            parser.error(f"record {i} case_id must be a non-empty string")
        if record["case_id"] in case_ids:
            parser.error(f"duplicate case_id at record {i}: {record['case_id']}")
        case_ids.add(record["case_id"])
        if not isinstance(record["scenario"], str) or not record["scenario"].strip():
            parser.error(f"record {i} scenario must be a non-empty string")
        if record["label"] not in (0, 1):
            parser.error(f"record {i} label must be binary")
        for score_key in ("baseline_score", "candidate_score"):
            try:
                score = float(record[score_key])
            except (TypeError, ValueError):
                parser.error(f"record {i} has invalid {score_key}")
            if not math.isfinite(score):
                parser.error(f"record {i} has non-finite {score_key}")
        probability_fields = ("baseline_probability", "candidate_probability")
        present_probabilities = [field in record for field in probability_fields]
        if any(present_probabilities) and not all(present_probabilities):
            parser.error(f"record {i} must provide both baseline_probability and candidate_probability")
        if all(present_probabilities):
            probability_rows += 1
        for probability_key in probability_fields:
            if probability_key in record:
                try:
                    probability = float(record[probability_key])
                except (TypeError, ValueError):
                    parser.error(f"record {i} has invalid {probability_key}")
                if not math.isfinite(probability) or not 0.0 <= probability <= 1.0:
                    parser.error(f"record {i} {probability_key} must be finite and in [0, 1]")
        if args.require_frozen_holdout:
            if record.get("split") not in ("holdout", "test") or not record.get("event_timestamp"):
                parser.error(f"record {i} needs split=test/holdout and event_timestamp")
            try:
                event_time = parse_time(record["event_timestamp"])
            except (TypeError, ValueError):
                parser.error(f"record {i} event_timestamp must be timezone-aware ISO-8601")
            if temporal_bounds and not (
                temporal_bounds["holdout_start"] <= event_time <= temporal_bounds["holdout_end"]
            ):
                parser.error(f"record {i} event_timestamp is outside the declared temporal holdout")
    if probability_rows not in (0, len(records)):
        parser.error("calibrated probability columns must be supplied for every record or for none")
    result = {
        "dataset_id": payload.get("dataset_id", args.input.stem),
        "synthetic": synthetic,
        "evidence_grade": ("SYNTHETIC_SMOKE_ONLY" if synthetic else
                           "DECLARED_FROZEN_TEMPORAL_HOLDOUT_NOT_INDEPENDENTLY_VERIFIED"
                           if frozen_manifest else "DEVELOPMENT_DATA_OR_UNVERIFIED_HOLDOUT"),
        "data_provenance": payload.get("data_provenance"),
        "label_definition": payload.get("label_definition"),
        "label_cutoff": payload.get("label_cutoff"),
        "training_cutoff": payload.get("training_cutoff"),
        "holdout_start": payload.get("holdout_start"),
        "holdout_end": payload.get("holdout_end"),
        "record_count": len(records),
        "alert_fraction": fraction,
        "baseline": evaluate(records, "baseline_score", fraction),
        "candidate": evaluate(records, "candidate_score", fraction),
    }
    result["delta"] = {
        "precision": (result["candidate"]["overall"]["precision"] or 0)
                     - (result["baseline"]["overall"]["precision"] or 0),
        "recall": (result["candidate"]["overall"]["recall"] or 0)
                  - (result["baseline"]["overall"]["recall"] or 0),
        "false_positives": result["candidate"]["overall"]["false_positives"]
                           - result["baseline"]["overall"]["false_positives"],
    }
    result["bootstrap_95_ci"] = bootstrap_delta_intervals(
        records, fraction, replicates=args.bootstrap_replicates, seed=args.bootstrap_seed
    )
    rendered = json.dumps(result, indent=2, sort_keys=True)
    if args.output:
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)


if __name__ == "__main__":
    main()
