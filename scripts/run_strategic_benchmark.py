#!/usr/bin/env python3
"""Evaluate exported Sentinel scores on a frozen labelled adversarial holdout.

Run from repository root:
  python scripts/run_strategic_benchmark.py
  python scripts/run_strategic_benchmark.py --input scored_holdout.json --output results.json

Input records must contain case_id, scenario, binary label, baseline_score and
candidate_score. Never point a synthetic replay at a production scoring endpoint.
"""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sentinel-ng-core"))
from app.strategic_intelligence import adversarial_metrics  # noqa: E402


def evaluate(records, score_key: str, fraction: float):
    labels = [int(r["label"]) for r in records]
    scores = [float(r[score_key]) for r in records]
    budget = min(len(records), max(0, math.ceil(len(records) * fraction)))
    overall = adversarial_metrics(labels, scores, alert_budget=budget)
    by_scenario = {}
    for scenario in sorted({str(r["scenario"]) for r in records}):
        group = [r for r in records if str(r["scenario"]) == scenario]
        group_budget = min(len(group), max(0, math.ceil(len(group) * fraction)))
        by_scenario[scenario] = adversarial_metrics(
            [int(r["label"]) for r in group],
            [float(r[score_key]) for r in group],
            alert_budget=group_budget,
        )
    return {"score_source": score_key, "overall": overall, "by_scenario": by_scenario}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, default=ROOT / "sentinel-ng-core/tests/fixtures/strategic_fraud_holdout_v1.json")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--alert-fraction", type=float)
    args = parser.parse_args()
    payload = json.loads(args.input.read_text(encoding="utf-8"))
    records = payload["records"]
    fraction = args.alert_fraction if args.alert_fraction is not None else float(payload.get("alert_fraction", 0.25))
    if not 0 < fraction <= 1:
        parser.error("--alert-fraction must be in (0, 1]")
    required = {"case_id", "scenario", "label", "baseline_score", "candidate_score"}
    for i, record in enumerate(records):
        missing = required - set(record)
        if missing:
            parser.error(f"record {i} missing fields: {sorted(missing)}")
    result = {
        "dataset_id": payload.get("dataset_id", args.input.stem),
        "synthetic": bool(payload.get("synthetic", False)),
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
    rendered = json.dumps(result, indent=2, sort_keys=True)
    if args.output:
        args.output.write_text(rendered + "\\n", encoding="utf-8")
    print(rendered)


if __name__ == "__main__":
    main()
