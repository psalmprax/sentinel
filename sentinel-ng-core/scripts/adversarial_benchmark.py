#!/usr/bin/env python3
"""Replay one deterministic adversarial scenario against a disposable Sentinel staging API.

Example:
  python scripts/adversarial_benchmark.py --input labelled.csv --scenario amount_fragmentation \
    --train-end 2026-01-01T00:00:00Z --holdout-start 2026-02-01T00:00:00Z \
    --url http://127.0.0.1:8000 --api-key "$SENTINEL_API_KEY" \
    --confirm-disposable-environment --out report.json

Each scenario must be run against a freshly reset, isolated database. The tool writes transactions
to the configured API; it must never be pointed at production or a bank's live system.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from pathlib import Path
from typing import Dict
from urllib.parse import urlparse

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.adversarial_benchmark import evaluate_at_equal_alert_budget, freeze_dataset, transform  # noqa: E402
from app.benchmark import PAYLOAD_FIELDS  # noqa: E402


def read_rows(path: str) -> list:
    rows = []
    with open(path, newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames or "label" not in reader.fieldnames:
            raise ValueError("the frozen CSV must contain a binary label column")
        for raw in reader:
            row: Dict = dict(raw)
            try:
                label = float(raw.get("label", ""))
            except (TypeError, ValueError) as exc:
                raise ValueError("every row must have a binary 0/1 label") from exc
            if label not in (0.0, 1.0):
                raise ValueError("every row must have a binary 0/1 label")
            row["label"] = int(label)
            if raw.get("amount") not in (None, ""):
                row["amount"] = float(raw["amount"])
            if raw.get("incumbent_alert") not in (None, ""):
                row["incumbent_alert"] = int(float(raw["incumbent_alert"]))
            else:
                row.pop("incumbent_alert", None)
            for key in ("warmup", "incumbent_score"):
                row.pop(key, None)
            rows.append(row)
    return rows


def post_score(client: httpx.Client, url: str, api_key: str, payload: Dict) -> float:
    body = {key: value for key, value in payload.items() if key in PAYLOAD_FIELDS}
    response = client.post(url.rstrip("/") + "/v1/score", json=body,
                           headers={"X-Sentinel-Key": api_key, "X-Replay-Clock": "transaction"})
    if response.status_code != 200:
        raise RuntimeError(f"{body.get('transaction_id')}: HTTP {response.status_code}: {response.text[:400]}")
    return float(response.json()["risk_score"])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--input", required=True, help="chronological labelled CSV")
    parser.add_argument("--scenario", required=True, choices=(
        "amount_fragmentation", "channel_rotation", "device_churn", "time_jitter",
        "receiver_rotation", "multi_axis_evasion"))
    parser.add_argument("--train-end", required=True, help="exclusive ISO-8601 training cutoff")
    parser.add_argument("--holdout-start", required=True, help="inclusive ISO-8601 holdout cutoff")
    parser.add_argument("--url", required=True, help="isolated staging API base URL")
    parser.add_argument("--api-key", default=os.getenv("SENTINEL_API_KEY", ""))
    parser.add_argument("--seed", type=int, default=17)
    parser.add_argument("--out", default="adversarial-report.json")
    parser.add_argument("--confirm-disposable-environment", action="store_true",
                        help="required acknowledgement that the target database is disposable")
    args = parser.parse_args()
    if not args.confirm_disposable_environment:
        parser.error("refusing to write transactions without --confirm-disposable-environment")
    if not args.api_key:
        parser.error("provide --api-key or set SENTINEL_API_KEY")
    target = urlparse(args.url)
    if target.scheme != "https" and target.hostname not in {"localhost", "127.0.0.1", "::1"}:
        parser.error("use HTTPS for non-loopback staging targets")
    # The isolated target must have SENTINEL_BENCHMARK_MODE=true; production explicitly rejects replay time.
    rows = read_rows(args.input)
    frozen = freeze_dataset(rows, args.train_end, args.holdout_start)
    train = frozen["train"]
    holdout = frozen["holdout"]
    attacked = transform(holdout, args.scenario, seed=args.seed, floor_timestamp=args.holdout_start)

    scores = []
    with httpx.Client(timeout=30.0) as client:
        # Build the account baselines only from the frozen training window.
        for row in train:
            post_score(client, args.url, args.api_key, row)
        for row in attacked:
            payload = {key: value for key, value in row.items()
                       if key not in {"label", "fraud_type", "incumbent_alert", "incumbent_score",
                                      "warmup", "adversarial_parent"}}
            scores.append(post_score(client, args.url, args.api_key, payload))

    # Keep the original holdout's reference alert count, even when fragmentation creates more rows.
    budget = (sum(bool(int(row["incumbent_alert"])) for row in holdout)
              if holdout and all("incumbent_alert" in row for row in holdout) else None)
    if budget is None:
        budget = max(1, round(len(holdout) * 0.01))
    report = {
        "schema": "sentinel-adversarial-live-replay-v1",
        "scenario": args.scenario,
        "seed": args.seed,
        "target": args.url.rstrip("/"),
        "source_manifest": frozen["manifest"],
        "train_replayed": len(train),
        "embargo_excluded": len(frozen["embargo"]),
        "original_holdout_rows": len(holdout),
        "transformed_holdout_rows": len(attacked),
        "metrics_at_equal_alert_budget": evaluate_at_equal_alert_budget(
            attacked, scores, budget_alerts=min(budget, len(attacked))),
        "warning": "Run only against a disposable, freshly reset staging database; this script persists scored transactions.",
    }
    output = Path(args.out)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
