#!/usr/bin/env python3
"""Deterministic synthetic campaign harness for Sentinel's temporal graph motifs.

This is a detector regression/simulation tool, not evidence of production fraud
performance. It never calls a live scoring API and uses no real account identifiers.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Dict, Iterable, List, Tuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sentinel-ng-core"))
from app.strategic_intelligence import TemporalFraudGraph  # noqa: E402


Event = Tuple[str, str, float, str]


def _observe(events: Iterable[Event], tenant: str = "bank-a") -> List[str]:
    graph = TemporalFraudGraph()
    found = set()
    for sender, receiver, timestamp, transaction_id in events:
        found.update(signal.code for signal in graph.add(
            tenant, sender, receiver, timestamp, transaction_id
        ))
    return sorted(found)


def run_campaigns() -> Dict[str, object]:
    campaigns = [
        {
            "scenario": "mule_collection",
            "label": 1,
            "events": [(f"payer-{i}", "mule-account", 1_000 + i, f"fanin-{i}") for i in range(8)],
            "expected": ["TEMPORAL_FAN_IN"],
            "interpretation": "A collection account receives funds from many distinct payers",
        },
        {
            "scenario": "mule_fan_out",
            "label": 1,
            "events": [("mule-source", f"cashout-{i}", 2_000 + i, f"fanout-{i}") for i in range(8)],
            "expected": ["TEMPORAL_FAN_OUT"],
            "interpretation": "One source distributes funds to many distinct beneficiaries",
        },
        {
            "scenario": "rapid_pass_through",
            "label": 1,
            "events": [
                ("funder-a", "intermediate", 3_000, "rapid-in-1"),
                ("funder-b", "intermediate", 3_050, "rapid-in-2"),
                ("intermediate", "cashout", 3_100, "rapid-out"),
            ],
            "expected": ["TEMPORAL_RAPID_PASS_THROUGH"],
            "interpretation": "Funds from multiple sources are forwarded quickly",
        },
        {
            "scenario": "three_account_cycle",
            "label": 1,
            "events": [
                ("account-a", "account-b", 4_000, "cycle-1"),
                ("account-b", "account-c", 4_010, "cycle-2"),
                ("account-c", "account-a", 4_020, "cycle-3"),
            ],
            "expected": ["TEMPORAL_CLOSED_CYCLE"],
            "interpretation": "A directed transfer closes a three-account circulation cycle",
        },
        {
            "scenario": "benign_merchant_high_volume",
            "label": 0,
            "events": [(f"customer-{i}", "legitimate-merchant", 5_000 + i, f"merchant-{i}") for i in range(12)],
            "expected": ["TEMPORAL_FAN_IN"],
            "interpretation": "Negative control: merchant context is required; fan-in alone must not block",
        },
        {
            "scenario": "low_and_slow_outside_window",
            "label": 1,
            "events": [(f"slow-payer-{i}", "slow-mule", 6_000 + i * 8 * 86_400, f"slow-{i}") for i in range(8)],
            "expected": [],
            "interpretation": "Transfers spaced beyond the seven-day window should not satisfy a burst motif",
        },
        {
            "scenario": "duplicate_transaction_retry",
            "label": 0,
            "events": [
                ("payer-1", "recipient", 7_000, "same-local-id"),
                ("payer-1", "recipient", 7_001, "same-local-id"),
                ("payer-2", "recipient", 7_002, "distinct-id"),
            ],
            "expected": [],
            "interpretation": "A retried transaction ID must not inflate network evidence",
        },
    ]

    results = []
    for campaign in campaigns:
        observed = _observe(campaign["events"])
        expected = campaign["expected"]
        results.append({
            "scenario": campaign["scenario"],
            "label": campaign["label"],
            "event_count": len(campaign["events"]),
            "expected_findings": expected,
            "observed_findings": observed,
            "expected_findings_present": all(code in observed for code in expected),
            "unexpected_findings": sorted(set(observed) - set(expected)),
            "findings_match_expectation": (
                all(code in observed for code in expected)
                and set(observed).issubset(set(expected))
            ),
            "interpretation": campaign["interpretation"],
        })

    # The same local account and transaction IDs in different banks stay isolated.
    shared_graph = TemporalFraudGraph()
    tenant_a = shared_graph.add("bank-a", "payer", "recipient", 8_000, "local-txn-1")
    tenant_b = shared_graph.add("bank-b", "payer", "recipient", 8_001, "local-txn-1")

    return {
        "dataset_id": "sentinel_temporal_campaigns_v1",
        "synthetic": True,
        "evidence_grade": "SYNTHETIC_DETECTOR_REGRESSION_ONLY",
        "campaign_count": len(results),
        "campaigns": results,
        "tenant_isolation": {
            "same_local_ids_allowed": True,
            "accepted_edges": shared_graph.edge_count,
            "bank_a_findings": sorted({signal.code for signal in tenant_a}),
            "bank_b_findings": sorted({signal.code for signal in tenant_b}),
        },
        "all_expected_findings_present": all(row["findings_match_expectation"] for row in results),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = run_campaigns()
    rendered = json.dumps(result, indent=2, sort_keys=True)
    if args.output:
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    if not result["all_expected_findings_present"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
