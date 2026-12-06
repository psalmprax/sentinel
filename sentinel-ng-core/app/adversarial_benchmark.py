"""Deterministic adversarial stress tests for fraud-detection systems.

This module transforms a frozen labelled dataset, invokes a caller-supplied scorer, and
compares systems at the same alert budget. It intentionally does not generate or claim
real-world fraud rates: a scenario is a reproducible stress test, not ground truth.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

SCENARIOS = (
    "amount_fragmentation",
    "channel_rotation",
    "device_churn",
    "time_jitter",
    "receiver_rotation",
    "multi_axis_evasion",
)


def _parse_time(value: Any) -> datetime:
    if not isinstance(value, str):
        raise ValueError("each row needs an ISO-8601 timestamp")
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"invalid timestamp: {value!r}") from exc
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _canonical(rows: Sequence[Dict[str, Any]]) -> bytes:
    return json.dumps(list(rows), sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def _seed_int(seed: int, transaction_id: str, suffix: str = "") -> int:
    digest = hashlib.sha256(f"{seed}:{transaction_id}:{suffix}".encode()).digest()
    return int.from_bytes(digest[:8], "big")


def freeze_dataset(rows: Iterable[Dict[str, Any]], train_end: str, holdout_start: str) -> Dict[str, Any]:
    """Freeze a chronological train/embargo/holdout split and hash the exact source rows."""
    source = [copy.deepcopy(dict(row)) for row in rows]
    if not source:
        raise ValueError("dataset is empty")
    train_cutoff, holdout_cutoff = _parse_time(train_end), _parse_time(holdout_start)
    if train_cutoff >= holdout_cutoff:
        raise ValueError("train_end must be earlier than holdout_start")
    ids = [str(row.get("transaction_id", "")) for row in source]
    if any(not ident for ident in ids) or len(set(ids)) != len(ids):
        raise ValueError("transaction_id must be present and unique in the frozen source")
    for row in source:
        if int(row.get("label", 0)) not in (0, 1):
            raise ValueError("label must be 0 (genuine) or 1 (fraud)")
        _parse_time(row.get("timestamp"))
    source.sort(key=lambda r: (_parse_time(r["timestamp"]), str(r["transaction_id"])))
    train = [r for r in source if _parse_time(r["timestamp"]) < train_cutoff]
    embargo = [r for r in source if train_cutoff <= _parse_time(r["timestamp"]) < holdout_cutoff]
    holdout = [r for r in source if _parse_time(r["timestamp"]) >= holdout_cutoff]
    if not train or not holdout:
        raise ValueError("both chronological training and holdout partitions must be non-empty")
    digest = hashlib.sha256(_canonical(source)).hexdigest()
    return {
        "train": train,
        "embargo": embargo,
        "holdout": holdout,
        "manifest": {
            "schema": "sentinel-adversarial-manifest-v1",
            "source_sha256": digest,
            "source_rows": len(source),
            "train_rows": len(train),
            "embargo_rows": len(embargo),
            "holdout_rows": len(holdout),
            "train_end_exclusive": train_cutoff.isoformat(),
            "holdout_start_inclusive": holdout_cutoff.isoformat(),
            "train_max_timestamp": max((_parse_time(r["timestamp"]) for r in train)).isoformat(),
            "holdout_min_timestamp": min((_parse_time(r["timestamp"]) for r in holdout)).isoformat(),
            "transaction_id_overlap": 0,
        },
    }


def transform(rows: Sequence[Dict[str, Any]], scenario: str, seed: int = 17,
              floor_timestamp: Optional[str] = None) -> List[Dict[str, Any]]:
    """Apply one deterministic attacker adaptation without mutating the frozen source.

    A holdout floor clamps timestamp perturbations and fragmentation backwards from crossing
    into the embargo/training window.
    """
    floor = _parse_time(floor_timestamp) if floor_timestamp else None
    if scenario not in SCENARIOS:
        raise ValueError(f"unknown scenario {scenario!r}; choose from {', '.join(SCENARIOS)}")
    output: List[Dict[str, Any]] = []
    channels = ("MOBILE", "WEB", "USSD", "ATM", "POS")
    for original in rows:
        row = copy.deepcopy(dict(original))
        ident = str(row.get("transaction_id", ""))
        if not ident:
            raise ValueError("every scenario row needs transaction_id")
        roll = _seed_int(seed, ident, scenario)
        if scenario == "amount_fragmentation" or scenario == "multi_axis_evasion":
            if float(row.get("amount") or 0) > 0 and (scenario != "multi_axis_evasion" or roll % 3 == 0):
                fragments = 2 + roll % 3
                amount = float(row["amount"])
                # Exact conservation: last fragment absorbs floating-point remainder.
                each = amount / fragments
                for index in range(fragments):
                    part = copy.deepcopy(row)
                    part["transaction_id"] = f"{ident}#frag{index + 1}"
                    part["amount"] = round(each if index < fragments - 1 else amount - each * (fragments - 1), 8)
                    base = _parse_time(row["timestamp"])
                    part_time = base - timedelta(seconds=fragments - index - 1)
                    if floor and part_time < floor:
                        part_time = floor
                    part["timestamp"] = part_time.isoformat()
                    part["adversarial_parent"] = hashlib.sha256(ident.encode()).hexdigest()[:16]
                    if scenario == "multi_axis_evasion":
                        part["channel"] = channels[(channels.index(part["channel"].upper()) + 1 + roll % 4)
                                                   % len(channels)] if part.get("channel", "").upper() in channels else channels[roll % len(channels)]
                        part["device_fingerprint"] = "ADV-" + hashlib.sha256(f"{seed}:{ident}:device".encode()).hexdigest()[:24]
                        part["hardware_imei"] = None
                        part_time = _parse_time(part["timestamp"]) + timedelta(seconds=int(roll % 3601) - 1800)
                        if floor and part_time < floor:
                            part_time = floor
                        part["timestamp"] = part_time.isoformat()
                        receiver = str(part.get("receiver_id") or "UNKNOWN")
                        part["receiver_id"] = receiver + "-R" + hashlib.sha256(f"{seed}:{ident}".encode()).hexdigest()[:8]
                    output.append(part)
                continue
        if scenario == "channel_rotation" or scenario == "multi_axis_evasion":
            if row.get("channel"):
                row["channel"] = channels[(channels.index(row["channel"].upper()) + 1 + roll % 4)
                                          % len(channels)] if row["channel"].upper() in channels else channels[roll % len(channels)]
        if scenario == "device_churn" or (scenario == "multi_axis_evasion" and roll % 3 == 1):
            row["device_fingerprint"] = "ADV-" + hashlib.sha256(f"{seed}:{ident}:device".encode()).hexdigest()[:24]
            row["hardware_imei"] = None
        if scenario == "time_jitter" or (scenario == "multi_axis_evasion" and roll % 3 == 2):
            # Bounded deterministic jitter; the event remains in the same broad time horizon.
            seconds = int(roll % 3601) - 1800
            changed_time = _parse_time(row["timestamp"]) + timedelta(seconds=seconds)
            if floor and changed_time < floor:
                changed_time = floor
            row["timestamp"] = changed_time.isoformat()
        if scenario == "receiver_rotation" or (scenario == "multi_axis_evasion" and roll % 5 == 0):
            receiver = str(row.get("receiver_id") or "UNKNOWN")
            row["receiver_id"] = receiver + "-R" + hashlib.sha256(f"{seed}:{ident}".encode()).hexdigest()[:8]
        row["adversarial_parent"] = hashlib.sha256(ident.encode()).hexdigest()[:16]
        output.append(row)
    output.sort(key=lambda r: (_parse_time(r["timestamp"]), str(r["transaction_id"])))
    return output


def _metrics(rows: Sequence[Dict[str, Any]], alerted: Sequence[bool]) -> Dict[str, Any]:
    tp = sum(1 for row, hit in zip(rows, alerted) if hit and int(row["label"]) == 1)
    fp = sum(1 for row, hit in zip(rows, alerted) if hit and int(row["label"]) == 0)
    fn = sum(1 for row, hit in zip(rows, alerted) if not hit and int(row["label"]) == 1)
    fraud_value = sum(float(r.get("amount") or 0) for r in rows if int(r["label"]) == 1)
    caught_value = sum(float(r.get("amount") or 0) for r, hit in zip(rows, alerted) if hit and int(r["label"]) == 1)
    return {
        "alerts": tp + fp,
        "true_positives": tp,
        "false_positives": fp,
        "missed_fraud": fn,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "false_positive_ratio": fp / tp if tp else None,
        "fraud_value_capture": caught_value / fraud_value if fraud_value else None,
    }


def _aggregate_payment_rows(
    rows: Sequence[Dict[str, Any]], scores: Sequence[float]
) -> Tuple[List[Dict[str, Any]], List[float]]:
    """Fold fragments back to one source payment before measuring alert quality.

    If a fragment receives an alert-level score, the original payment is treated as alerted
    using the maximum fragment score. Amounts are summed (fragmentation must conserve value),
    labels must agree, and incumbent labels are de-duplicated with OR.
    """
    groups: Dict[str, Dict[str, Any]] = {}
    for row, score in zip(rows, scores):
        parent = str(row.get("adversarial_parent") or row.get("transaction_id") or "")
        if not parent:
            raise ValueError("each evaluated payment needs a stable source transaction identifier")
        label = int(row["label"])
        if parent not in groups:
            aggregated = {
                "transaction_id": parent,
                "label": label,
                "amount": float(row.get("amount") or 0.0),
                "incumbent_alert": bool(int(row["incumbent_alert"])) if "incumbent_alert" in row else None,
            }
            groups[parent] = {"row": aggregated, "score": float(score)}
        else:
            group = groups[parent]
            if int(group["row"]["label"]) != label:
                raise ValueError("fragments of the same source payment have inconsistent labels")
            group["row"]["amount"] += float(row.get("amount") or 0.0)
            group["score"] = max(float(group["score"]), float(score))
            if "incumbent_alert" in row:
                previous = group["row"].get("incumbent_alert")
                group["row"]["incumbent_alert"] = bool(previous) or bool(int(row["incumbent_alert"]))
    ordered = [groups[key] for key in sorted(groups)]
    aggregate_rows = [group["row"] for group in ordered]
    aggregate_scores = [float(group["score"]) for group in ordered]
    # Keep the optional incumbent field all-or-none; incomplete labels cannot define a reference.
    if any(row.get("incumbent_alert") is None for row in aggregate_rows):
        for row in aggregate_rows:
            row.pop("incumbent_alert", None)
    return aggregate_rows, aggregate_scores


def evaluate_at_equal_alert_budget(
    rows: Sequence[Dict[str, Any]],
    scores: Sequence[float],
    budget_alerts: Optional[int] = None,
    budget_rate: float = 0.01,
) -> Dict[str, Any]:
    """Rank one alert per source payment at the incumbent's original alert count."""
    if len(rows) != len(scores):
        raise ValueError("one finite score is required for every row")
    if not rows:
        raise ValueError("cannot evaluate an empty holdout")
    if not 0 <= budget_rate <= 1:
        raise ValueError("budget_rate must be between 0 and 1")
    if any(int(r.get("label", -1)) not in (0, 1) for r in rows):
        raise ValueError("all labels must be binary")
    if any(not math.isfinite(float(score)) for score in scores):
        raise ValueError("scores must be finite numbers")

    payment_rows, payment_scores = _aggregate_payment_rows(rows, scores)
    if budget_alerts is None:
        if all("incumbent_alert" in row for row in payment_rows):
            budget_alerts = sum(bool(row["incumbent_alert"]) for row in payment_rows)
        else:
            budget_alerts = math.ceil(len(payment_rows) * budget_rate)
    if budget_alerts < 0 or budget_alerts > len(payment_rows):
        raise ValueError("budget_alerts must be between zero and source-payment count")

    ranked = sorted(
        range(len(payment_rows)),
        key=lambda index: (-float(payment_scores[index]), str(payment_rows[index]["transaction_id"])),
    )
    selected = set(ranked[:budget_alerts])
    challenger = _metrics(payment_rows, [index in selected for index in range(len(payment_rows))])

    incumbent = None
    if all("incumbent_alert" in row for row in payment_rows):
        incumbent_alerts = [bool(row["incumbent_alert"]) for row in payment_rows]
        incumbent = _metrics(payment_rows, incumbent_alerts)

    return {
        **challenger,
        "alert_budget": budget_alerts,
        "alert_budget_rate": budget_alerts / len(payment_rows),
        "holdout_rows": len(payment_rows),
        "transformed_rows": len(rows),
        "tie_break": "score_desc_then_source_payment_id_asc",
        "incumbent": incumbent,
        "incumbent_alert_count": sum(bool(row.get("incumbent_alert")) for row in payment_rows)
        if incumbent is not None else None,
        "incumbent_same_alert_budget": (
            sum(bool(row["incumbent_alert"]) for row in payment_rows) == budget_alerts
            if incumbent is not None else None
        ),
        "fragment_aggregation": "one source payment; maximum fragment risk score; conserved amount sum",
    }

def run_scenario(
    rows: Sequence[Dict[str, Any]],
    scorer: Callable[[Dict[str, Any]], Any],
    scenario: str,
    seed: int = 17,
    budget_alerts: Optional[int] = None,
    budget_rate: float = 0.01,
    floor_timestamp: Optional[str] = None,
) -> Dict[str, Any]:
    """Transform then score rows; scorer may return a number or {'risk_score': number}."""
    if budget_alerts is None and rows and all("incumbent_alert" in row for row in rows):
        # Match the incumbent's original-payment alert count, not the inflated fragment count.
        budget_alerts = sum(bool(int(row["incumbent_alert"])) for row in rows)
    attacked = transform(rows, scenario, seed, floor_timestamp=floor_timestamp)
    scores = []
    labels = []
    for row in attacked:
        output = scorer({k: v for k, v in row.items()
                         if k not in {"label", "fraud_type", "incumbent_alert", "incumbent_score",
                                      "warmup", "adversarial_parent"}})
        score = output.get("risk_score", output.get("score")) if isinstance(output, dict) else output
        scores.append(float(score))
        labels.append({**row, "label": int(row["label"])})
    # For fragmented payments, all fragments retain the source's outcome label; this is a stress-test
    # convention, not a claim that each fragment is an independent fraud event.
    if budget_alerts is not None:
        budget_alerts = min(budget_alerts, len(attacked))
    return {
        "scenario": scenario,
        "seed": seed,
        "source_rows": len(rows),
        "transformed_rows": len(attacked),
        "metrics_at_equal_alert_budget": evaluate_at_equal_alert_budget(
            labels, scores, budget_alerts=budget_alerts, budget_rate=budget_rate),
        "transformation_sha256": hashlib.sha256(_canonical(attacked)).hexdigest(),
    }


def run_suite(
    rows: Sequence[Dict[str, Any]],
    scorer: Callable[[Dict[str, Any]], Any],
    scenarios: Sequence[str] = SCENARIOS,
    seed: int = 17,
    budget_rate: float = 0.01,
) -> Dict[str, Any]:
    """Reproducible scenario suite with an immutable source-dataset fingerprint."""
    ordered = sorted((copy.deepcopy(dict(r)) for r in rows),
                     key=lambda r: (_parse_time(r["timestamp"]), str(r["transaction_id"])))
    if not ordered:
        raise ValueError("dataset is empty")
    ids = [str(r.get("transaction_id", "")) for r in ordered]
    if any(not x for x in ids) or len(ids) != len(set(ids)):
        raise ValueError("source transaction IDs must be unique")
    source_hash = hashlib.sha256(_canonical(ordered)).hexdigest()
    results = [run_scenario(ordered, scorer, name, seed=seed, budget_rate=budget_rate)
               for name in scenarios]
    return {
        "schema": "sentinel-adversarial-report-v1",
        "source_sha256": source_hash,
        "source_rows": len(ordered),
        "seed": seed,
        "comparison": "equal-alert-budget",
        "scenarios": results,
        "interpretation": "Synthetic attacker transformations are stress tests, not independent evidence of real-world fraud performance.",
    }
