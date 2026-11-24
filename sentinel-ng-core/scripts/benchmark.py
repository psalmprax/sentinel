#!/usr/bin/env python3
"""Benchmark Sentinel on labelled payments, optionally head to head with the bank's current system.

    # A bank's own history: label = confirmed outcome, incumbent_alert = what today's system did
    python scripts/benchmark.py --input history.csv --out reports/

    # Synthetic scenarios: checks each detector end to end. Says nothing about real-world rates.
    python scripts/benchmark.py --synthetic 20000 --out reports/

The replay uses a throwaway SQLite database and the payments' own timestamps for every
look-back window (SENTINEL_BENCHMARK_MODE), so production data is never touched.
See app/benchmark.py for the metrics and docs/BENCHMARK.md for how to run a fair comparison.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import random
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

NORMAL_REFS = ["rent", "school fees", "groceries", "invoice 2291", "airtime recharge", "salary advance", "transport",
               "contribution", "dinner", "fuel", "electricity bill", "", "", ""]


def synthetic(n: int, seed: int = 7) -> list:
    """Normal traffic plus the main scam typologies, with a rules-only 'incumbent' for comparison.

    The incumbent here is a classic threshold system (large amount, burst velocity, 'urgent' in
    the reference), standing in for a legacy engine; it is not any vendor's product."""
    rnd = random.Random(seed)
    start = datetime(2026, 6, 1, tzinfo=timezone.utc)
    customers = [f"C{i:05d}" for i in range(max(50, n // 40))]
    payees = {c: [f"P{c}_{j}" for j in range(3)] for c in customers}
    names = {p: f"Payee {p}" for ps in payees.values() for p in ps}
    rows, seq, clock = [], 0, start

    def add(sender, receiver, amount, label=0, fraud_type="", **extra):
        nonlocal seq, clock
        seq += 1
        clock += timedelta(seconds=rnd.randint(20, 400))
        recent = [r for r in rows[-200:] if r["sender_id"] == sender]
        burst = sum(1 for r in recent if r["timestamp"] >= (clock - timedelta(hours=24)).isoformat()) >= 10
        desc = extra.get("description", "")
        incumbent = int(amount >= 1_000_000 or burst or "urgent" in desc.lower())
        rows.append({"warmup": 0, "transaction_id": f"T{seq:07d}", "sender_id": sender, "receiver_id": receiver,
                     "amount": round(amount, 2),
                     "currency": "NGN", "channel": extra.pop("channel", "MOBILE"), "timestamp": clock.isoformat(),
                     "label": label, "fraud_type": fraud_type, "incumbent_alert": incumbent, **extra})

    # Warm-up: three months of each customer paying their regular payees, before the evaluation period
    for c in customers:
        for p in payees[c]:
            for k in range(3):
                clock_w = start - timedelta(days=90 - 25 * k, minutes=rnd.randint(0, 1440))
                amt = rnd.lognormvariate(9.6, 0.9) * (6 if rnd.random() < 0.15 else 1)
                rows.append({"transaction_id": f"W{c}{p}{k}", "sender_id": c, "receiver_id": p, "amount": round(amt, 2),
                             "currency": "NGN", "channel": "MOBILE", "timestamp": clock_w.isoformat(), "label": 0,
                             "fraud_type": "", "incumbent_alert": 0, "warmup": 1, "receiver_name": names[p]})
    warm_rows = len(rows)
    fraud_budget = int(n * 0.03)
    while len(rows) - warm_rows < n:
        c = rnd.choice(customers)
        roll = rnd.random()
        if fraud_budget > 0 and roll < 0.035:
            fraud_budget -= 1
            kind = rnd.choice(["INVOICE_REDIRECTION", "ACCIDENTAL_PAYMENT", "INVESTMENT", "SAFE_ACCOUNT",
                               "MONEY_MULE", "ADVANCE_FEE", "PURCHASE"])
            if kind == "INVOICE_REDIRECTION":
                supplier = rnd.choice(payees[c])
                amt = rnd.uniform(150_000, 900_000)
                add(c, supplier, amt, receiver_name=names[supplier], description="invoice")
                add(c, f"NEW_{seq}", amt * rnd.uniform(0.9, 1.1), 1, kind, receiver_name=names[supplier].upper(),
                    description=rnd.choice(["invoice", "new bank details", ""]))
            elif kind == "ACCIDENTAL_PAYMENT":
                amt = rnd.uniform(20_000, 300_000)
                add(f"STRANGER_{seq}", c, amt, direction="inflow")
                add(c, f"NEW_{seq}", amt, 1, kind, description=rnd.choice(["reversal", "abeg reverse", "refund", ""]))
            elif kind == "INVESTMENT":
                target, amt = f"NEW_{seq}", rnd.uniform(20_000, 60_000)
                for step in range(rnd.randint(3, 5)):
                    add(c, target, amt, 1, kind, description=rnd.choice(["guaranteed return", "investment", "",
                                                                          "profit withdrawal fee"]))
                    amt *= rnd.uniform(1.4, 2.2)
            elif kind == "SAFE_ACCOUNT":
                balance = rnd.uniform(200_000, 3_000_000)
                add(c, f"NEW_{seq}", balance * rnd.uniform(0.82, 0.98), 1, kind, sender_balance=balance,
                    payee_name_verdict=rnd.choice(["NO_MATCH", "NO_MATCH", "CLOSE_MATCH", ""]),
                    description=rnd.choice(["safe account", "", "transfer"]))
            elif kind == "MONEY_MULE":
                mule = f"MULE_{seq}"
                total = 0.0
                for k in range(rnd.randint(8, 14)):
                    amt = rnd.uniform(15_000, 80_000)
                    total += amt
                    add(f"VICTIM_{seq}_{k}", mule, amt, 0)
                add(mule, f"CASHOUT_{seq}", total * 0.92, 1, kind)
            elif kind == "ADVANCE_FEE":
                add(c, f"NEW_{seq}", rnd.uniform(50_000, 400_000), 1, kind, receiver_country="GB",
                    description=rnd.choice(["clearance fee", "customs clearance", "processing fee"]))
            else:  # a purchase scam with no tell-tale signal: should mostly be missed (keeps the test honest)
                add(c, f"NEW_{seq}", rnd.uniform(5_000, 60_000), 1, kind, description=rnd.choice(["item", "phone"]))
        else:
            payee = rnd.choice(payees[c]) if rnd.random() < 0.85 else f"NEWLEGIT_{seq}"
            big = rnd.random() < 0.04
            amt = rnd.uniform(300_000, 2_500_000) if big else rnd.lognormvariate(9.6, 0.9)
            add(c, payee, amt, receiver_name=names.get(payee), description=rnd.choice(NORMAL_REFS),
                sender_balance=amt * rnd.uniform(1.5, 30))
    return rows[:warm_rows + n]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--input", help="labelled CSV (see app/benchmark.py for columns)")
    source.add_argument("--amlworld", help="IBM AMLworld *_Trans.csv (Kaggle: IBM Transactions for AML)")
    source.add_argument("--samld", help="SAML-D CSV (Kaggle: SAML-D)")
    source.add_argument("--synthetic", type=int, help="generate this many synthetic payments")
    parser.add_argument("--out", default="benchmark-report", help="directory for report.json and report.md")
    parser.add_argument("--jurisdiction", default=os.getenv("SENTINEL_JURISDICTION", "ng"))
    parser.add_argument("--limit", type=int, help="only the first N rows of a public dataset (they are millions)")
    parser.add_argument("--warmup-fraction", type=float, default=0.2,
                        help="share of a public dataset replayed to build history but not measured")
    args = parser.parse_args()

    work = tempfile.mkdtemp(prefix="sentinel-bench-")
    os.environ.update({"DATABASE_URL": f"sqlite:///{work}/bench.db", "SENTINEL_BENCHMARK_MODE": "true",
                       "ENV": "development", "SENTINEL_JURISDICTION": args.jurisdiction,
                       "SENTINEL_API_KEY": os.getenv("SENTINEL_API_KEY", "benchmark-master-key-0123456789abcdef"),
                       # No Redis or NATS needed: the engine falls back to in-process state and an outbox
                       "REDIS_URL": os.getenv("BENCH_REDIS_URL", "redis://127.0.0.1:6399/0"),
                       "NATS_URL": "nats://127.0.0.1:4299", "SCORING_RATE_LIMIT": "1000000/minute",
                       "SENTINEL_EXPERIMENTAL": "false", "OTEL_SDK_DISABLED": "true", "LOG_LEVEL": "WARNING"})
    import logging

    logging.disable(logging.WARNING)
    from fastapi.testclient import TestClient

    from app import benchmark
    from app.main import app

    if args.amlworld or args.samld:
        # Public AML datasets: an international deployment in the dataset's main currency
        os.environ["SENTINEL_JURISDICTION"] = "intl"
        os.environ["SENTINEL_REPORTING_CURRENCY"] = "USD" if args.amlworld else "GBP"
    if args.input:
        rows = benchmark.read_csv(args.input)
        title = f"Detection benchmark: {Path(args.input).name}"
    elif args.amlworld:
        rows = benchmark.read_amlworld(args.amlworld, args.limit, args.warmup_fraction)
        title = f"IBM AMLworld: {Path(args.amlworld).name} (laundering labels; synthetic, independent of Sentinel)"
    elif args.samld:
        rows = benchmark.read_samld(args.samld, args.limit, args.warmup_fraction)
        title = f"SAML-D: {Path(args.samld).name} (laundering labels; synthetic, independent of Sentinel)"
    else:
        path = Path(work) / "synthetic.csv"
        data = synthetic(args.synthetic)
        fields = sorted({k for r in data for k in r})
        with open(path, "w", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            writer.writerows(data)
        rows = benchmark.read_csv(str(path))
        title = "Synthetic scenario benchmark (detector check, not real-world performance)"

    headers = {"X-Sentinel-Key": os.environ["SENTINEL_API_KEY"], "X-Replay-Clock": "transaction"}
    with TestClient(app) as client:
        if args.amlworld or args.samld:
            # The datasets are dated 2022: publish rates of that time, and don't call them stale
            os.environ["FX_MAX_AGE_HOURS"] = "1000000"
            client.put("/v1/admin/fx/rates", json={"base": "USD", "rates": benchmark.SEPT_2022_RATES,
                                                   "as_of": "2022-09-01T00:00:00+00:00", "source": "approximate 2022"},
                       headers=headers)
        scored = benchmark.replay(rows, client, headers)
    report = benchmark.evaluate(scored)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(report, indent=2))
    (out / "report.md").write_text(benchmark.markdown(report, title))
    print(benchmark.markdown(report, title))
    return 0


if __name__ == "__main__":
    sys.exit(main())
