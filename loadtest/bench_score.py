#!/usr/bin/env python3
"""Closed-loop load generator for POST /v1/score.

Sends a realistic Nigerian transaction mix (amount bands, channels, repeat customers,
new payees, session IDs) with a fixed number of concurrent clients and reports
throughput and latency percentiles. Every response is checked.

    python loadtest/bench_score.py --url http://localhost:8000 --key $SENTINEL_API_KEY \
        --concurrency 32 --duration 60
"""
import argparse
import asyncio
import json
import math
import os
import random
import statistics
import time
import uuid

import httpx

NAMES = True   # --no-names turns off party names (and so sanctions screening)

# Payee and payer names exercise sanctions screening. Hausa names share very common tokens (Muhammad, Ali,
# Ibrahim) with Arabic names on sanctions lists, which is the expensive case for fuzzy screening.
FIRST = ["Muhammad", "Ibrahim", "Abdullahi", "Fatima", "Aisha", "Musa", "Ali", "Chukwuemeka", "Ngozi", "Adebayo",
         "Oluwaseun", "Funmilayo", "Emeka", "Grace", "Blessing", "Yusuf", "Hassan", "Amina", "Tunde", "Chioma"]
LAST = ["Abubakar", "Bello", "Okafor", "Adeyemi", "Garba", "Eze", "Ogunleye", "Lawal", "Nwosu", "Umar", "Danjuma",
        "Okoro", "Balogun", "Aliyu", "Obi", "Suleiman", "Adamu", "Ibrahim", "Olawale", "Usman"]
BUSINESS = ["Trading", "Ventures", "Global", "Enterprises", "Investment", "Logistics", "Holdings", "Foods"]
FOREIGN = ["GB", "US", "AE", "CN", "GH", "ZA"]


def person_name(rng):
    middle = f" {rng.choice(FIRST)}" if rng.random() < 0.4 else ""
    return f"{rng.choice(FIRST)}{middle} {rng.choice(LAST)}"


def payee_name(rng):
    if rng.random() < 0.2:
        return f"{rng.choice(LAST)} {rng.choice(BUSINESS)} {rng.choice(['Ltd', 'Nig Ltd', 'Enterprises'])}"
    return person_name(rng)


CHANNELS = [("MOBILE", 0.55), ("WEB", 0.15), ("USSD", 0.12), ("POS", 0.15), ("ATM", 0.03)]
AMOUNTS = [(2_500, 0.25), (15_000, 0.30), (60_000, 0.25), (350_000, 0.15), (1_500_000, 0.05)]


def pick(rng, table):
    r, acc = rng.random(), 0.0
    for value, weight in table:
        acc += weight
        if r <= acc:
            return value
    return table[-1][0]


def transaction(rng: random.Random, customers: int) -> dict:
    sender = f"CUST{rng.randint(1, customers):07d}"
    regular = rng.random() < 0.7
    receiver = f"PAYEE{hash(sender) % 50 + rng.randint(0, 3):05d}" if regular else f"ACCT{rng.randint(1, 10**6):07d}"
    channel = pick(rng, CHANNELS)
    body = {
        "transaction_id": uuid.uuid4().hex,
        "sender_id": sender, "receiver_id": receiver,
        "amount": float(pick(rng, AMOUNTS)) * rng.uniform(0.6, 1.4),
        "currency": "NGN", "channel": channel,
        "device_fingerprint": f"DEV-{sender}" if rng.random() < 0.95 else f"DEV-{uuid.uuid4().hex[:8]}",
        "description": "urgent transfer" if rng.random() < 0.02 else "payment",
        "location": "Lagos", "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    if NAMES:
        body["receiver_name"] = payee_name(rng) if rng.random() < 0.9 else None
        body["sender_name"] = person_name(rng) if rng.random() < 0.6 else None
        if rng.random() < 0.03:
            body["receiver_country"] = rng.choice(FOREIGN)
        body = {k: v for k, v in body.items() if v is not None}
    return body


async def client_loop(client, url, key, deadline, rng, customers, latencies, errors, codes):
    while time.perf_counter() < deadline:
        body = transaction(rng, customers)
        start = time.perf_counter()
        try:
            resp = await client.post(url, json=body, headers={"X-Sentinel-Key": key})
            elapsed = (time.perf_counter() - start) * 1000
            if resp.status_code == 200 and "risk_score" in resp.json():
                latencies.append(elapsed)
            else:
                errors.append(resp.status_code)
            codes[resp.status_code] = codes.get(resp.status_code, 0) + 1
        except httpx.HTTPError as exc:
            errors.append(type(exc).__name__)


HISTOGRAM_BASE = 1.05          # bucket k holds latencies up to 1.05**k ms: within 2.5% when merged


def histogram(latencies):
    """Log-bucketed latency counts, mergeable across load-generator pods (loadtest/aggregate.py)."""
    counts = {}
    for ms in latencies:
        k = max(0, math.ceil(math.log(max(ms, 1.0), HISTOGRAM_BASE)))
        counts[k] = counts.get(k, 0) + 1
    return {str(k): v for k, v in sorted(counts.items())}


def pct(sorted_values, p):
    if not sorted_values:
        return None
    return round(sorted_values[min(len(sorted_values) - 1, int(len(sorted_values) * p))], 1)


async def main(args):
    url = args.url.rstrip("/") + "/v1/score"
    limits = httpx.Limits(max_connections=args.concurrency, max_keepalive_connections=args.concurrency)
    async with httpx.AsyncClient(timeout=30, limits=limits) as client:
        # Warm-up
        warm_deadline = time.perf_counter() + args.warmup
        await asyncio.gather(*[client_loop(client, url, args.key, warm_deadline, random.Random(args.seed + 1000 + i),
                                           args.customers, [], [], {}) for i in range(args.concurrency)])
        latencies, errors, codes = [], [], {}
        start = time.perf_counter()
        deadline = start + args.duration
        await asyncio.gather(*[client_loop(client, url, args.key, deadline, random.Random(args.seed + i), args.customers,
                                           latencies, errors, codes) for i in range(args.concurrency)])
        wall = time.perf_counter() - start
    latencies.sort()
    report = {
        "concurrency": args.concurrency, "duration_s": round(wall, 1),
        "requests_ok": len(latencies), "errors": len(errors), "status_codes": codes,
        "throughput_tps": round(len(latencies) / wall, 1),
        "latency_ms": {"p50": pct(latencies, 0.50), "p95": pct(latencies, 0.95), "p99": pct(latencies, 0.99),
                       "max": round(latencies[-1], 1) if latencies else None,
                       "mean": round(statistics.mean(latencies), 1) if latencies else None},
        "histogram_ms": {"base": HISTOGRAM_BASE, "counts": histogram(latencies)},
    }
    print(json.dumps(report, indent=None if args.compact else 2), flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://localhost:8000")
    ap.add_argument("--key", required=True)
    ap.add_argument("--concurrency", type=int, default=32)
    ap.add_argument("--duration", type=float, default=30)
    ap.add_argument("--warmup", type=float, default=5)
    ap.add_argument("--customers", type=int, default=20_000)
    # Each load-generator pod in an indexed Job draws its own payments (JOB_COMPLETION_INDEX is set by Kubernetes)
    ap.add_argument("--seed", type=int, default=int(os.getenv("JOB_COMPLETION_INDEX", "0")) * 100_000)
    ap.add_argument("--compact", action="store_true", help="one-line JSON report (for kubectl logs)")
    ap.add_argument("--no-names", action="store_true", help="omit party names (skips sanctions screening)")
    parsed = ap.parse_args()
    NAMES = not parsed.no_names
    asyncio.run(main(parsed))
