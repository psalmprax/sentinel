# Performance

## Measured (2.4.0)

**Setup.** One machine with 2 vCPUs and 7 GB RAM. The setup was:
- PostgreSQL 16 on the same machine;
- `uvicorn app.main:app --workers 2`;
- `loadtest/bench_score.py` as the client, also on the same machine, so the client competes for CPU.

**Load.** The full `/v1/score` path: lists, behavioural profile, velocity, fan-in, pass-through, consortium, policy controls, persistence and event publish. The traffic was a realistic mix of 2,000 customers with growing history (up to 27,000 scored transactions in the database).

| Concurrent clients | Throughput | p50 | p95 | p99 | Errors |
|---|---|---|---|---|---|
| 1 | 64 TPS | 14 ms | 26 ms | 30 ms | 0 |
| 2 | 64–127 TPS | 15–31 ms | 26–51 ms | 38–63 ms | 0 |
| 4 | 66–123 TPS | 27–59 ms | 67–91 ms | 88–104 ms | 0 |
| 8 | 61–110 TPS | 78–126 ms | 164–193 ms | 220–251 ms | 0 |

Ranges show variation between runs. It depends on whether uvicorn spread the client's keep-alive connections across both workers.

**What this means.**
- One API worker sustains about **65 scores per second at a p50 of about 15 ms**. When both workers were used, throughput doubled (127 TPS).
- Above that, latency is queueing on a saturated CPU.
- The scoring path itself costs about 15 ms of CPU per request. The decision pipeline takes 5–8 ms of that; the rest is HTTP, validation and persistence.

## Changes made for 2.4

- Transaction and assessment are written in a single database transaction: two round trips and two re-reads removed. On PostgreSQL this halved p50 latency, from 29 ms to 15 ms.
- Shadow-mode overrides are cached like the rules: one query removed per score.
- Velocity and the policy windows (new-device cap, 24-hour limit) reuse the behavioural-profile query instead of separate sums.

## Scaling to tier-1 volumes

The core is stateless, so throughput scales by adding workers and nodes in front of one PostgreSQL primary. At the measured rate:
- 5,000 TPS would need roughly 80 API workers;
- PostgreSQL would need capacity for about 15,000 small writes per second (partitioning `riskassessment` by month and a connection pooler such as PgBouncer).

This has **not** been demonstrated on multi-node hardware.

The cheaper route is the existing Go edge. It already applies lists and frozen-account checks in microseconds. Moving the policy controls (device binding, limits) and the profile cache into it would leave Python handling only the payments that need the full pipeline.

## Reproduce

```bash
cd sentinel-ng-core
DATABASE_URL=postgresql://… SENTINEL_API_KEY=… SCORING_RATE_LIMIT=10000000/minute \
  uvicorn app.main:app --workers 4 --host 0.0.0.0 --port 8000
python ../loadtest/bench_score.py --url http://localhost:8000 --key $SENTINEL_API_KEY \
  --concurrency 16 --duration 60
```

Run the client on a separate machine for clean numbers. The tool reports throughput, latency percentiles and status codes as JSON.
