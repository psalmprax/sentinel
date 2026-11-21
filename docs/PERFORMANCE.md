# Performance

## Measured (2.5.0)

**Setup.** One machine with 2 vCPUs and 7 GB RAM. PostgreSQL 16, Redis (shared rate limits), `uvicorn --workers 2` and the load client (`loadtest/bench_score.py`) all ran on it, competing for the same two CPUs.

**Load.** The full `/v1/score` path, including lists, profile, velocity, fan-in, pass-through, consortium, policy controls with the per-customer lock, persistence and event publish. Traffic was a realistic mix of 2,000 customers.

| Concurrent clients | Throughput | p50 | p95 | p99 | Errors |
|---|---|---|---|---|---|
| 1 | 79 TPS | 12 ms | 18 ms | 22 ms | 0 |
| 2 | 87 TPS | 22 ms | 32 ms | 37 ms | 0 |
| 4 | 85 TPS | 45 ms | 70 ms | 85 ms | 0 |
| 8 | 80 TPS | 99 ms | 139 ms | 168 ms | 0 |
| 16 | 79 TPS | 198 ms | 296 ms | 357 ms | 0 |

**What this means.**
- A single stream is served in about 12 ms.
- Above about 80 TPS the two CPUs are saturated by API, database and client together, so extra concurrency only adds queueing.
- Divided by the CPUs, that is roughly 25 ms of whole-machine CPU per scored payment, including PostgreSQL's share.

## Changes behind these numbers

| Release | Change | Effect |
|---|---|---|
| 2.4 | Transaction and assessment written in one database transaction | PostgreSQL p50 fell from 29 ms to 15 ms |
| 2.4 | Shadow overrides cached; velocity and policy windows reuse the profile query | Fewer queries per payment |
| 2.5 | Scoring's database work runs in a worker thread | The event loop no longer blocks, so one worker overlaps requests instead of serialising them. Single-stream p50 fell to 12 ms. |
| 2.5 | Schema creation runs under an advisory lock | Fixes a start-up race. Before this, one of two workers crashed on an empty database, and the 2.4 figures of 64–127 TPS partly reflect that. |

## Scaling to tier-1 volumes

The core is stateless, so throughput scales by adding workers and nodes in front of one PostgreSQL primary. At the measured cost (about 25 ms of CPU per payment across API and database):
- 5,000 TPS would need on the order of 125 vCPUs across API nodes and PostgreSQL;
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
