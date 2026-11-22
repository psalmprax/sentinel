# SentinelNG Evidence and Release Policy

This file is a release control, not a marketing document.

## Evidence Rules

1. A feature is **implemented** only when the production code path executes a real operation and has a passing integration test against that operation.
2. A mock, placeholder, deterministic fixture, generated response, log-only adapter, or commented production plan is **not** an integration.
3. Missing credentials, unavailable dependencies, and failed health checks must produce an explicit failure or a non-ready state. They must never produce an approval, verification, successful filing, successful reversal, or successful delivery.
4. Documentation, badges, scores, and status tables do not override executable behavior.
5. CI must exit non-zero for compilation, dependency, test, security, build, or deployment validation failures.
6. A production claim requires reproducible commands, pinned artifacts, environment configuration, logs, and test evidence.

## Production Gates

- `python3 -m compileall -q app tests` passes.
- `python3 -m pytest tests/ -q` passes with all declared dependencies installed.
- `go test ./...` and a real Go integration test pass.
- `npm ci && npm run build` passes.
- Production startup rejects missing secrets, wildcard CORS, SQLite, mock providers, and unset required endpoints.
- `/v1/ready` checks database, Redis, and NATS; `/health` remains a liveness-only process check.
- External identity, 3DS, core-banking, notification, and regulatory providers are configured and tested, or the corresponding feature is disabled and cannot return success.
- Images are immutable, pulled from the configured registry, and scanned before deployment.
- Kubernetes secrets, TLS, network policies, backups, restore tests, and failover procedures are verified in staging.
- A bank or payment-partner acceptance test approves scoring latency, action semantics, retry behavior, idempotency, and fail-safe behavior.

Until every gate has evidence, the system must be treated as development or staging software and must not make autonomous live banking decisions.
