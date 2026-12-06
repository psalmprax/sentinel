# Sentinel strategic intelligence (stage implementation)

This document describes the implementation introduced on feat/stage-strategic-intelligence.
It is intentionally evidence-first: these components add low-weight discovery evidence and
investigation context. They are not independent payment-blocking controls.

## 1. Independent pattern discovery

app.strategic_intelligence builds a bounded profile from the account's previously scored
transactions (default 90-day lookback; minimum 20 prior transactions). It derives robust
deviations from the account's own history rather than looking up a known fraud typology:

- log-amount outliers using median/MAD;
- a previously unseen payment channel or beneficiary;
- device rotation relative to the customer's earlier transactions;
- a materially different time-of-day regime.

A combination of at least two observed features becomes a pseudonymous candidate pattern.
The registry retains an HMAC account token and one immutable contribution per account,
pattern and UTC day. Repeated payments on the same day do not amplify support, while subsequent
days preserve evidence of persistence. It records observation count, distinct contributor
count and active days; it does not retain the contributing account identifier.
A pattern remains OBSERVED until it has at least five distinct accounts and evidence on at
least two different days; only then does it become CANDIDATE.

Set STRATEGIC_INTEL_HMAC_KEY to a random secret of at least 32 characters. Without it,
payment scoring still uses the local anomaly signals, but the system does not persist
cross-payment pseudonymous discovery evidence or promote patterns. The HMAC input includes
the active tenant identifier, preventing account-token reuse across banks in a shared
deployment.

This is a non-parametric aggregation over a deliberately bounded feature vocabulary, not an
open-ended machine-discovery algorithm. Its value is that combinations can emerge from
independent account evidence without requiring an analyst to pre-register each combination.
Candidates require analyst validation before they should become rules or model labels.

## 2. Behavioural and device intelligence

The payment decision now compares the current SDK session summary against at least eight
distinct prior sessions for the same account, within a 90-day window. It uses robust
median/MAD deviations for session duration, focus changes, hidden/background time, long
pauses, and beneficiary-entry timing. Multiple simultaneous deviations are required before
the session anomaly reason is emitted.

The device-reuse check searches the current tenant's recent transaction history (24 hours,
bounded query) and requires the same device fingerprint or IMEI to appear with at least four
distinct customer accounts. Raw device values are not placed in the new discovery evidence
or in customer-facing reason descriptions.

These are supporting signals, not proof of account takeover. Shared family devices, business
devices, assisted banking and device re-enrolment can all be legitimate. They add small score
contributions and should be calibrated on local labelled traffic before thresholds are raised.

## 3. Temporal graph discovery

The existing tenant-scoped GraphEdge store is now queried for recent edges around the payer
and payee. Motifs are evaluated over server-ingestion time, not the transaction timestamp
provided by a caller:

- high fan-in to a receiving account in a six-hour window;
- high fan-out from a payer in a six-hour window;
- recent incoming value followed by rapid pass-through;
- a direct reverse edge that closes a short transfer loop.

The query is bounded by STRATEGIC_INTEL_GRAPH_EDGE_LIMIT (default 750) and
STRATEGIC_INTEL_GRAPH_WINDOW_HOURS (default 24). A motif contributes a small
TEMPORAL_GRAPH_MOTIF reason. It does not itself block or freeze an account.

The edge store remains bank/tenant scoped. Cross-bank graph reconstruction is not attempted:
only the aggregate pattern exchange described below crosses the boundary.

## 4. Privacy-preserving interbank pattern intelligence

The repository already includes signed consortium feeds and an ECDH private-set-intersection
(PSI) implementation for exact indicator membership. The new path complements these with
aggregate behavioural-pattern releases. It does not send account numbers, device identifiers,
transaction rows, names, or raw graph edges.

A release contains a deterministic pattern key, its small feature-code list and a
Laplace-noised support count. Each pseudonymous account can contribute to at most one
pattern per release, the minimum group size is five, the release is signed with HMAC-SHA256,
and only one idempotent release is created per bank/tenant per day. Repeated ingestion of the
same member/release pair is rejected. Peer releases expire after 48 hours. A live payment
receives an interbank-pattern reason only when at least two independent configured members
report the matching pattern above the noisy support threshold.

Configuration:

| Variable | Purpose | Default |
|---|---|---|
| FEDERATION_INTEL_MEMBER_ID | Local federation member identifier | unset |
| FEDERATION_INTEL_SIGNING_SECRET | Local release HMAC secret (32+ characters) | unset |
| FEDERATION_INTEL_PEERS | JSON object mapping peer IDs to their HMAC secrets (32+ characters) | {} |
| FEDERATION_INTEL_TENANT_ID | Tenant whose discovery patterns may be shared | unset |
| FEDERATION_INTEL_EPSILON | Laplace noise scale parameter (0 < epsilon <= 1) | 0.4 |
| FEDERATION_INTEL_DAILY_BUDGET | Maximum epsilon for the daily release | 1.0 |
| FEDERATION_INTEL_COMPOSITION_BUDGET | Cumulative epsilon allowed over the rolling composition window | 5.0 |
| FEDERATION_INTEL_COMPOSITION_WINDOW_DAYS | Rolling window for cumulative privacy-budget accounting | 30 |
| FEDERATION_INTEL_MIN_K | Minimum group size; values below five are raised to five | 5 |

On a multi-tenant deployment, set FEDERATION_INTEL_TENANT_ID explicitly to the bank
whose patterns are authorised for sharing. In production, set this to a concrete bank ID,
or set it to __single__ only for a dedicated one-bank deployment; an unset value is refused.
Federation export, ingest and status endpoints require a platform credential. Transport between banks
must use mutually authenticated TLS at the network layer.

The release bounds each account to one pattern contribution and applies Laplace noise with
the configured epsilon. It also suppresses groups below the minimum support threshold.
In addition to the per-day cap, a rolling composition budget sums the epsilon values of all
releases in the configured window before allowing another release. A repeated request for the
same bank/day reuses the already signed release and does not spend the budget again.
This is a privacy-oriented first implementation, not a formal end-to-end differential
privacy certification: data-dependent candidate selection, group suppression, protocol
composition and the release vocabulary need independent privacy review before regulatory
or public claims are made. The code
deliberately does not label the HMAC signature or the PSI protocol as secure MPC/ZK.

Endpoints (all under /v1/admin/intelligence):

- GET /patterns — aggregate local discovery candidates; no contributor identifiers.
- GET /federation/export — create/reuse today's signed aggregate release. The signature is
  returned in X-Federation-Signature.
- POST /federation/ingest — ingest a peer release with the X-Federation-Signature header.
- GET /federation/status — local configuration, active peer-release count and daily release state.

## 5. Adversarial benchmark

app.adversarial_benchmark provides deterministic transformations for:

1. amount fragmentation (fragments conserve the source value);
2. channel rotation;
3. device churn;
4. bounded timestamp jitter;
5. beneficiary/receiver rotation;
6. combined multi-axis evasion.

A frozen dataset manifest hashes the exact source rows and separates chronological
training, embargo and holdout periods. The evaluation ranks the challenger at the
incumbent's original alert count, so fragmentation cannot silently inflate the alert
budget. Reports include precision, recall, false-positive ratio and fraud-value capture.
All fragments inherit the source payment label, then the evaluator aggregates them back to
one original payment before alert ranking. The aggregation uses the maximum fragment risk
score and sums conserved fragment value. Reports are payment-level stress tests, not counts
of independent fraud incidents.

### Live staging runner

The scripts/adversarial_benchmark.py runner replays the training partition to a supplied
Sentinel API and scores one transformed holdout scenario. Use a fresh, disposable database
for every scenario:

\`\`\`bash
export SENTINEL_BENCHMARK_MODE=true
export ENV=staging
cd sentinel-ng-core
python scripts/adversarial_benchmark.py \\
  --input labelled.csv \\
  --scenario amount_fragmentation \\
  --train-end 2026-01-01T00:00:00Z \\
  --holdout-start 2026-02-01T00:00:00Z \\
  --url https://isolated-staging.example \\
  --api-key "$SENTINEL_API_KEY" \\
  --confirm-disposable-environment \\
  --out reports/amount-fragmentation.json
\`\`\`

The runner sends X-Replay-Clock: transaction; the service honours it only when
SENTINEL_BENCHMARK_MODE=true and ENV is not production. Never point this runner at a
production API or a database containing live customer traffic. The library function
run_suite(rows, scorer, ...) can run all scenarios against a caller-supplied isolated
scorer in one process.

## 6. Scoring integration and operating limits

The scoring integration is controlled by the rule strategic_intelligence_enabled
(default false). It is deliberately opt-in until each bank has calibrated the signals against
its own labelled traffic and frozen temporal holdouts. Enable it first in an isolated staging
environment, compare it with the incumbent at the same alert budget, and review false-positive
impact before enabling it in production. New reasons are deliberately small (typically 4–12 points), recorded in
the normal explainability reason list, and cannot independently trigger hard-stop logic,
account freezing, or customer warnings. Existing rule, screening and hard-stop controls
remain authoritative.

The new scoring features are best-effort: unexpected strategic-intelligence errors are
logged and the established scoring path continues. The bounded query sizes and minimum
evidence thresholds are safeguards, not proof that the thresholds are optimal.

## 7. Schema and tests

The migration 0017_strategic_intel follows 0016_v2100. Production deployments using
Alembic should run:

\`\`\`bash
cd sentinel-ng-core
alembic upgrade head
\`\`\`

Pseudonymous discovery evidence is included in the existing compliance retention job.
The default retention period is 180 days (STRATEGIC_INTEL_EVIDENCE_RETENTION_DAYS); expired
peer releases are purged after their 48-hour validity window, and pattern support/status is
recomputed after contributor evidence is removed. The signed aggregate privacy-release ledger
is retained for audit.

The new tests are:

- tests/test_strategic_intelligence.py
- tests/test_adversarial_benchmark.py

They cover prior-history requirements, pseudonymous evidence, multi-session baselines,
device reuse, temporal graph motifs, k-suppressed daily releases, signature/replay checks,
chronological splits, deterministic attacker transformations, and equal-alert-budget
metrics.

The new branch has not yet been independently CI-verified. A prior Actions billing block
prevented CI jobs from starting; a successful merge or workflow registration must not be
presented as a passing test result.
