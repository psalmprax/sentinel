# Strategic Fraud Intelligence: Operations and Evaluation

This document describes the hardening controls introduced for the strategic fraud
intelligence workstream. These detectors are advisory foundations, not proof that
Sentinel outperforms a bank's incumbent system.

## Detector activation

The following dynamic rules are available:

| Rule | Values | Default |
|---|---|---|
| `strategic_novelty_mode` | `off`, `shadow`, `score` | `shadow` |
| `strategic_device_mode` | `off`, `shadow`, `score` | `shadow` |
| `strategic_graph_mode` | `off`, `shadow`, `score` | `shadow` |
| `strategic_sequence_mode` | `off`, `shadow`, `score` | `shadow` |

Shadow mode records the detector's reason with zero score contribution. A bank should
only change a detector to `score` after reviewing the shadow output, validating its
provenance, calibrating thresholds on its own development data, and signing off the
release. The global `strategic_intelligence_enabled` rule remains the master switch.

Device-root, emulator, automation, remote-access and screen-sharing assertions are
used only when a verified device-attestation signal is present. A client-reported
boolean is not trusted as an attestation. Bank-keyed device fingerprints can still
contribute to account/device-reuse analysis.

## Ordered payment-session sequences

The optional session-signal `event_sequence` accepts at most 64 typed events. Each
entry contains only an allow-listed `name` and `elapsed_ms` measured from the
session start. The API rejects unknown event names, offsets outside 0–24 hours and
non-monotonic ordering. Supported names include:

- `PAYMENT_SCREEN_OPENED`
- `BENEFICIARY_ADDED`
- `BENEFICIARY_DETAILS_ENTERED`
- `AUTHENTICATION_STARTED`, `AUTHENTICATION_FAILED`, `AUTHENTICATION_PASSED`
- `APP_HIDDEN`, `APP_RESUMED`
- `PAYMENT_SUBMITTED`

The sequence detector looks for a new-beneficiary flow through details entry,
authentication success and payment submission within five minutes. It requires a
server-verified app/device integrity verdict and an independent pressure cue such
as an active call, remote access, screen sharing, unusually long hesitation or
dictated entry. It stores only the matched event names, elapsed duration and cue
codes; no field contents, raw keystrokes, pointer paths or absolute timestamps are
needed.

`strategic_sequence_mode` is independent of the novelty, device and graph modes.
It defaults to `shadow`. In `score` mode it still needs an independent existing
session-coaching reason before it adds a contribution. A missing attestation,
malformed event list, missing event in the sequence or absent pressure cue causes
abstention. This is a signal contract for participating bank apps; older clients
that do not send `event_sequence` continue to work and simply do not use this
detector.

## Graph scoring

The live temporal graph path queries only the indexed neighbourhood of the current
sender and receiver, with a configurable cap:

- `STRATEGIC_GRAPH_EDGE_LIMIT` defaults to 5,000 and is clamped to 100–20,000.
- The look-back window is seven days.
- Fan-in and fan-out count distinct counterparties, not transfer rows.
- Duplicate transaction IDs are ignored inside the in-memory window.
- Rapid pass-through is a short-window lead and is not, by itself, a fraud verdict.
- Fan-in, fan-out, reciprocal-transfer, pass-through and cycle motifs remain zero-point
  evidence unless an independent existing fraud signal corroborates them. For example,
  high fan-in alone, high transaction value alone, or a second graph motif does not satisfy
  the corroboration gate. This is specifically intended to avoid treating legitimate
  shops, utilities and payroll hubs as fraud solely because of payment volume.
- In `score` mode, the graph reason records the corroborating reason codes. In `shadow`
  mode, all points remain zero.
- The per-worker novelty cache expires stale entries and is hard-capped at 1,024 tenant
  models to prevent unbounded memory growth.
- The scoring query uses tenant-scoped sender/receiver neighbourhood indexes. It does
  not rebuild the entire bank graph on every payment.

The cap is a safety bound, not a claim that the graph is complete. A production
deployment must monitor how often the cap is reached and widen or partition the
query strategy when high-volume neighbourhoods are truncated.

## Consortium key rotation

The consortium HMAC identifier key supports a coordinated overlap window:

- `CONSORTIUM_KEY_ID` names the active shared key; defaults to `legacy`.
- `CONSORTIUM_KEY` is the active shared key material.
- `CONSORTIUM_PREVIOUS_KEYS` is an optional JSON object mapping previous key IDs
  to their shared key material, for example
  `{"key-2025":"previous-secret"}`.

During rotation, every member should install the new key as active and retain the
previous key in `CONSORTIUM_PREVIOUS_KEYS`. Members emit identifiers under all
retained keys and look up all retained hashes. Remove a previous key only after
every member has rotated, a full feed has reconciled the indicator sets, and the
agreed overlap period has elapsed. Signing secrets in `CONSORTIUM_PEERS` remain a
separate control and should be rotated independently. The peer entry accepts an
optional `previous_secrets` array during that signing-key overlap. Incoming signed
feeds must be no more than `CONSORTIUM_MAX_FEED_AGE_SECONDS` old (default 86,400
seconds), and each peer's last accepted feed ID, digest and timestamp are persisted
to reject exact replays and stale updates.

These settings are shared secrets. Inject them from the deployment secret manager
through the deployment's protected environment configuration; never commit live
values to source control.

## Privacy-preserving aggregates

The current consortium aggregate is a descriptive bank-level statistic over confirmed
fraud destination accounts. It is not tied to an individual payment beneficiary and
must not be treated as an account-specific risk score or directly change a payment
decision. Analysts can inspect it through consortium status; a future scoring use
requires a separately validated, typology-specific and privacy-reviewed feature.

The release process:
- clips values to the unit interval;
- contributes at most one average score per receiving account;
- suppresses cohorts below the configured minimum;
- uses a conservative noise scale based on the public minimum cohort size;
- omits exact cohort counts;
- persists an idempotency record and monthly per-bank epsilon budget.

The published migration 0017 used legacy table names; migration 0019 repairs them
forward without rewriting migration history. Migration 0020 adds the sender/receiver
graph lookup indexes used by the bounded scoring query.

The current monthly epsilon cap and feed epsilon are starting configuration values,
not a blanket privacy certification. A privacy review must define the privacy unit,
adjacency relation, composition across all releases, retention, key management and
whether the coarse cohort-size band is acceptable for the bank's threat model.

## Strategic evidence ledger

Every live scoring decision that contains a structured strategic detector evidence
object writes a separate row to `strategic_evidence_record` in the same database
transaction as the risk assessment. The record includes the assessment and
transaction references, reason index/code, points, detector version, bounded JSON
evidence and recorded time. The table is tenant-scoped and the admin retrieval
endpoint is:

```http
GET /v1/admin/strategic-evidence/{transaction_id}?limit=100
```

The migration installs database triggers rejecting UPDATE and DELETE operations
for SQLite and PostgreSQL. Auto schema management installs the same guards after
creating the table. These are database-level append-only controls, not a
cryptographic external audit log: a database owner/superuser can still alter the
schema or disable triggers. Production deployments should additionally restrict
database DDL privileges, back up the ledger, export it to an independently
controlled audit store and define retention/legal-hold policy.

Migration history is preserved: 0017 remains the published revision; 0018 adds
peer-feed receipts; 0019 repairs/merges legacy privacy-budget table names; 0020
adds graph-neighbourhood indexes; 0021 creates the strategic evidence ledger and
its immutability triggers. The auto-schema path repairs legacy/dual privacy tables
before `SQLModel.metadata.create_all`, then installs the graph indexes and
evidence guards. The rename/merge path preserves the prior DP spent budget; a
conflicting release record stops migration for manual reconciliation rather than
silently choosing one value.

## Drift operations

The existing `GET /v1/admin/drift/status` continues to report champion-model feature
drift. The strategic detector feature family has a separate pull-based report at
`GET /v1/admin/drift/strategic`. It compares a prior 90-day reference window
(excluding the latest seven days) with the latest seven-day serving window, using
the same log-amount, cyclic-hour and channel-rarity feature definitions used by the
novelty detector. Both windows require at least 30 rows; otherwise the endpoint
returns `INSUFFICIENT_HISTORY`.

This endpoint is tenant-scoped and advisory. It does not change detector thresholds,
disable models, or alter payment decisions. It is an on-demand report; deployments
must schedule collection/alerting through their monitoring system if continuous
operational alerts are required.

## Evaluation dataset contract

The default fixture is synthetic and is strictly a pipeline smoke test. Never use it
to make claims about production fraud detection or vendor superiority.

The deterministic campaign runner also provides synthetic detector regression cases,
including a high-volume merchant negative control. Those campaign findings establish
whether motif logic behaves as expected; they do not prove that the end-to-end live
scorer makes correct decisions for real merchants or fraud campaigns.

A real evaluation file contains a top-level `records` array. Each record requires:

- `case_id`: stable, unique case identifier;
- `scenario`: fraud typology or benign cohort;
- `label`: independently adjudicated binary outcome;
- `baseline_score` and `candidate_score`: comparable ranking/risk scores;
- optional `baseline_probability` and `candidate_probability`: calibrated
  probabilities in [0, 1], supplied for every record or for none;
- for a temporal holdout, `split` (`test` or `holdout`) and ISO-8601
  `event_timestamp`.

For a strict real-holdout run, the payload must also declare
`synthetic: false`, `frozen_holdout: true`, `temporal_holdout: true`,
`data_provenance`, `label_definition`, `training_cutoff`, `holdout_start`,
`holdout_end`, and `label_cutoff`. Require the chronological ordering
`training_cutoff < holdout_start <= holdout_end < label_cutoff`; every record's
`event_timestamp` must fall inside the declared holdout interval. The runner checks
the manifest and record shape; it cannot independently authenticate the provenance
or the quality of labels.

Run the deterministic temporal campaign simulator:

```bash
python scripts/run_strategic_campaigns.py
```

It exercises mule collection, mule fan-out, multi-source rapid pass-through,
three-account closed cycles, low-and-slow traffic outside the motif window,
duplicate transaction retries, and a benign high-volume merchant negative
control. The merchant case is intentionally signalled as a fan-in lead: this
demonstrates why merchant/category context and corroboration are required rather
than automatically blocking every high-fan-in receiver.

Run the smoke fixture:

```bash
python scripts/run_strategic_benchmark.py
```

Run a real, declared frozen temporal holdout:

```bash
python scripts/run_strategic_benchmark.py \
  --input /secure/path/scored_holdout.json \
  --require-frozen-holdout \
  --minimum-records 1000 \
  --alert-fraction 0.02
```

Report alert-budget precision/recall/FPR, average precision, ROC-AUC, paired bootstrap
95% confidence intervals for candidate-minus-baseline metrics, and per-typology results.
Brier score and calibration error are reported only when both systems supply explicit
calibrated probability columns; ranking scores, including values from 0 to 1, are not
assumed to be probabilities. Use the same bootstrap samples for both systems. Use the same frozen cases and the same
alert budget for the incumbent and candidate. Keep training and threshold calibration
strictly before the holdout period; ensure outcome labels have matured before freezing
the dataset. Include confidence intervals and repeat the study across banks, channels
and time periods before generalising the result.

## Release gate

Do not promote this work to production until all of the following are true:

1. CI executes rather than failing before runner allocation.
2. Alembic upgrade and `alembic check` pass against PostgreSQL and SQLite.
3. Full Python, Go, SDK, API fuzz, Kafka, federation and Kubernetes workflows pass.
4. Tenant-isolation tests include duplicate local identifiers across banks.
5. Concurrency tests prove DP budget accounting and idempotent releases under races.
6. Scoring load tests demonstrate acceptable p95/p99 latency at expected and burst load.
7. Detector shadow results are independently reviewed and calibrated.
8. A real, labelled, frozen temporal holdout supports the claimed detection improvement.
9. Operational monitoring, rollback and customer-impact controls are enabled.
10. The append-only evidence ledger migration/trigger is verified against the
    deployment database and its DDL privileges, backup and retention controls are set.
