# SentinelNG user stories

This is the product backlog for SentinelNG, written as user stories with testable acceptance criteria. Each story is tied to the code that delivers it, so the document doubles as a traceability matrix for audits (CBN, PCI-DSS) and release planning.

**How to read a story**

- **ID**: `EPIC-NN`, stable across releases. Reference it in commits and pull requests.
- **Priority**: MoSCoW (Must, Should, Could, Won't this release).
- **Status**:
  - **Done**: implemented and covered by automated tests.
  - **Done (simulated)**: the workflow is implemented, but an external provider (NIBSS, core banking, biometrics, SMS) is replaced by a deterministic stub until real credentials are wired in.
  - **Partial**: part of the acceptance criteria is met; the gap is listed.
  - **Backlog**: not built yet.
- **Acceptance criteria** use Given / When / Then. Each criterion should map to at least one automated test.

---

## Personas

| Persona | Who they are | What they need from SentinelNG |
|---|---|---|
| **Fraud analyst** (Adaeze) | Works the alert queue in a bank's fraud operations centre, one shift at a time | A fast, trustworthy queue; all the evidence on one screen; decisions that take one click and are recorded |
| **Fraud operations lead** (Tunde) | Owns fraud losses and analyst productivity | Live view of risk volume, backlog and outcomes; the ability to tune rules without engineering |
| **Compliance officer** (Ngozi) | Files CBN and NFIU returns and answers auditors | Complete, tamper-evident audit trail; regulatory reports on demand; PII masked |
| **Bank integration engineer** (Chidi) | Connects mobile, USSD, POS and core banking channels to SentinelNG | A stable, documented scoring API; per-system credentials; predictable latency and errors |
| **Platform / SRE engineer** (Fatima) | Runs SentinelNG in production | Health and readiness probes, graceful degradation, metrics, simple deployment |
| **Bank customer** (Musa) | Sends money through the bank's apps | Fraud stopped before money leaves; fast warnings; legitimate payments not blocked |
| **Federation partner bank** | Another member bank of the SentinelNG consortium | Shared mule intelligence and case referrals without exposing customer data |
| **Data scientist** (Kemi) | Improves the detection models | Labelled outcomes from analysts, safe model rollout, measurable lift |

---

## Epic map

| Epic | Goal | Main components |
|---|---|---|
| [SCORE](#epic-score-real-time-transaction-scoring) | Score every transaction in real time | `app/main.py` `/v1/score`, `app/scorers.py`, `sentinel-ng-go/risk.go` |
| [RULES](#epic-rules-analyst-tunable-risk-rules) | Let the business tune the engine safely | `app/rules_engine.py`, console **Rules** |
| [INV](#epic-inv-investigation-queue-and-decisions) | Turn alerts into decisions | `app/admin.py` cases, `app/investigator.py`, console **Investigations** |
| [CASE](#epic-case-case-management) | Track multi-alert investigations | `app/case_management.py`, `app/case_routes.py`, console **Cases** |
| [ACCT](#epic-acct-account-controls) | Stop money moving from compromised accounts | `/v1/account/*`, Go edge freeze check |
| [OBS](#epic-obs-monitoring-and-live-operations) | See what the engine is doing right now | `app/analytics.py`, `/ws/dashboard`, console **Overview** |
| [ACCESS](#epic-access-authentication-and-access-control) | Only the right systems and people get in | `app/security.py`, `app/api_key_manager.py`, console **API keys** |
| [AUDIT](#epic-audit-audit-and-regulatory-reporting) | Prove what happened to a regulator | `app/audit.py`, `app/cbn_reporter.py`, `app/sar_generator.py` |
| [LIST](#epic-list-block-watch-and-allow-lists) | Act on intelligence in seconds | `app/lists.py`, console **Lists**, Go edge |
| [ENT](#epic-ent-entity-intelligence) | One view of an account and its network | `app/insights.py`, console **Entity profile** |
| [SESS](#epic-sess-scam-interception-in-session) | Catch coached scams while the customer is paying | `app/session_intel.py`, `/sdk/sentinel-session.js`, `docs/SESSION_SDK.md` |
| [POL](#epic-pol-cbn-instant-payment-controls) | Enforce the CBN instant-payment controls | `app/payment_controls.py`, `/v1/channel/*` |
| [CONS](#epic-cons-consortium-intelligence) | Learn from other banks' fraud without sharing customer data | `app/consortium.py`, console **System** |
| [INTEG](#epic-integ-provider-integrations) | Real SMS, email and core-banking actions | `app/integrations.py`, console **System** |
| [DATA](#epic-data-data-protection) | Meet NDPA and record-keeping obligations | `app/compliance.py`, `docs/COMPLIANCE.md` |
| [HARD](#epic-hard-hardening-after-self-review) | Close the flaws found in the 2.4 self-review | `tenancy.py`, `experimental.py`, `shared_state.py`, `sla.py`, `docs/OPERATIONS.md` |
| [CHAN](#epic-chan-channel-specific-detection) | Catch channel-specific fraud (USSD, voice, wires, crypto) | `ussd_adapter.py`, `voice_biometrics.py`, `cross_border_adapter.py`, `crypto_monitor.py` |
| [ID](#epic-id-identity-and-onboarding) | Keep synthetic and stolen identities out | `identity_scorer.py`, `liveness_service.py`, `nibss_adapter.py` |
| [FED](#epic-fed-inter-bank-federation) | Share intelligence across banks | `tenant_api.py`, `federation_service.py`, `broker.py` |
| [ML](#epic-ml-models-and-learning-loop) | Improve detection over time | `model_registry.py`, `shadow_replay.py`, `drift_monitor.py` |
| [CLAIM](#epic-claim-customer-disputes-and-chargebacks) | Handle disputes and chargebacks | `claims.py`, `chargeback.py` |
| [OPS](#epic-ops-platform-reliability-and-deployment) | Run it safely in production | Dockerfiles, `docker-compose.yml`, `infra/k8s`, `Jenkinsfile` |

---

## Epic SCORE: real-time transaction scoring

### SCORE-01 Score a transaction (Must, Done)

**As** an integration engineer, **I want** to send a transaction to one endpoint and get a risk decision back, **so that** my channel can approve, step up or block before money moves.

- Given a valid key and a well-formed transaction, when I `POST /v1/score`, then I receive `risk_score` (0–100), `risk_level` (LOW, MEDIUM, HIGH, CRITICAL), `recommended_action` (APPROVE, MANUAL_REVIEW, MFA_REQUIRED, ACCOUNT_FREEZE), `flags` and a plain-language `analysis`.
- Given the transaction and its assessment, when scoring finishes, then both are persisted before the response is returned.
- Given a missing or wrong key, when I call the endpoint, then I get `403` and nothing is stored.

*Tests:* `test_api.py::test_score_authorized`, `test_api.py::test_score_unauthorized`.

### SCORE-02 Reject invalid input with a useful error (Must, Done)

**As** an integration engineer, **I want** invalid payloads to be rejected with field-level reasons, **so that** I can fix my integration without reading server logs.

- Given a negative `amount`, an empty `transaction_id`, `sender_id` or `receiver_id`, or a currency code shorter than 3 characters, when I score it, then I get `422` with the failing field named.
- Given identifiers containing HTML markup, when I score, then the markup is stripped and visible characters such as `&` are preserved (`<b>R&D</b>` is stored as `R&D`).

*Tests:* `test_console_api.py::TestScoring::test_negative_amount_rejected`, `::test_markup_is_stripped_not_entity_encoded`.

### SCORE-03 Score each transaction exactly once (Must, Done)

**As** an integration engineer, **I want** retries of the same `transaction_id` to be detected, **so that** network retries never create duplicate records or double alerts.

- Given a transaction that has already been scored, when the same `transaction_id` is sent again, then the core returns `409 Conflict` and the Go edge returns `409` with the same message.
- Given the duplicate is rejected, then the original assessment is unchanged.

*Tests:* `test_console_api.py::TestScoring::test_duplicate_transaction_returns_409`.

### SCORE-04 Detect sender velocity (Must, Done)

**As** a fraud operations lead, **I want** a sender who suddenly makes many transfers to be flagged, **so that** account-takeover cash-outs are caught early.

- Given `max_transactions_per_window` = N and `velocity_window_hours` = H, when a sender makes their (N+1)th transaction inside H hours, then `VELOCITY_LIMIT_EXCEEDED` is raised and 25 points are added.
- Velocity is measured on server time (`scored_at`), not on the client-supplied timestamp.

*Tests:* `test_console_api.py::TestScoring::test_velocity_limit_flag`.

### SCORE-05 Sub-100 ms edge scoring (Should, Done)

**As** an integration engineer on a high-volume channel (POS, USSD), **I want** a lightweight edge scorer, **so that** authorisation latency stays within card-scheme limits.

- Given the Go edge (`POST /ingest/score` through the gateway), when a transaction is scored, then the response includes `latency_ms` and uses the same level and action vocabulary as the core.
- Given an account frozen in the console, when the edge scores a transaction from it, then the result is `ACCOUNT_FREEZE` with flag `ACCOUNT_LOCKED`.
- Given amounts below the configured bands (default ₦100,000), when scored at the edge, then no amount flag is raised. (Earlier versions flagged anything above ₦5,000.)
- Given the edge is rate-limited per client (default 600/min), when the limit is exceeded, then `429` is returned with a JSON `detail`.

*Tests:* `sentinel-ng-go/risk_test.go` (run in the Docker build).

### SCORE-06 Plain-language explanation (Should, Done)

**As** an analyst, **I want** every score to come with a human explanation, **so that** I don't have to decode flag names.

- Given any score with flags, then `analysis` explains each fired rule in a sentence.
- Given no flags, then `analysis` says the transaction matched the baseline.

### SCORE-07 Auto-report critical risk to NIBSS (Should, Done (simulated))

**As** a compliance officer, **I want** transactions scoring 90 or more to be reported to the NIBSS fraud desk automatically, **so that** inter-bank recovery starts immediately.

- Given a score of 90 or more, when scoring completes, then a suspicious-activity report is sent through `fraud_db.report_suspicious_activity`.
- Given NIBSS is unavailable, then scoring still succeeds and the failure is logged.

*Gap:* the NIBSS adapter returns simulated responses until production credentials are configured.

### SCORE-08 Explain every decision with reason codes (Must, Done)

**As** an analyst, a customer-service agent or a regulator, **I want** to see exactly which signals produced a score and by how much, **so that** decisions are explainable and contestable.

- `/v1/score` returns `reason_codes`: `{code, points, description, related}`, sorted by impact. Positive points add risk; negative points (an allow-list) reduce it. The capped sum equals the score.
- Reason codes are stored with the assessment and drive the console's *Why this score* panel, backtests and shadow mode.

*Tests:* `TestExplainability::test_reason_codes_add_up_to_score`.

### SCORE-09 Compare with the customer's own behaviour (Must, Done)

**As** a fraud operations lead, **I want** each payment compared with what this customer normally does, **so that** account takeover and coached scam payments stand out even when the amount is unremarkable for the bank.

- With at least 5 prior transactions in 90 days, an amount above both mean + 3σ and twice the mean (and above ₦10,000) raises `AMOUNT_SPIKE_VS_PROFILE` (+20), with the multiple in the description.
- With at least 3 prior transactions, a receiver never paid before raises `FIRST_TIME_BENEFICIARY` (+10), unless allow-listed. A channel never used before raises `NEW_CHANNEL_FOR_CUSTOMER` (+5).
- All three can be switched off with `profile_anomaly_enabled`.

*Tests:* `TestExplainability::test_behavioural_profile_spike_and_new_beneficiary`.

### SCORE-10 Detect mule collection accounts (Must, Done)

**As** a receiving bank, **I want** accounts suddenly collecting money from many strangers to be flagged, **so that** APP-scam proceeds are stopped before they are layered out.

- When this payment is a new relationship (and not POS), and the number of distinct *new* senders paying the receiver inside `fan_in_window_hours` reaches `mule_fan_in_threshold`, `MULE_FAN_IN_PATTERN` (+25) is raised.
- Repeat customers of a shop or biller don't count, which prevents merchant false positives.

*Tests:* `TestExplainability::test_mule_fan_in`, `::test_fan_in_ignores_repeat_customers_of_a_shop`.

### SCORE-11 Measure USSD session velocity (Must, Done)

- `USSD_VELOCITY_STORM` is raised on the sixth USSD session from one MSISDN within two minutes, using a real sliding window. (Previously the count was random, so about half of all USSD traffic was flagged.)

*Tests:* `TestExplainability::test_ussd_velocity_is_measured_not_random`.

---

## Epic LIST: block, watch and allow lists

### LIST-01 Act on intelligence immediately (Must, Done)

**As** an analyst, **I want** to block, watch or trust an account, device, IP, phone, BVN or terminal, **so that** new intelligence (for example the NIBSS Person of Interest portal) takes effect within seconds.

- Block-list hits force the freeze action in the core and at the Go edge. Watch-list hits add 15 points. Allow-listed receivers suppress first-payment and fan-in signals and subtract 15.
- Entries can expire, values are normalised (`+23480…` becomes `080…`), and every change is audited.

*Tests:* `TestLists::test_block_watch_allow`.

### LIST-02 Bulk import (Should, Done)

- Admins import CSV (`type,value,reason,expires_in_days`) with a source label. Bad lines are reported with line numbers and skipped.

*Tests:* `TestLists::test_import_and_remove`.

---

## Epic ENT: entity intelligence

### ENT-01 Entity 360 with a money network (Must, Done)

**As** an analyst, **I want** one page per account with its status, lists, history, signals and two-hop counterparty network, **so that** I can spot a mule ring in one look instead of running queries.

- `GET /v1/admin/entities/{account}` returns a summary, top signals, recent activity and a graph of up to 60 nodes. Each node carries its highest score, list membership and frozen state.
- Every account ID in the console links to its profile. From the profile an analyst can freeze or unfreeze the account, add it to a list, and click through the graph to neighbouring accounts.

*Tests:* `TestIntelligence::test_entity_360`.

---

## Epic RULES: analyst-tunable risk rules

### RULES-01 View rules with their meaning and defaults (Must, Done)

**As** a fraud operations lead, **I want** to see every rule with a description, unit, type and default, **so that** I understand what I'm changing.

- Given I open **Rules** in the console, then rules are grouped (Scoring thresholds, Velocity, KYC and AML screening, Customer notifications) and each shows its current value, unit and default.
- `GET /v1/admin/rules` returns `type` (number, integer, boolean, text), `min`, `max`, `unit` and `default`.

*Tests:* `test_console_api.py::TestRules::test_rules_have_type_metadata`.

### RULES-02 Change a rule without a deployment (Must, Done)

**As** a fraud operations lead, **I want** threshold changes to take effect within seconds, **so that** I can respond to a fraud wave during the shift.

- Given I save a new value, when the next transaction is scored (cache TTL is 5 seconds and the cache is invalidated on save), then the new value is used.
- Given I change `high_amount_threshold` from ₦1,000,000 to ₦750,000, when an ₦800,000 transfer is scored, then `HIGH_VALUE_TRANSACTION` is raised.

*Tests:* `test_console_api.py::TestRules::test_threshold_change_takes_effect_and_is_audited`.

### RULES-03 Refuse unsafe rule values (Must, Done)

**As** a fraud operations lead, **I want** the system to reject values that would break the engine, **so that** a typo can't switch off fraud detection.

- Given a non-numeric value for a numeric rule, a fraction for an integer rule, a value outside min/max, or anything other than true/false for a boolean, then `422` is returned and the old value is kept.
- Given a change that would make `review ≤ step-up MFA ≤ freeze` false, or put the medium amount above the high amount, then `422` explains the required order.
- In the console the field is outlined in red and the message is shown under the rule.

*Tests:* `TestRules::test_invalid_values_rejected`, `::test_cross_field_ordering_enforced`.

### RULES-04 Restore defaults (Should, Done)

**As** a fraud operations lead, **I want** one action that restores all built-in rules, **so that** I can recover from a bad tuning session.

- Given I confirm **Restore defaults**, then every built-in rule returns to its default and the action is written to the audit log.

*Tests:* `TestRules::test_reset_restores_defaults`.

### RULES-05 See decision bands visually (Could, Done)

**As** an analyst, **I want** each score drawn against the live review, step-up and freeze thresholds, **so that** I can see at a glance how close a case is to a band edge.

- Given any score shown in the console, then the risk rail marks it on a 0–100 track with ticks at the current thresholds loaded from the Rules API.

### RULES-06 Backtest a change before publishing it (Must, Done)

**As** a fraud operations lead, **I want** to replay recent history against proposed thresholds, **so that** I know the alert volume, fraud caught and false positives a change will produce before I save it.

- Given a proposed value and a window of 7, 30 or 90 days, when I run **Backtest a change**, then I see today's and the proposed alerts, alert rate, confirmed fraud caught, known false positives, precision and the mix by level, plus up to 25 transactions whose level would change.
- Outcomes come from analyst decisions: reversed counts as fraud, dismissed as legitimate.
- Invalid or out-of-order thresholds return `422` without running.
- Limitation, stated in the response: amount bands and thresholds are recomputed exactly; other signals keep their recorded contribution; the ML adjustment is excluded.

*Tests:* `test_platform_v23.py::TestRuleLab::test_simulation`.

### RULES-07 Shadow mode with one-click promotion (Must, Done)

**As** a fraud operations lead, **I want** to run candidate rules silently on live traffic and publish them when I'm confident, **so that** changes never surprise customers or analysts.

- Starting shadow mode stores the candidate overrides; every new transaction records the shadow score and level next to the live one. Customers and queues see only the live decision.
- **Shadow mode is running** shows the overrides, the number evaluated, the agreement rate, live against shadow alert counts, and a live-by-shadow level matrix.
- **Publish to live** (admin) applies the overrides and stops shadow mode; **Stop** (write) discards them. Both are audited. Publishing with nothing running returns `409`.

*Tests:* `TestRuleLab::test_shadow_mode_lifecycle`.

### RULES-08 See how each signal performs (Should, Done)

**As** a fraud operations lead, **I want** each signal's hit count and precision against analyst outcomes, **so that** I can retire noisy rules and trust strong ones.

- `GET /v1/admin/rules/performance` lists hits, average points, confirmed fraud, false positives and precision per signal. With at least 5 labelled outcomes, precision under 20% is marked *Review* and 70% or more is marked *Strong signal*.

*Tests:* `TestRuleLab::test_rule_performance`.

---

## Epic INV: investigation queue and decisions

### INV-01 Work a prioritised queue (Must, Done)

**As** an analyst, **I want** a queue of AI-flagged transactions awaiting a decision, **so that** I always know what to work next.

- Given I open **Investigations**, then pending cases are listed newest first with amount, parties, risk level and case number, and the count badge in the navigation matches.
- I can filter by Awaiting decision, Reversed, Dismissed or All, and search by account or transaction ID.
- `GET /v1/admin/cases?status=pending` returns cases with `risk_score`, `risk_level`, `flags`, `channel`, `location` and `is_resolved`.

*Tests:* `test_console_api.py::TestInvestigations::test_case_listing_includes_risk_context`.

### INV-02 See all evidence on one screen (Must, Done)

**As** an analyst, **I want** the score, transaction facts, fired rules and AI narrative side by side with the queue, **so that** I can decide without switching tools.

- Given I select a case, then the detail pane shows the risk rail, amount, channel, location, sender, receiver, liability, fired rules and the AI investigation.
- Narratives are rendered as text (bold allowed). HTML in a narrative is never executed.

### INV-03 Reverse or dismiss with a note (Must, Done (simulated))

**As** an analyst, **I want** to reverse confirmed fraud or dismiss a false positive and record why, **so that** the outcome is actioned and auditable.

- Given I choose **Reverse funds**, then I must confirm in a dialog that states the amount and transaction; on confirmation the core-banking reversal is requested and the case becomes *Funds reversed*.
- Given I choose **Dismiss as legitimate**, then the case becomes *Dismissed* without a confirmation step.
- My name and note are written to the audit log, and the next pending case opens automatically.

*Gap:* the core-banking adapter is simulated until it is connected to Finacle, T24 or another core.

### INV-04 Decide each case only once (Must, Done)

**As** a compliance officer, **I want** a resolved case to be locked, **so that** a double-click or retry can never trigger two reversals.

- Given a resolved case, when any resolve request arrives, then `409 Conflict` is returned and nothing changes.
- Given an action other than REVERSE or DISMISS, then `422` is returned.

*Tests:* `TestInvestigations::test_resolve_is_idempotent`, `::test_invalid_action_rejected`.

### INV-05 Always get a narrative (Must, Done)

**As** an analyst, **I want** an explanation for every flagged case even when the LLM is down, **so that** the queue never stalls.

- Given `GEMINI_API_KEY` is set, then Gemini (`GEMINI_MODEL`, default `gemini-2.5-flash`) writes the narrative through the async client.
- Given no key or an LLM error, then a rule-based narrative is produced with a summary, the reason for each flag, the suggested liability and a next step, and it says it was generated by the rule engine.
- Given `GET /v1/investigate/{txn}` without `score` or `flags`, then the stored assessment is used.

*Tests:* `TestInvestigations::test_investigate_uses_stored_assessment`.

### INV-06 Feed decisions back to the model (Should, Done)

**As** a data scientist, **I want** every analyst decision to become a training label, **so that** the model learns from the team's judgement.

- Given a reversal, then a FRAUD label is added to the real-time trainer buffer; given a dismissal, a LEGIT label is added. The response reports `ml_feedback`.

### INV-07 Multi-agent investigation for high scores (Could, Done)

**As** an analyst, **I want** scores above 50 to be investigated in the background by a council of AI agents, **so that** complex cases arrive with richer context.

- Given a risk event above 50 on the bus, then the worker runs the council and falls back to the single investigator on error, persisting the report only when the transaction exists in the core ledger.

### INV-08 Assign and claim cases (Should, Done)

**As** a fraud operations lead, **I want** to assign queue items to analysts and see who is working what, **so that** two analysts never work the same case.

- **Assign to me** claims a case; **Release** returns it to the team; an analyst name can be given to assign someone else. Resolved cases cannot be reassigned (`409`). Every change is audited.
- The queue filters by *Everyone*, *Assigned to me* or *Unassigned*.

*Tests:* `TestInvestigationWorkflow::test_auto_alert_with_sla_and_assignment`.

### INV-09 Respond within the CBN 30-minute window (Must, Done)

**As** a fraud operations lead, **I want** every alert to carry a response deadline, **so that** we meet the CBN's 30-minute fraud response expectation and can prove it.

- A transaction scoring at or above `auto_alert_score` (default 50) opens an investigation immediately, without depending on the message bus, with `sla_due_at = now + investigation_sla_minutes` (default 30).
- The queue sorts by deadline and shows *N min left*, *Due now* or *SLA breached*. Resolved cases show *Within SLA* or *SLA missed*.
- The overview's *Awaiting decision* figure reports how many are past the SLA.
- Asking for an AI narrative on a transaction that already has a queue item updates it instead of creating a duplicate.

*Tests:* `TestInvestigationWorkflow::test_breached_sla`, `::test_bulk_resolve_and_no_duplicate_on_investigate`.

### INV-10 Bulk-dismiss false positives (Should, Done)

- In *Awaiting decision*, analysts with write access can tick several cases and dismiss them in one confirmed action. Each case is resolved, audited and fed back to the model individually; already-resolved or unknown IDs are reported and skipped.

---

## Epic CASE: case management

### CASE-01 Open a case (Must, Done)

**As** an analyst, **I want** to open a case that groups related alerts and accounts, **so that** I can investigate a fraud ring over days.

- Given a title of 3–200 characters and an optional priority, description, related transaction and related account, when I create the case, then it gets an ID like `CASE_1A2B3C4D5E6F` and status *open*.
- An invalid priority or status returns `422` naming the allowed values.

*Tests:* `test_console_api.py::TestCaseManagement::test_full_lifecycle`, `::test_errors`.

### CASE-02 Move a case through its workflow (Must, Done)

**As** an analyst, **I want** to change status, priority and assignee, add notes and resolve with an outcome, **so that** the team shares one record of the investigation.

- Statuses: open, in progress, pending, resolved, closed. Priorities: low, medium, high, urgent.
- Resolving requires an outcome, stamps `resolved_by` and `resolved_at`, and sets status to resolved.
- Notes accept JSON `{author, content}` and are listed newest first.
- An unknown case returns `404` on read, update and comment.

### CASE-03 Case statistics (Should, Done)

**As** a fraud operations lead, **I want** counts of open, in-progress, urgent and resolved cases, **so that** I can manage workload.

- `GET /v1/cases/stats/summary` returns totals. (This route was previously shadowed by `/{case_id}` and always failed.)

### CASE-04 Attach evidence files (Should, Done)

**As** an analyst, **I want** to attach screenshots, statements and call recordings to a case, **so that** the evidence lives with the investigation.

- Drag a file onto the case or choose one. Allowed types are documents, images, email, audio and spreadsheets. The limit is 10 MB (`MAX_ATTACHMENT_MB`).
- Unsupported types return `415`, oversized files `413`, unknown cases `404`. File names are sanitised, so path traversal is impossible.
- A SHA-256 hash is stored and the upload is audited. Downloads are always served as attachments.

*Tests:* `TestAttachments::test_upload_download_and_limits`.

---

## Epic ACCT: account controls

### ACCT-01 Freeze an account everywhere (Must, Done)

**As** an analyst, **I want** to freeze a compromised account from the console, **so that** no further money leaves it through any channel.

- Given I freeze an account, then every later transaction from it is scored 100 with `ACCOUNT_LOCKED` and action `ACCOUNT_FREEZE` by both the core and the Go edge.
- The freeze is written to the audit log and pushed to the live feed.

*Tests:* `TestScoring::test_frozen_sender_is_blocked`.

### ACCT-02 Unfreeze after clearance (Must, Done)

**As** an analyst, **I want** to restore an account when the investigation clears it, **so that** the customer can transact again.

- Given a frozen account, when I unfreeze it, then the next transaction is scored normally. Unfreezing an unknown account returns `404`.

### ACCT-03 Optional automatic freeze (Should, Done)

**As** a fraud operations lead, **I want** to switch on automatic freezing at the freeze threshold, **so that** the most severe cases are contained without waiting for an analyst.

- Given `auto_freeze_enabled` is true, when a transaction reaches `auto_freeze_score`, then the sender is frozen and the action is audited with actor `risk-engine`. It is off by default.

*Tests:* `TestScoring::test_auto_freeze_when_enabled`.

### ACCT-04 List frozen accounts (Should, Done)

- `GET /v1/admin/accounts/frozen` lists frozen accounts with their last activity.

---

## Epic OBS: monitoring and live operations

### OBS-01 Operations overview (Must, Done)

**As** a fraud operations lead, **I want** one screen with today's volume, high-risk share, value at risk, decision backlog and frozen accounts, **so that** I can run the shift.

- `GET /v1/admin/overview?hours=24` returns the KPIs, risk mix, actions, the top 8 fired rules and an hourly series. Everything is computed from the database, so it is correct even when Redis is down.

*Tests:* `TestConsoleFeeds::test_overview_shape`.

### OBS-02 Live activity feed (Must, Done)

**As** an analyst, **I want** new scores, freezes and investigations to appear as they happen, **so that** I see a fraud wave as it starts.

- The console holds one authenticated WebSocket (`/ws/dashboard?key=…`) and reconnects with backoff. Its state is shown in the navigation footer.
- Events scored by the Go edge reach the feed through NATS. Events scored by the core are pushed in-process and are not duplicated.
- An unauthenticated socket is closed with code `4401`.

*Tests:* `TestDashboardSocket::test_requires_key`, `::test_receives_scored_transactions`.

### OBS-03 Search scored transactions (Must, Done)

**As** an analyst, **I want** to search and filter every scored transaction and open its details, **so that** I can follow a customer complaint or a lead.

- Filter by risk level, search by transaction or account ID, page 25 at a time. Opening a row shows the risk rail, rules fired and analysis, with actions to open an AI investigation or freeze the sender.

*Tests:* `TestConsoleFeeds::test_transactions_filter_and_search`.

### OBS-04 Try the engine on demand (Should, Done)

**As** a fraud operations lead, **I want** to score a test transaction from the console with realistic presets, **so that** I can check rule changes and train new analysts.

- Presets: everyday payment, known mule account, offshore VPN with a large value, USSD session. A fresh ID is generated after each submission.

### OBS-05 Metrics that survive a Redis outage (Should, Done)

- `/v1/metrics/summary` and `/v1/metrics/fraud-trends` use Redis counters when available and fall back to the database otherwise; `source` says which was used. Counters are now actually recorded on every score (previously nothing wrote them).

*Tests:* `TestConsoleFeeds::test_metrics_fall_back_to_database`.

### OBS-06 Prometheus metrics and request IDs (Should, Done)

- The core exposes `/metrics` and the edge exposes `/metrics`. Every response carries `X-Request-ID`, which is also logged.

---

## Epic ACCESS: authentication and access control

### ACCESS-01 Sign in to the console with my own key (Must, Done)

**As** an analyst, **I want** to sign in with my name and an API key, **so that** my actions are attributed to me and no shared key is baked into the web page.

- The key is checked against the API before it is accepted. It is kept for the browser session, or on the device if I tick *Keep me signed in*.
- When the key is revoked or expires mid-shift, the next request returns me to sign-in with an explanation.
- The gateway no longer injects the master key into requests. (Previously anyone who could reach the gateway had full admin rights.)

### ACCESS-02 Issue per-system keys (Must, Done)

**As** an integration engineer, **I want** a separate key for each system with only the permissions it needs, **so that** a leak can be contained.

- Keys are `sk_<id>_<secret>`, stored only as a SHA-256 hash, and shown once at creation.
- Permissions: read, score, write, admin. Unknown permissions return `422`. An optional expiry is supported.
- Managed keys are accepted by every authenticated endpoint. (Previously keys could be created but were never accepted.)

*Tests:* `TestManagedApiKeys::test_issue_use_rotate_revoke`, `::test_bad_scope_and_tampered_key`.

### ACCESS-03 Rotate and revoke keys (Must, Done)

- Rotating issues a new key with the same settings and revokes the old one immediately. (Previously the old key kept working.) Revoking takes effect on the next request. Both are audited.

### ACCESS-04 Enforce permissions per endpoint (Must, Done)

**As** a compliance officer, **I want** each credential limited to what it needs, **so that** least privilege is enforced.

- One central policy (`security.required_scope`) maps each request to a scope: `score` for scoring and channel endpoints; `read` for GET; `write` for changes; `admin` for keys, rule reset, shadow promotion, list import, ML and degraded-mode drills.
- `admin` implies `write`, which implies `read`; `score` stands alone. Refusals return `403` naming the missing permission.
- The console hides what you can't use. Read-only analysts can review cases but not decide them, and API keys appear only for admins.

*Tests:* `TestScopes::test_scope_enforcement`.

### ACCESS-05 Constant-time key checks and brute-force shielding (Must, Done)

- Key comparisons are constant time in the core and the edge.
- At the edge, repeated authentication failures from one subnet (/24 for IPv4, /64 for IPv6) trigger a 10-minute BotShield block. Redis being down never blocks traffic.

### ACCESS-06 IP allow and deny lists that cannot be spoofed (Should, Done)

- `IP_ALLOWLIST` and `IP_DENYLIST` accept addresses and CIDR ranges. `X-Forwarded-For` is honoured only for `TRUSTED_PROXY_HOPS` trusted proxies, using the entry appended by our own proxy. An unknown client address fails closed. Blocked requests get `403` rather than a `500`.

*Tests:* `TestIpAllowlistHardening`.

### ACCESS-07 Single sign-on for analysts (Must, Done)

**As** a security officer, **I want** analysts to sign in with the bank's identity provider, **so that** MFA and leaver processes apply automatically.

- With `OIDC_ISSUER` set, the console offers **Sign in with …** using Authorization Code with PKCE (no secret in the browser).
- The API verifies RS or ES-signed JWTs (JWKS or a pinned key), checking issuer, audience and expiry.
- IdP roles map to scopes: `sentinel-admin`, `sentinel-analyst`, `sentinel-viewer`, `sentinel-integration`. The map can be overridden with `OIDC_ROLE_SCOPES`.
- Tokens without a SentinelNG role are refused.
- For SSO users, the audit trail records the IdP identity and ignores any client-supplied analyst name.

*Tests:* `TestSSO`.

---

## Epic AUDIT: audit and regulatory reporting

### AUDIT-01 Immutable record of decisions and changes (Must, Done)

**As** a compliance officer, **I want** every case decision, rule change, freeze, unfreeze, export and key change logged with who, what, when and from where, **so that** I can answer an auditor.

- Entries carry action, actor, IP, resource and masked details (PANs, emails, phones, BVNs and account numbers are masked). They are filterable by action in the console **Audit log**.

*Tests:* `TestRules::test_threshold_change_takes_effect_and_is_audited`.

### AUDIT-02 CBN-F-102 export (Must, Done)

- **Export CBN-F-102** in the console downloads a dated CSV. Each export is audited.

### AUDIT-03 SAR XML for NFIU (Should, Done)

- `POST /v1/admin/investigation/{id}/sar` produces SAR XML for filing.

### AUDIT-04 Tamper evidence (Should, Done)

**As** a compliance officer, **I want** each audit entry hash-chained to the previous one, **so that** deletion or editing is detectable.

- Each entry stores `prev_hash` and `entry_hash` (SHA-256 over its canonical content).
- **Verify integrity** in the console (`GET /v1/admin/audit/verify`) recomputes the chain and reports the first edited, deleted or reordered entry.

*Tests:* `TestAuditChain`.

---

## Epic SESS: scam interception in session

### SESS-01 Report what is happening on the device during a payment (Must, Done)

**As** a bank's mobile and web team, **I want** to send session signals with each payment, **so that** SentinelNG can see coaching, remote control and bots that the payment data can't show.

- `POST /v1/session/signals` (score permission) accepts:
  - from native apps: active call, remote-control apps, screen sharing, root and emulator;
  - from web and native: pasted fields, typing rhythm, pointer activity, app switching and automation.
- Values only: the schema has no field for key values or screen content. Unknown platforms and short session IDs are rejected (`422`).
- The transaction carries `session_id`. Signals are used only if they are under 30 minutes old and belong to the paying account.
- The web SDK (`/sdk/sentinel-session.js`) and native reference code are documented in `docs/SESSION_SDK.md`. `/sdk/demo.html` shows the round trip.

*Tests:* `test_platform_v24.py::TestSessionIntelligence`.

### SESS-02 Turn session signals into explainable reasons (Must, Done)

- New reason codes, with points:
  - `REMOTE_ACCESS_TOOL` +35, naming the app
  - `SCREEN_BEING_SHARED` +25
  - `ACTIVE_CALL_DURING_PAYMENT` +15, with call length
  - `AUTOMATION_OR_EMULATOR` +25
  - `COMPROMISED_DEVICE` +10
  - `PASTED_PAYMENT_DETAILS` +8
  - `SWITCHING_AWAY_DURING_PAYMENT` +5
  - `NEW_DEVICE_FOR_CUSTOMER` +10
- `SCAM_COACHING_PATTERN` (+15) is raised when a pressure signal (call, remote control, screen sharing, or pasting while switching away) coincides with one of these: a new payee, an amount spike, urgency text, a collection account or a consortium report.
- Switch off with `session_signals_enabled`.

### SESS-03 Warn the customer before the money leaves (Must, Done)

**As** a customer being coached by a fraudster, **I want** my bank's app to stop me with a clear warning, **so that** I have a moment to realise what is happening.

- `/v1/score` returns `customer_warning` `{code, severity, title, message, confirm_label, cancel_label}`, the highest-priority of: `REMOTE_ACCESS`, `SAFE_ACCOUNT_CALL`, `REPORTED_RECEIVER`, `COLLECTION_ACCOUNT`, `URGENT_REQUEST`, `UNUSUAL_PAYMENT`.
- Frozen and policy-held payments get no warning. Caution warnings are skipped when the payment would be approved anyway, to avoid warning fatigue.
- Wording is replaceable per bank and language (`WARNING_TEMPLATES_PATH`).
- `POST /v1/session/warning-response` records `cancelled` or `proceeded` once. The overview reports payments stopped by warnings and the value kept. Analysts see the warning and the answer on the transaction.
- Switch off with `customer_warnings_enabled`.

*Tests:* `TestSessionIntelligence`, `TestWarningFatigue`.

---

## Epic POL: CBN instant-payment controls

The CBN circular of 12 March 2026 applies from 1 July 2026 to every institution offering instant payments.

### POL-01 Bind the app to one device and cap new devices (Must, Done)

- The first use of a device, or `POST /v1/channel/devices/bind`, binds it and marks other devices replaced.
- For `new_device_cooldown_hours` (24) after a device change, outflows above `new_device_limit_amount` (₦20,000) in total are held with policy block `NEW_DEVICE_LIMIT`. The message states what has already been sent.
- A customer's very first device doesn't start a cool-down.

### POL-02 New-account cap on inflows and outflows (Must, Done)

- With `opened_at` recorded in payment settings, inflows and outflows above the cap in the first 24 hours are held (`NEW_ACCOUNT_LIMIT`).

### POL-03 Customer opt-out and limits (Must, Done)

- `PUT /v1/channel/customers/{id}/payment-settings`, called after the bank's own MFA, records:
  - opt-out of instant transfers (`INSTANT_TRANSFERS_DISABLED`, mobile and web only; branch and POS unaffected);
  - the account type;
  - a custom 24-hour limit after enhanced due diligence (`INSTANT_LIMIT_EXCEEDED`).
- Defaults are ₦25m (individual) and ₦250m (corporate).
- Policy holds are returned in `policy_blocks`, change an approval into `MANUAL_REVIEW`, and appear on the transaction and entity pages.

### POL-04 Monitor inflows as well as outflows (Must, Done)

- `direction: "inflow"` scores credits to our customers. Inflow-specific signals:
  - `CREDIT_TO_FROZEN_ACCOUNT` +30
  - `INFLOW_SPIKE_VS_PROFILE` +15
  - fan-in and consortium checks
- Sender-side profile and session checks are skipped for inflows.
- On outflows, `RAPID_PASS_THROUGH` (+25, or +35 from three or more payers) flags money received in the last `pass_through_window_minutes` that is being moved on.

*Tests:* `TestInstantPaymentControls`, `TestInflowMonitoring`.

---

## Epic CONS: consortium intelligence

### CONS-01 Use other banks' reports (Must, Done)

**As** a fraud operations lead, **I want** to know when another bank has reported an account or device, **so that** a mule burned elsewhere can't be used against our customers.

- Indicators are `HMAC-SHA256(CONSORTIUM_KEY, type:normalised value)`. Phone formats and case are normalised, so all members hash the same way.
- Peer feeds are verified against the peer's signing secret. Forged, unknown-member and own feeds are refused (`403`). Malformed indicators are skipped and counted.
- Scoring raises `CONSORTIUM_REPORTED` (+20, plus 10 per extra bank, capped at 40), naming the categories and the date of the latest report. Allow-listed receivers are exempt.

### CONS-02 Contribute ours (Should, Done)

- With `consortium_sharing_enabled`, `GET /v1/consortium/feed` serves this bank's confirmed mule receivers and block-listed accounts, devices and phones, signed. Raw identifiers never appear in the feed.
- Peers are pulled every `CONSORTIUM_SYNC_SECONDS`, or on demand from **System**.

*Tests:* `TestConsortium`.

---

## Epic INTEG: provider integrations

### INTEG-01 Live, resilient outbound calls (Must, Done)

- One HTTP layer with timeouts, retries on transient errors only, a per-provider circuit breaker, idempotency keys, optional mTLS and HMAC signing.
- SMS through Termii, Africa's Talking or Twilio; email through SMTP.
- Core banking through a signed facade: reversal, Post-No-Debit restriction and release on freeze and unfreeze, and customer contact lookup.
- Customer alerts go only to contact details from core banking.

### INTEG-02 See what is really connected (Must, Done)

- **System** lists each integration as live or simulated, with last success or error, calls and circuit state.
- Admins can send a test SMS.
- Simulated results say so (`"simulated": true`, "no funds moved").

*Tests:* `TestIntegrations`.

---

## Epic DATA: data protection

### DATA-01 Keep personal data out of logs (Must, Done)

- Card numbers (Luhn-checked), BVN/NIN, Nigerian phone numbers and email addresses are masked in every log line (`LOG_REDACTION`).

### DATA-02 Retention with legal hold (Must, Done)

- Scoring records are deleted after `DATA_RETENTION_DAYS` (default 1,825, matching the five-year MLPPA requirement), and session signals after 90 days.
- Confirmed fraud, open investigations and open disputes are kept. The audit log is never purged.
- Preview and run the purge from **System**; the purge is audited.

### DATA-03 Data-subject access export (Must, Done)

- **Entity profile → Export data** (admin) downloads everything held on an account, with purposes and retention. The export is audited.

*Tests:* `TestCompliance`.

---

## Epic HARD: hardening after self-review

| ID | Story | Priority | Status |
|---|---|---|---|
| HARD-01 | As a bank sharing a deployment, I want my data invisible to other banks, and theirs to me, in every screen, query and score, so that one bank's history never affects another's decisions. Row-level isolation; tenant-stamped audit; tenant-scoped keys; platform-only settings. | Must | Done |
| HARD-02 | As a risk officer, I want simulated modules unable to touch live scores, so that customers are never flagged for invented reasons. `SENTINEL_EXPERIMENTAL` (off); `docs/MODULES.md`. | Must | Done |
| HARD-03 | As a fraud lead, I want limits to hold when a fraudster fires payments in parallel. Per-customer advisory lock; test proves the race without it. | Must | Done |
| HARD-04 | As an operator, I want several workers and pods to share limits and work safely. Redis-backed limits and USSD velocity; JetStream queue groups; schema lock; PDBs. | Must | Done |
| HARD-05 | As a security officer, I want to retire the all-powerful master key and to tell tampered apps from genuine ones. Bootstrap CLI, master-key switch and rotation; Play Integrity verification and attestation rules. | Must | Done |
| HARD-06 | As a fraud lead, I want thresholds set from evidence and labels that include what the rules miss. Calibration report; audit sampling; disputes in outcomes; full shadow re-runs. | Should | Done |
| HARD-07 | As an analyst, I want to pause the SLA while waiting on a customer, have breaches escalated, export evidence for the police, and see dispute deadlines. | Should | Done |
| HARD-08 | As an operator, I want to prove a backup restores. Backup and restore-drill scripts with audit-chain verification. | Must | Done |

---

## Epic CHAN: channel-specific detection

| ID | Story | Priority | Status |
|---|---|---|---|
| CHAN-01 | As a bank on USSD (*737#, *894#), I want SIM-swap and location-jump signals from the session to block the transfer, so that USSD account takeovers stop. `POST /v1/ussd/verify`; also applied inside `/v1/score` when `channel = USSD`. | Must | Done (simulated) |
| CHAN-02 | As a phone-banking team, I want vishing and synthetic-voice detection on voice-authenticated requests, so that cloned voices can't move money. `POST /v1/voice/analyze`. | Should | Done (simulated) |
| CHAN-03 | As a correspondent-banking desk, I want SWIFT MT103 and ISO 20022 wires scored for high-risk jurisdictions and layering, so that AML exposure is flagged. `POST /v1/cross-border/score`. | Should | Done |
| CHAN-04 | As a compliance officer, I want crypto off-ramps checked against sanctioned wallets and VASP risk, so that we don't pay sanctioned entities. `POST /v1/crypto/verify`. | Should | Done (simulated) |
| CHAN-05 | As a merchant-acquiring team, I want new POS terminals with abnormal volume flagged as bust-out risk, so that terminal fraud is contained. `POST /v1/admin/merchant/verify`; the edge also tracks daily merchant volume and resets it each UTC day (previously it never reset). | Should | Done |
| CHAN-06 | As a card team, I want 3-D Secure 2 risk-based authentication, so that low-risk card-not-present payments pass frictionlessly and risky ones are challenged or refused. `POST /v1/3ds/authentication-risk` (`threeds_rba.py`), called by the issuer ACS. | Could | Done |
| CHAN-07 | As a security team, I want login sessions checked for account-takeover markers (new device, new IP), so that ATO is stopped before the first transfer. `POST /v1/auth/session-check`. | Must | Done |

---

## Epic ID: identity and onboarding

| ID | Story | Priority | Status |
|---|---|---|---|
| ID-01 | As an onboarding team, I want new registrations scored for synthetic-identity risk (BVN, email, phone, device, IP), so that mule accounts are refused at the door. `POST /v1/identity/onboard`. | Must | Done (simulated) |
| ID-02 | As a mobile team, I want a hardware-backed liveness challenge and verification, so that photos and replays can't pass KYC. `/v1/identity/liveness/*`. | Should | Done |
| ID-03 | As a KYC team, I want onboarding video checked for deepfake signals, so that synthetic faces are rejected. `POST /v1/identity/video/analyze`. | Could | Done (simulated) |
| ID-04 | As a KYC team, I want BVN verification and NIP name inquiry through NIBSS, so that identities and beneficiaries are confirmed. `/v1/nibss/*`. | Must | Done (simulated) |
| ID-05 | As a compliance officer, I want parties screened against PEP and sanctions lists, so that we meet AML obligations. `kyc_screening.py`, consulted on every score and switched by the `kyc_watchlist_enabled` rule. | Must | Done (lists simulated) |

---

## Epic FED: inter-bank federation

| ID | Story | Priority | Status |
|---|---|---|---|
| FED-01 | As a federation partner, I want to query whether an account is a known mule across member banks without seeing the other banks' customer data, so that I can stop payments to it. `GET /v1/mesh-query/{receiver_id}`, `GET /v1/tenant/query/{account_id}`. | Must | Done (consortium alerts) |
| FED-02 | As a federation partner, I want to share an alert with one bank or broadcast it to all, so that a fraud wave is contained across the system. `POST /v1/tenant/alerts/share` over NATS subjects `federation.alerts.*`. | Should | Done |
| FED-03 | As a federation partner, I want to refer a case to another bank and track referrals, so that cross-bank recoveries are coordinated. `/v1/tenant/cases/*`. | Should | Done |
| FED-04 | As a platform engineer, I want to onboard, approve and suspend banks with platform-admin credentials, each with its own key, so that tenants are isolated. `POST /v1/tenant/banks` returns the bank key once (previously it was generated and thrown away); `PATCH /v1/tenant/banks/{code}/status`. | Must | Done |
| FED-05 | As a data scientist, I want models trained jointly without pooling raw data (MPC or federated learning), so that every bank benefits. `mpc_federation.py`. | Could | Partial |

---

## Epic ML: models and learning loop

| ID | Story | Priority | Status |
|---|---|---|---|
| ML-01 | As a data scientist, I want to train an XGBoost model on synthetic or PaySim mobile-money data from the API, so that I can bootstrap detection without production data. `/v1/admin/ml/train`, `/v1/admin/ml/paysim/train` (asynchronous through the worker; training now runs off the event loop). *Removed in 2.9: synthetic-data training endpoints; the governed registry is `/v1/admin/models`.* | Should | Superseded by ML-07 (2.9) |
| ML-02 | As a data scientist, I want an ensemble (XGBoost, random forest, neural network) and an LSTM sequence detector, so that temporal patterns such as dormancy breaks are caught. `/v1/admin/ml/ensemble/*`, `/v1/admin/ml/lstm/score`. *Removed in 2.9; dormancy is now a decision rule (`DORMANT_ACCOUNT`).* | Should | Removed (2.9) |
| ML-03 | As a data scientist, I want canary A/B tests with automatic rollback, so that a worse model never reaches all traffic. `/v1/admin/ab/*`. *The A/B harness never routed traffic; shadow replay replaces it.* | Should | Removed (2.8) |
| ML-04 | As a data scientist, I want analyst decisions to retrain the model in near real time, so that it adapts to new fraud. See INV-06. `/v1/admin/ml/retrain*`. | Should | Superseded by ML-07 (2.9) |
| ML-05 | As a fraud operations lead, I want the ML score blended into `/v1/score` behind a rule toggle, so that model output drives decisions once validated. `ml_enabled` and `ml_blend_weight`; probability stored per decision; shown as an `ML_MODEL_SIGNAL` reason. | Should | Done |
| ML-06 | As a data scientist, I want score drift (PSI) and the alert-rate trend tracked, so that I know when behaviour or data has shifted. **Model health** view, `GET /v1/admin/model-health`. | Should | Done |
| ML-07 | As a data scientist, I want to train models on our own analyst and dispute outcomes, evaluated on held-out recent cases against the rules, so that only a model that beats the rules can be promoted. `POST /v1/admin/models/train`, versioned registry, promote, roll back and retire; integrity-checked model files; the console shows each version against the rules. Without enough labels it refuses (`422`); a model that doesn't beat the rules is rejected (promote returns `409` unless forced). | Must | Done |

---

## Epic CLAIM: customer disputes and chargebacks

| ID | Story | Priority | Status |
|---|---|---|---|
| CLAIM-01 | As a customer-service agent, I want to log a customer's fraud dispute with type and amount, so that it is investigated within SLA. `POST /v1/claims/`. | Must | Done |
| CLAIM-02 | As an analyst, I want friendly-fraud propensity calculated for each claim, so that first-party fraud is spotted. `claims.py::check_friendly_fraud_propensity`. | Should | Done |
| CLAIM-03 | As a card-disputes team, I want the Mastercard, Visa and Verve chargeback lifecycle with representment, so that disputes are recovered. `/v1/admin/chargebacks`. | Should | Done |
| CLAIM-04 | As an analyst, I want disputes in the console next to investigations, so that I don't switch tools. **Disputes** view: log, filter, review and decide; friendly-fraud flagging shown on submission. | Should | Done |

---

## Epic OPS: platform reliability and deployment

### OPS-01 One-command local stack (Must, Done)

**As** a platform engineer, **I want** `docker compose up -d --build` to start everything behind one origin, **so that** onboarding a new engineer takes minutes.

- The gateway at `:8010` serves the public site at `/`, the console at `/admin.html`, the API at `/v1`, WebSockets at `/ws`, docs at `/docs` and the Go edge at `/ingest`.
- Services start in dependency order using health checks. Postgres and Redis data persist in named volumes, and infrastructure ports bind to localhost only.

### OPS-02 Degrade gracefully (Must, Done)

**As** a platform engineer, **I want** Redis and NATS outages to slow nothing down, **so that** scoring stays up when supporting services fail.

- With NATS down, publishing returns immediately and reconnects in the background. (Each score previously waited up to 5 seconds, and an initial connect with infinite retries could hang.)
- With Redis down, metrics fall back to the database and BotShield fails open.
- `/v1/health` reports `degraded` when the database is down; `/v1/ready` returns `503`.

### OPS-03 Correct probes and routing in Kubernetes (Must, Done)

- Backend readiness uses `/v1/ready`; it previously pointed at `/ready`, which does not exist, so pods never became ready. The ingress routes `/v1`, `/ws`, `/docs` and `/openapi.json` to the core without rewriting paths; previously every API path was rewritten to `/`.

### OPS-04 Secure, reproducible images (Should, Done)

- The core and edge run as non-root users with health checks. The edge image runs `go vet` and `go test` during the build and is built with CGO so the SQLite fallback works. The frontend is served with a CSP and security headers, with long-lived caching for fingerprinted assets. The compiled 37 MB Go binary was removed from the repository.

### OPS-05 Graceful shutdown (Should, Done)

- The edge drains in-flight requests for up to 15 seconds and flushes NATS on `SIGTERM`. The core cancels background tasks and closes NATS on shutdown.

### OPS-06 Schema migrations (Must, Done)

- Alembic is configured against the full model metadata, with a baseline revision (`0001_baseline`). `alembic check` shows no drift.
- In production, set `SENTINEL_SCHEMA_MANAGEMENT=alembic` and run `alembic upgrade head` as a deploy step. In development the additive start-up migrations still run.

### OPS-07 Distributed tracing (Could, Done)

- Setting `OTEL_EXPORTER_OTLP_ENDPOINT` initialises OpenTelemetry at start-up and creates one span per `/v1` and `/ws` request, recording method, path and status.

---

## Non-functional requirements

| ID | Requirement | How it is verified |
|---|---|---|
| NFR-01 Latency | p95 under 100 ms for edge scoring and under 300 ms for core scoring without LLM calls, at 200 requests/s | `tests/test_load.py`; `latency_ms` in edge responses |
| NFR-02 Availability | Scoring stays up when NATS, Redis or the LLM is unavailable | OPS-02 criteria; tests run with NATS and Redis down |
| NFR-03 Security | No credentials in frontend bundles; constant-time key checks; server data never rendered as HTML; CSP on the UI | Code review checklist; `ui.js` uses `textContent` only |
| NFR-04 Privacy | PII masked in audit details; scoring events carry IDs, not names | `audit.py::DataMasker` |
| NFR-05 Accessibility | Console usable by keyboard with visible focus, labelled controls, live regions for feeds and toasts, reduced motion respected, WCAG AA contrast | Manual keyboard pass; screenshots |
| NFR-06 Responsiveness | Console usable from 360 px wide (the navigation collapses into a drawer and the queue stacks above the detail) | Mobile screenshots |
| NFR-07 Auditability | Every state-changing analyst action produces an audit entry | AUDIT-01 tests |
| NFR-08 Consistency | The core and the edge use the same risk levels, actions and default thresholds | `risk.go` constants mirror `models.py` and `rules_engine.py` |

---

## Release plan

| Release | Theme | Stories |
|---|---|---|
| **2.2 (this change set)** | Hardening and analyst console | SCORE-02/03/04, RULES-01–05, INV-01–05, CASE-01–03, ACCT-01–04, OBS-01–06, ACCESS-01–03/05/06, AUDIT-01/02, OPS-01–05 |
| **2.3 (this change set)** | Competitive parity and explainability (see `COMPETITIVE_ANALYSIS.md`) | SCORE-08–11, LIST-01/02, ENT-01, RULES-06–08, INV-08–10, CASE-04, CLAIM-04, ACCESS-04/07, AUDIT-04, ID-05, FED-04, ML-05/06, OPS-06/07 |
| **2.4 (this change set)** | Scam interception, regulation, real integrations | SESS-01–03, POL-01–04, CONS-01/02, INTEG-01/02, DATA-01–03, ML-07; JetStream durability and load evidence (`PERFORMANCE.md`) |
| **2.5 (this change set)** | Hardening after self-review | HARD-01–08 |
| **2.6** | Bank pilot | Native SDKs in a bank app, live core facade and SMS, NIBSS onboarding, first promoted outcome model |
| **2.7** | Scale and assurance | Policy checks in the Go edge, multi-node load test, external penetration test, ISO 27001 and PCI DSS readiness |
