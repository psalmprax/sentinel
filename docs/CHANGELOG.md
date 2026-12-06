# SentinelNG Changelog

All notable changes to the SentinelNG fraud detection platform.

---

## [2.10.3] - 2026-12-05

Edges of several banks can share one database; the federation NATS signs in each bank; Dependabot targets
stage.

### Upgrade notes (read before deploying)
1. **Back up the database, and stop the edge before its migration.** An edge older than 2.10.3 can't run on
   the migrated schema: its writes fail, and its updates by account number alone would overwrite every
   bank's row. Going back to an older edge after the migration needs the backup. Payments to the edge are
   refused from the stop until the 2.10.3 edge is up.
   - Helm: a pre-upgrade hook scales the edge to zero and waits for its pods to go when the running edge is
     older than 2.10.3 (`edge.stopBeforeMigration: auto`; `true` or `false` to choose; the hook needs a
     kubectl image, `migrations.kubectlImage`).
   - Kubernetes manifests: `kubectl scale deployment sentinel-go --replicas=0` and wait (the steps are at the
     top of `infra/k8s/edge-migrate-job.yaml`).
   - Compose: `docker compose stop sentinel-go` before `docker compose up -d --build`.
   - GitOps (Argo CD, Flux, `helm template`): the hook can't see the running edge and doesn't render. Scale
     the edge to zero yourself before syncing.
   - With `edge.tenantId` set, the chart refuses the upgrade, before stopping anything, until
     `edge.legacyRows` is set.
   - Don't `helm rollback` (or let `--atomic` roll back) to a release before 2.10.3 after the migration: the
     old edge's payments fail, and its queues read every bank's rows. Restore the backup instead.
2. **The edge's tables are migrated by a step of their own:** `sentinel-go migrate`
   (`infra/k8s/edge-migrate-job.yaml` after `migrate-job.yaml`; the chart's pre-upgrade hook after the core's;
   the `edge-migrate` service in Compose). It connects directly, not through PgBouncer. In production the edge
   never changes its schema and refuses to start until this ran; in development it migrates itself at
   start-up. `transactions`, `account_profiles` and `merchant_profiles` get a bank column and (bank, ID)
   primary keys; `risk_assessments`, `edge_outbox` and `edge_rescore` get a bank column. Rows already there
   are marked as written before 2.10.3 (`__legacy__`): their bank is unknown, so no edge reads them until
   decided. New rows must name their bank.
3. **The decision about those rows comes first.** The migration is one transaction: if the decision is
   missing or not allowed it stops before changing anything, and a failure part-way changes nothing either.
   - **Without `EDGE_TENANT_ID`, where no API key belongs to a bank:** the rows stay the deployment's,
     automatically.
   - **With `EDGE_TENANT_ID`:** set `EDGE_LEGACY_ROWS` (Helm: `edge.legacyRows`) for the migration, even in a
     single-bank deployment: `adopt` if this database held only that bank's edge data, or `set-aside` to keep
     them unread (this edge's own baselines restart; the core's are unaffected). Set-aside is final: a later
     `adopt` is ignored. Pending rescores and alerts among set-aside rows are not sent, so let the queues
     drain before stopping the old edge (`outbox_backlog` and `rescore_backlog` at 0 on `/ready`). The
     decision is recorded in `edge_migration_log`.
   - `adopt` is refused where API keys belong to more than one bank, or more than one bank is registered. That
     check can't see banks whose edges shared the database without a core key (rules-only edges, or edges on
     the master key): `adopt` is your statement that the rows are this bank's.
   - A row whose key the bank already has is left with the marker and reported, never overwritten.
   - A table whose primary key has any other shape stops the migration rather than being guessed at. On
     SQLite (development) the rebuild keeps columns, indexes and data but not CHECK, foreign-key or column
     constraints, and refuses tables with triggers.
4. **The edge's tables are locked exclusively for the whole migration;** its duration grows with their size
   and hasn't been measured. Payments wait behind the lock while it is requested, up to
   `EDGE_MIGRATION_LOCK_TIMEOUT` (default `30s`), after which the migration gives up. On later upgrades, with
   nothing to migrate, it takes no locks.
5. **The edge needs `EDGE_FALLBACK_REVIEW_AMOUNT` in production** (an amount in `EDGE_FALLBACK_CURRENCY`,
   default NGN, or `off`), also in rules-only mode; the manifests and chart set 500000. Rules-only edges now
   hold payments from that amount for review.
6. **Model promotion:** models trained before 2.10.3 have no recorded gate and need `force=true` (audited) to
   be promoted again; retrain instead where you can.
7. **Federation (only if you run the shared federation NATS).** Each bank now connects to it with
   `FEDERATION_NATS_URL`, `FEDERATION_BANK_CODE`, `FEDERATION_NATS_USER` and `FEDERATION_NATS_PASSWORD`; its
   `NATS_URL` points at its own NATS. The cluster needs `nats-federation-tls` and `federation-nats-users` (one
   password per bank, plus `aggregator`). See docs/FEDERATION.md.

### Fixed
- An edge's ledger, customer baselines and merchant volumes were keyed by payment ID, account number and
  merchant ID alone. Edges of different banks sharing a database mixed baselines and limits, and a payment
  ID used at one bank was refused as a duplicate at another. All are now kept per bank.
- Each edge's flushers sent every bank's queued payments and alerts: an edge could send another bank's
  payment to the core with its own key, which files it under its own bank. Each edge now sends, counts and
  reports only its own bank's rows.
- Two first payments of the same new customer at once could lose one baseline update: each created the
  profile from nothing. The profile is now created if missing and then locked, so payments update it one
  after another.
- The federation NATS accepted anyone, without TLS, and the example deployment put each bank's own event bus
  on it, so every bank's alerts were readable by the others. Banks now keep their own NATS and reach the
  federation through a separate connection (`FEDERATION_NATS_URL`) as their own user. On the shared cluster
  each bank may receive only its own queries, alerts, case referrals and replies (`_INBOX_<bank>`); TLS is on,
  and a network policy admits only the banks' cores and the aggregator, which may only read alerts. The
  federation smoke now runs a real nats-server with these users.
- The federation service had no broker in the running app (alerts weren't published and queries reported
  the federation unavailable); it now uses the federation connection when one is configured. A federation
  message that can't be sent is logged, never queued for the bank's own NATS.
- `start.sh` quotes every `NATS_<NAME>_PASSWORD`, not only the core's, worker's and edge's.
- A model could be promoted on a lucky hold-out: the gate compared point estimates with as few as 5 fraud
  cases, and counted unreviewed payments as proven legitimate. Promotion now needs at least 30 confirmed fraud
  cases, a PR AUC gain over the rules whose 95% interval (bootstrapped by receiving account) is above zero on
  confirmed outcomes, and no loss on all matured payments, which stops a model that only ranks against the
  rules. Promotion reads the recorded evaluation, so retiring a rejected model no longer lets it be promoted
  without `force` (docs/ML_GUIDE.md).
- When the core didn't answer, the edge approved any payment its rules approved. It now holds payments from
  `EDGE_FALLBACK_REVIEW_AMOUNT` (required in production) for review, including ones that would go through
  after step-up authentication, and does the same in rules-only mode. Amounts in other currencies are
  converted with `EDGE_FALLBACK_RATES`; without a rate they are held. Such decisions carry `CORE_UNAVAILABLE`
  or `RULES_ONLY`.
- `GET /v1/investigate/{id}` answered 200 with an invented "fits the historical baseline" verdict for a
  payment that doesn't exist or belongs to another bank. It now answers 404 `TRANSACTION_NOT_FOUND`.
- Docs claimed PCI DSS Level 1, CBN and NDPR compliance, and millions of TPS; none is assessed or measured.
  They now say what is measured (about 35 TPS through the full pipeline on 2 vCPUs) and that nothing is
  certified. `docs/FEATURE_MAP.yaml` says how far each feature is proven, and a check keeps it honest.

### Changed
- Dependency updates: nginx 1.31, golang 1.27 (edge build image), the Go module group, vite 8.4.1 and the
  Python group. pydantic 2.12, pydantic_core 2.41 and aiosqlite 0.21 stay, as CrewAI requires.
- Dependabot opens its PRs against `stage` and no longer proposes pydantic, pydantic-core or aiosqlite
  upgrades that CrewAI doesn't allow.

---

## [2.10.2] - 2026-12-02

Two security fixes: NATS signs in every client, and an edge never applies another bank's data.

### Upgrade notes (read before deploying)
1. **NATS passwords.** Add `nats-core-password`, `nats-worker-password` and `nats-edge-password` (32+ random
   characters each) to `sentinel-secrets` (Helm: `secrets.values.natsCorePassword`, `natsWorkerPassword`,
   `natsEdgePassword`; Docker Compose: `NATS_CORE_PASSWORD`, `NATS_WORKER_PASSWORD`, `NATS_EDGE_PASSWORD`).
   Apply `nats.yaml` and the workloads together: NATS refuses clients without them, and in production the core,
   the worker and the edge refuse to start without `NATS_USER` and `NATS_PASSWORD` (or `NATS_PASSWORD_FILE`).
   With your own NATS (Helm `natsUrl`), create users `core`, `worker` and `edge` there (names in `nats.users`).
   NATS reads passwords at start-up: after rotating one, restart NATS, then the service that uses it (the chart
   restarts NATS itself when users, or passwords it manages, change).
2. **`EDGE_TENANT_ID` on multi-bank deployments.** Once any API key belongs to a bank, a production edge
   without `EDGE_TENANT_ID` refuses to start. Set it to the bank the edge serves (one edge deployment per bank).
3. **Network policy.** `networkpolicy.yaml` (and the chart) now admit only the core, the worker and the edge to
   NATS, and Prometheus (namespace `monitoring`) to the exporter on 7777. Tools such as `nats-box` need one of
   those labels and a user; the smoke test reads consumer lag from NATS's monitoring port inside its pod.

### Fixed
- NATS accepted any client: it encrypted traffic but asked for no credentials, and any pod could reach it, so
  anything in the cluster could publish forged alerts or read every bank's events. The core, the worker and
  the edge now sign in as separate users, each allowed only the subjects it uses (the edge may only publish risk
  alerts and subscribe to nothing), and a network policy admits only those workloads. The same configuration
  is used by Docker Compose and the disaster-recovery standby; tests compare all four copies.
- The worker took a risk alert's bank from the alert: it now uses the stored payment's bank, and an alert that
  names a different bank (or any bank, for a payment stored with none) is refused, not investigated. A payment
  of no bank on a multi-bank platform is investigated against data of no bank only. A failed lookup is retried
  (redelivered) instead of investigated without a bank, and the worker refuses to start in production without
  NATS credentials.
- An edge without `EDGE_TENANT_ID` in a multi-bank deployment read the core's account status, baselines,
  limits and device bindings by account number alone, so it could apply another bank's freeze. It now reads
  only data that belongs to no bank, refuses to start in production, and reports `bank: false` in `/ready` if
  a bank is added while it runs; a failed check keeps the last known scoping. Docker Compose passes
  `EDGE_TENANT_ID` to the edge.
- The edge applied every bank's block, watch and allow list entries; it now applies its own bank's and the
  deployment-wide ones.
- Logs no longer show a password given in `NATS_URL`.
- NATS starts through `start.sh` (in its ConfigMap, the chart and `infra/nats/`), which quotes the users'
  passwords: NATS parses a password from its environment as configuration, so one starting with a digit
  stopped it from starting. With secrets mounted as files, NATS reads `NATS_<USER>_PASSWORD_FILE`.

---

## [2.10.1] - 2026-12-02

The loose ends left after 2.10.0.

### Upgrade notes
- No migration. The `model_record` table stays (approval history of the retired model files) but no code uses
  it; Alembic leaves it alone.
- `GET /v1/insider-score/{staff_id}` and `POST .../case` take `tenant_id` for platform keys; they return 409
  when several banks have the staff id and none is named (`__none__` picks the staff member with no bank).
  Platform-wide `GET /v1/insider-leads` names each lead's bank. Bank keys are unchanged.

### Fixed
- A platform key asking about one staff member merged every bank's staff with that id (events, peers, victims);
  it is now answered in the staff member's bank, and a staff member with no bank is scored only against data
  with no bank. The console passes the bank from the leads list.

### Changed
- Insider leads look up fraud victims once per bank instead of once per staff member.
- The legacy model pipeline is gone: `ml_pipeline.py`, `ensemble_scorer.py`, `feature_engineering.py`,
  `model_governance.py`, and the unused `explain_ml`. Drift references stay in `MODEL_DIR`.

---

## [2.10.0] - 2026-12-01

Bugs and gaps from the 2.9 review: one account number at two banks is two customers, investigations read
only the account's neighbourhood, the worker investigates in the right bank, one model path, operations
tooling (alerts, Helm, secrets from Vault/KMS, key rotation, FATF updates without a release), a production-mode
cluster test, and console screens and SDK calls for every 2.9 capability.

### Upgrade notes (read before deploying)
1. **Migrations 0013-0016.**
   - 0013: `accountprofile`, `behaviorprofile`, `paymentpreference` and `customerprofilerecord` get an
     integer `id`; the account number is unique per bank (`coalesce(tenant_id, '')`, `account_id`), no longer
     globally. Downgrading works only while no account number is shared by two banks.
   - 0014: `media_verification` (vendor verdicts on faces and voices).
   - 0015: `access_event` keeps the decision, score and reasons.
   - 0016: `fraud_case.restricted` (insider cases, admins only; existing ones are marked) and
     `onboardingrecord.identity_hash_previous`.
2. **Go edge per bank.** Set `EDGE_TENANT_ID` on an edge that serves one bank (empty: unscoped, as before).
3. **Model artifacts removed.** The seven `/v1/admin/model-artifacts` routes and the legacy ensemble are gone;
   only the champion promoted under `/v1/admin/models` scores, and `/v1/explain` no longer reports the ensemble.
4. **PostgreSQL TLS in Kubernetes.** `postgres.yaml` now serves TLS from a `postgres-tls` Secret (`tls.crt`,
   `tls.key` for `postgres-service`). PgBouncer pointed at a host that does not exist (`postgres`, now
   `postgres-service`) and verified a PostgreSQL that served no TLS; it now keeps prepared statements
   (`max_prepared_statements = 200`) for the Go edge. Clients trust the database CA from the optional
   `sentinel-database-ca` Secret at `/etc/sentinel/tls/database-ca.crt` (`sslrootcert=` in `database-url`).
5. **Network policy.** The backend's policy did not admit the Go edge, so on clusters that enforce
   NetworkPolicy the edge always decided alone. Re-apply `networkpolicy.yaml`.
6. **NATS exporter.** `nats.yaml` gains a `prometheus-nats-exporter` sidecar (port 7777) for worker lag.
7. **Helm chart rebuilt** (values changed throughout): read `infra/helm/sentinel-ng/README.md`. It no longer
   depends on Bitnami charts; PostgreSQL and Redis are external.
8. **Deepfake endpoints** take optional `account_id` and `session_id` so a vendor's verdict counts in scoring.
9. **FATF list updates** (`PUT /v1/admin/jurisdictions/fatf`) need the admin scope.

### Fixed
- **Bank isolation in the worker and the agents.** The standalone worker never installed the per-bank query
  filters (only the API did), so setting the alert's bank had no effect and its investigations read every bank's
  data. The council's agents ran in a thread that dropped the bank context. Both now run scoped
  (`tenancy.in_thread`). Edge alerts name the edge's bank (`EDGE_TENANT_ID`); on a multi-bank platform an alert
  whose bank cannot be established is logged and not investigated. Platform-wide insider leads score each bank
  separately.
- **Insider cases** were readable with a read-only key through `/v1/cases`; they are now restricted to admins on
  every case route and left out of the case counts, and a case moved to Pending is still the open one for that
  employee.
- Access checks stored their decision on the newest event of the account (a concurrent check could take it)
  and without the final reasons (`ACCOUNT_FROZEN`, `NO_SAFE_STEP_UP`); each check now keeps its own.
- A failed database read of the FATF lists fell back to the built-in ones for a minute; the last lists read are
  kept. Recorded media verdicts: every kind counts (a row limit could hide a deepfake), inflows check the
  receiving customer, and only real liveness verdicts count (a completed check below the confidence threshold;
  not malformed attestations, unfinished sessions or provider errors).
- Hashing-key rotation: entity links keep both hash versions while a previous pepper is configured, so accounts
  still cluster, and links not seen for `ENTITY_LINK_RETENTION_DAYS` (730) are deleted by retention; during a
  rotation, openings also store the identity's hash under the previous key, so one person is one identity and
  different people stay different.
- `sentinel_decisions_total` counts stored live decisions only, not shadow replays or bulk what-ifs.
- Helm: the migrations hook no longer needs a service account the chart creates (it did not exist yet on
  install), and keeps a pre-existing named one;
  file-mounted secrets no longer require chart-made Secret values; pods carry the `app` labels the plain
  PostgreSQL, PgBouncer and NATS policies select on. The cluster test fails if network policy is not enforced.
- One account number at two banks was one customer: a freeze, payment preferences, behaviour profile or
  KYC profile at one bank applied at the other. Now per bank, in the core and the Go edge.
- The worker investigated risk alerts outside the alert's bank context; it now runs each alert in its bank.
- Investigations built a graph of the whole bank (or, before 2.9, every bank) for each alert; they now read
  only the account's two-hop neighbourhood, bounded.
- The landing page demo called a removed endpoint, and its prevention figures read as measured results; they
  are now labelled as targets and illustrations.

### Added
- **Operations:**
  - Alert rules (`infra/prometheus/alerts.yml`, PrometheusRule `infra/k8s/alerts.yaml`): dependency down, the
    edge deciding alone, error rates, slow scoring, event and re-score backlogs, worker lag, stale FATF lists,
    block-rate spikes. New gauges: `sentinel_dependency_up`, `sentinel_degraded_drill_active`,
    `sentinel_outbox_backlog`, `sentinel_fatf_lists_age_days`, `sentinel_decisions_total`, and on the edge
    `sentinel_edge_outbox_backlog`, `sentinel_edge_rescore_backlog`, `sentinel_edge_core_circuit_open`.
  - Secrets from files: `NAME_FILE` for every secret setting in the core and the edge (Vault Agent, Secrets
    Store CSI with KMS-backed stores, Kubernetes secrets). Setting both `NAME` and `NAME_FILE` is refused.
  - Hashing-key rotation: `ONBOARDING_HASH_KEY_PREVIOUS` and `ENTITY_LINK_PEPPER_PREVIOUS` keep old hashes
    matching; entity links move to the new pepper when seen again.
  - FATF lists updatable at runtime (`GET/PUT /v1/admin/jurisdictions/fatf`); `/v1/ready` warns when they have
    missed a plenary (130 days).
  - A full Helm chart: core, worker, edge, gateway, console, migrations hook, HPA, PDB, ingress, network
    policies, PrometheusRule, optional NATS; secrets from an existing Secret or mounted files.
- **Production-mode cluster test:** the kind smoke runs with `ENV=production` and every start-up check:
  PostgreSQL over TLS, PgBouncer with `verify-full`, network policy applied, alerting metrics checked.
- **Insider findings open cases** (`POST /v1/insider-score/{staff}/case`) and are listed
  (`GET /v1/insider-leads`).
- **Recorded vendor verdicts count in scoring:** liveness failures and deepfake detections on an account or
  session add `LIVENESS_FAILED` / `DEEPFAKE_MEDIA_DETECTED`. Client-reported voice and video signals stay
  experimental.
- **Console:** Insider leads, Sign-in risk, Network analytics; Resilience and FATF lists on System; draft STR
  (goAML XML) from an investigation.
- **SDKs:** every SDK has authorize, session check, staff activity, insider score/leads/case and cross-border,
  exercised against a live API in CI.

### Removed
- The legacy `ml_probability` path; `/v1/admin/model-artifacts/*`.

---

## [2.9.0] - 2026-11-27

Every experimental area was rebuilt on real data or removed. The Go edge asks the core for each decision, the
Kubernetes manifests are proven on a real cluster in CI, and the docs describe what the code does.

### Upgrade notes (read before deploying)
1. **Go edge → core.** Create a core key with only the `score` scope (`POST /v1/admin/api-keys`,
   `{"name": "go-edge", "scopes": ["score"]}`) and store it as `core-api-key` in `sentinel-secrets`
   (`CORE_API_KEY` in compose). Production refuses to start the edge without `CORE_SCORE_URL` and the key,
   unless `EDGE_RULES_ONLY=true`.
2. **NATS could not start in Kubernetes:** its flag `--tlsca` doesn't exist (`--tlscacert`). Compose
   production also required client certificates no service presents. Both are fixed; apply `nats.yaml`.
3. **Private CA trust.** The backend, worker and edge now mount `ca.crt` from the `nats-tls` and `redis-tls`
   Secrets (`NATS_CA_FILE`, `REDIS_CA_FILE` in the configmap). Before, they only trusted public certificates.
4. **PostgreSQL runs as uid 70** with its data in `pgdata/`. An init container moves the existing data directory
   there once; tested on a real old-layout volume.
5. **Migration 0012:** `access_event`, `staff_event`, `staff_profile`; wire columns on `transaction`.
6. **Changed endpoints:**
   - `GET /v1/authorize/{user_id}` is now `POST /v1/authorize` (risk-based authentication).
   - `/v1/auth/session-check` takes a JSON body.
   - `/v1/insider-score` reads staff events (`POST /v1/staff-activity`) and is admin-only.
   - `/v1/admin/investigation/{id}/sar` returns goAML.
   - `POST /v1/admin/graph/ingest` is gone (edges come from scored payments).
7. **Removed endpoints:**
   - `/v1/admin/chaos/*`: replaced by `/v1/admin/degraded` and drills.
   - The synthetic-data ML endpoints: `/v1/admin/ml/{train,score,status,ensemble,h2o,lstm,paysim,retrain}`.
     Use `/v1/admin/models`.
   - `/v1/admin/mobile/*`: use device binding and session signals.
8. **Redis errors in production** no longer fail scoring: the cache falls back and reconnects, and larger
   payments go to review (`DEGRADED_SHARED_STATE`) while shared counters are down.

### Added
- **Risk-based authentication and login takeover** (`app/access_risk.py`):
  - Checks devices and networks the account used, failed-login velocity, session signals, SIM swap and
    consortium reports.
  - Thresholds are per action.
  - No SMS OTP during a call, remote control or after a SIM swap; no device factor on a new device;
    call-back when nothing is safe.
- **Insider risk from staff audit events** (`app/insider_risk.py`):
  - Accounts touched then defrauded, contact changes before a takeover.
  - Peer-relative lookups and overrides, bulk exports, off-hours, self-dealing.
  - Evidence per finding; per bank; admin-only.
- **Degraded mode** (`app/degraded_mode.py`): real probes, a documented policy, drills on every worker,
  `/v1/admin/degraded`.
- **Cross-border wire checks in `/v1/score`:**
  - FATF lists as of 30 October 2026, overridable.
  - Correspondent BICs in call-for-action countries; a BIC watch list.
  - Long chains; UETR rules per message type.
- **Dormant accounts** moving money again (`DORMANT_ACCOUNT`, rule `dormant_account_days`).
- **goAML SAR per investigation**, with completeness and XSD checks.
- **Per-bank graph analytics** from stored edges, also used by the investigator, council and MCP tools.
- **Pilot kit:** `docs/pilot/DATA_SPEC.md` and `scripts/pilot_anonymise.py` (keyed pseudonyms at the bank).
  Detection on the anonymised synthetic benchmark matched the original exactly.
- **Compliance drafts:** DPIA (NDPA s.28, GAID Art. 28, GDPR Art. 35), model risk documentation,
  SOC 2 / ISO 27001 control mapping (`docs/compliance/`).
- **CI:**
  - `kubernetes-smoke` deploys the manifests on kind with TLS and checks: scoring through the core and the
    edge, JetStream durability across a worker outage and a NATS restart, degraded mode, and edge fallback.
  - The backup/restore drill runs against PostgreSQL.
  - The release workflow pushes images to GHCR.

### Fixed
- **Cross-border checks** read a field the payment model never had, and gave every round-sum wire 35 points
  (above review). Only reachable with experimental features on.
- **Merchant checks** used fixed amounts whatever the currency. In production, card testing compared
  "under 100" in naira and dollars alike; it now scales with the jurisdiction's threshold.
- **The investigator's graph facts** came from an in-memory graph that held every bank's payments and was empty
  in production.
- **Typologies listed `DORMANT_ACCOUNT`**, which only the deleted legacy ML scorer raised.
- **Login history and staff activity had no retention period.** They now have 180 days and 2 years.
- **Fuzzing found a 500:** non-string wire fields now get a 422.
- **Overclaiming docs:**
  - `GLOBAL_BENCHMARK.md` ("OTP killer", "invulnerable", "sub-millisecond");
  - `USE_CASES.md` (rules that didn't exist);
  - the README's self-scored table.

### Removed
`ato_scorer.py`, `chaos_mesh_defender.py`, `ml_scorer.py`, `lstm_model.py`, `realtime_trainer.py`,
`paysim_loader.py`, `h2o_adapter.py`, `mobile_sdk.py`.

---

## [2.8.0] - 2026-11-24

An audit release: closes bank-to-bank data leaks, makes features that were silently off in production
work, and removes code that was never connected.

### Upgrade notes (read before deploying)
1. **New secrets.** Production refuses to start without them (32+ characters each):
   - `ONBOARDING_HASH_KEY` and `ENTITY_LINK_PEPPER` (k8s `onboarding-hash-key`, `entity-link-pepper`).
     Set both to the current `SENTINEL_API_KEY` to keep existing onboarding and entity-link hashes matching.
   - `MODEL_SIGNING_KEY` (k8s `model-signing-key`). Then run
     `python -m app.artifact_signing --sign-existing`, or set `MODEL_ALLOW_UNSIGNED=true` until you have.
   - `EDGE_API_KEYS` for the Go edge (k8s `edge-api-keys`, comma-separated). Set it to the current master
     key, move channels to a new edge key, then drop the old one.
2. **`JWT_SECRET` is gone** (it only fed the removed gateway token endpoint).
3. **Migration 0011:** `modelversion.signature`, the `chargeback` table, drops `alert_routing_rule`.
4. **NATS is a StatefulSet with JetStream:** `kubectl delete deployment nats` before applying.
5. **Chargeback API:** errors are real HTTP statuses (404, 409, 422) instead of 200 with `"error"`;
   resolve only works on open chargebacks; chargebacks recorded before 2.8.0 were in memory and are not
   carried over.
6. **Removed endpoints:** A/B experiments (`/v1/admin/ab/...`), `/v1/admin/gateway/token`, and the
   unused alert-routing, backup, GraphQL, federation-peer and tenant rate-limit modules.

### Security
- **Bank-to-bank isolation.** With two bank keys: webhooks were stored without a tenant (so they received
  every bank's events, and others could list or delete them); any bank could list and close another's
  recovery holds or read and delete its customer profiles; bank keys could approve scam phrases, start
  warning experiments, deploy models, flush the score cache and reset drift. Webhooks, holds, profiles and
  chargebacks are now tenant-scoped; the shared admin areas are platform-only.
- **Live feeds** (`/ws/dashboard`, account alerts) delivered every bank's payments to any bank's read key.
  Sockets now receive only their bank's events. The console sends its key as a WebSocket subprotocol, not
  in the URL; access logs drop query strings and redact keys; console CSP `connect-src 'self'`.
- **Signed models.** The registry is checked against an HMAC signature keyed outside the database, so a
  database write can no longer swap in a pickle that runs code in the scoring service.
- **Hash keys** for national IDs, phones, e-mails and IPs no longer fall back to the API key or a fixed
  string in the code.
- **Go edge** has its own keys instead of the core's master key, and 5xx responses no longer echo
  database errors.
- Webhook URLs must resolve to globally routable addresses (CGNAT 100.64.0.0/10 is refused).

### Fixed
- **Account opening and vendor identity checks were off in production** (`/v1/identity/onboard`,
  liveness, video and voice answered 404 with experimental features off), so the 2.7.3/2.7.4 mule and
  national-ID checks never ran there. CI now also runs the suite with `SENTINEL_EXPERIMENTAL=false`.
- `NEW_ACCOUNT_COLLECTING` scored 25, below the review threshold: it is 30 at three new payers, +5 per
  further payer (max 45).
- **Admin work stalled scoring:** 173 handlers doing blocking database work on the event loop are now run
  in the thread pool (a scam-mining request froze `/health` for 5.7 s; now under 0.2 s).
- **Bulk uploads:** sanctions lists and pilot history could not pass the 11 MB gateway cap; those two paths
  allow 210 MB / 110 MB. Pilot imports refuse files over `PILOT_MAX_UPLOAD_MB` (100) before reading them.
- **Chargebacks** lived in one worker's memory (lost on restart, shared across banks, repeating IDs,
  resolvable repeatedly). They are a table with a lifecycle.
- **NATS** ran without JetStream although the core was configured for it, so worker alerts and webhook
  events were lost while the worker was down.
- **Kubernetes images were pinned to 2.0.1**; they now carry the release version, and
  `infra/validate_manifests.py` fails CI on a version mismatch, a container without resource limits, or a
  duplicate YAML key. Redis runs non-root; PostgreSQL has no privilege escalation.
- **SDK timeouts:** Java, .NET, Flutter and Rust now give up after 10 s like the other SDKs (.NET waited
  100 s; Flutter and Rust never gave up).
- The last `datetime.utcnow()` calls are timezone-aware.

### Removed
- Modules nothing used but the README listed as features: alert_routing, backup_restore,
  device_fingerprint_v2, graphql_schema (it would have allowed unauthenticated case changes),
  tenant_rate_limiter, federation_peer, api_gateway, ab_testing. `strawberry-graphql` dependency.
- The README's self-awarded platform score. PCI_DSS.md no longer cites unwired modules as controls.

---

## [2.7.4] - 2026-11-24

Beyond Nigeria: the 2.7.3 defences now work with other countries' identities, phone numbers, languages,
currencies and payment rails.

### Added
- **National identities** (`app/national_ids.py`, `GET /v1/identity/id-types`). Onboarding takes `id_type`
  and `id_number` for 21 types: Nigeria (BVN, NIN), Ghana Card, Kenya (ID, KRA PIN), South Africa (ID, Luhn
  and birth date checked), Egypt (century, birth date, governorate), Tanzania NIDA, Rwanda, Uganda, Brazil
  CPF and Mexico CURP (check digits), US SSN, UK NINO, India PAN, Pakistan, Indonesia, Bangladesh, passports
  and other national IDs. Raw Aadhaar numbers are refused: send the Aadhaar Data Vault reference key. `bvn`
  alone still works. Non-BVN IDs go to the jurisdiction pack's identity provider; foreign IDs are flagged
  `IDENTITY_NOT_VERIFIABLE_HERE` without points.
- **Phone numbers in E.164** (`app/phones.py`, `phonenumbers` 9.0.44): block lists, consortium indicators and
  onboarding records compare `+<country><number>`, read in `BANK_COUNTRY` (default: the pack's first
  country). A number reported by a bank in another country now matches. List entries stored in the old form
  are re-normalised when the list loads.
- **Jurisdiction packs** for Ghana (`gh`: GHS, GIP and mobile-money interoperability, CTR from GH¢50,000 via
  goAML), South Africa (`za`: ZAR, PayShap/RTC, cash threshold reports above R49,999.99 via goAML) and the
  eight UEMOA states (`uemoa`: XOF, PI-SPI, CENTIF cash declarations from 15 million FCFA). Thresholds are
  starting values for compliance to confirm.
- **Warnings in French, Portuguese, Spanish, Swahili, Arabic and Hindi** (drafts, 11 templates each).
  SMS and USSD limits now depend on the encoding (`app/sms_text.py`): GSM-7 160/182, UCS-2 70/80; Latin
  texts drop the accents GSM-7 lacks so they stay one SMS; the USSD form is never cut. Warnings carry
  `sms_encoding` and `direction` (`rtl` for Arabic).
- **Scam-phrase mining by language:** each report's own stop words (en, pcm, yo, ha, ig, fr, pt, es, sw, ar,
  hi), and character n-grams for scripts written without spaces (Thai, Chinese, Japanese, Khmer, Lao,
  Myanmar). `GET /v1/admin/scam-intel/emerging?language=` and a `language` on every candidate. Approved
  phrases in those scripts match inside running text.
- **Pilot history in any currency:** a currency per row or `default_currency`, converted to the reporting
  currency at the current published rate; rows with no rate or no ISO code are skipped and listed.
- The pilot runbook and one-pager are region-neutral, with a table of what to send as `session_id` on each
  rail (NIP, GIP, M-Pesa/PesaLink, PayShap, PI-SPI, Pix, UPI, FPS, SEPA Instant, FedNow/RTP).

### Changed
- `IDENTITY_REPEAT_OPENINGS` replaces `BVN_REPEAT_OPENINGS`; `ONBOARD_IDENTITY_REPEAT_MAX` replaces
  `ONBOARD_BVN_REPEAT_MAX` (still read). Migration 0010 renames `onboardingrecord.bvn_hash` to
  `identity_hash` and adds `id_type`, keeping the data; BVNs hash as before, so repeat detection carries on.
  Phone hashes change to the E.164 form, so phone-sharing checks rebuild over 30 days.
- Text folding for scam wording keeps the vowel signs of Devanagari, Thai and other scripts (it used to strip
  every combining mark, which broke Hindi words apart). Latin accents are still dropped.

---

## [2.7.3] - 2026-11-24

The strategy for competing where global vendors are thin: an African fraud network, the receiving side of
scams, getting money back, warnings people understand, and a way to prove it on a bank's own traffic.

### Consortium network
- **Graded network score (0–100).** Each report is weighted by confidence, category, age (half-life 90 days)
  and the reporter's track record. One stale or discredited report alone no longer adds points.
  `POST /v1/consortium/network-score` exposes the score to the bank's own systems.
- **Retraction.** Members now pull a full feed daily, which replaces everything that member reported, and
  incremental feeds list withdrawn reports. Before this, a wrongly reported account stayed flagged at every
  bank for up to 180 days.
- **Disputes.** A bank can dispute reports about its own customer. They stop counting there at once, and the
  reporter sees which of its accounts the dispute concerns, then upholds or retracts it. Reporters whose
  reports are shown wrong count for less.

### Mule defences
- **Account opening:** detects the same BVN opening repeatedly, one device or phone behind several
  identities, bursts of openings from one device, and devices or phones reported by other banks. BVNs and
  phone numbers are stored only as keyed hashes.
- **Incoming money:** a risky opening that starts receiving money raises `RISKY_OPENING_RECEIVING`. With the
  optional rule `inbound_restrict_enabled`, an account receiving money like a mule is restricted
  (Post-No-Debit), so the money stays recoverable.

### Recovery
- **Inter-bank recall.**
  - A confirmed scam payment, or every transfer a trace found going to another member bank, becomes a signed
    recall to that bank.
  - The receiving bank matches the payment (NIP session ID first), holds what is still there (never more
    than asked), forwards the recall if the money moved on, and reports back: held, gone, returned.
- **Recovery metrics:** confirmed losses against money returned, locally and by recall, per bank.
- **Funds tracer fix:** it no longer places holds on accounts at other banks, which it cannot hold.

### Warnings
- **New languages:** Nigerian Pidgin, Yoruba, Hausa and Igbo, for all 11 warnings. They ship as drafts, and
  production uses a language only once a native speaker marks it reviewed.
- **SMS and USSD forms** for every warning, within one GSM-7 SMS and the 182-character USSD screen.
- **Wording experiments:** stable per customer, measured by cancel rate and by fraud among customers who went
  ahead, with a significance test.
- **Scam intelligence:** recurring phrases in victims' reports that are rare in ordinary payment references
  are suggested to analysts. Approved phrases join the narrative lexicon within a minute.

### Labels and integration
- **Case outcomes:** a case cannot be resolved or closed without an outcome (fraud confirmed, legitimate or
  inconclusive). The outcome becomes the payment's label for training, the consortium feed and recovery
  metrics. The console asks for it.
- **New label source:** recalls of payments into this bank, the best evidence for mule detection.
- **Label coverage:** `GET /v1/admin/models/labels` reports labels by source and how many alerts are still
  waiting for a conclusion.
- **Core-banking mapping:** each operation maps onto the bank's own API or middleware through a JSON file,
  with a validator and a read-only live test. The template is annotated and uses placeholder field names, not
  any vendor's API.

### Pilot kit
- **History import:** 90 days of payments, so profiles work from day one.
- **Incumbent comparison:** imports the current system's decisions and the bank's outcomes, then compares
  both systems at the same alert volume: fraud and value caught, precision, false alerts per fraud,
  catches unique to each, McNemar test, and latency. Each decision's latency is now recorded.
- **Readiness check** for a silent shadow pilot.
- **Documents:** a runbook and a one-page pitch (`docs/pilot/`).

### Verification
- 657 tests on SQLite and 659 on PostgreSQL. API fuzzing passes on all 216 operations on both databases.
- Route-wide security and tenancy tests cover the new endpoints. Bandit is clean at medium severity.

---

## [2.7.2] - 2026-11-23

Making the 2.7.1 review's "not real yet" items real: live provider integrations instead of simulations, complete regulatory filings, bank-to-bank federation, model deployment, and testing across every route.

### Security
- **Privilege escalation between banks.** A bank's own admin key could register and activate banks and suspend other banks through `/v1/tenant/banks`. It now needs a platform credential.
- **Memory exhaustion.** Training endpoints accepted any `n_samples`; one request could exhaust the API's memory. Fifteen size, count and time-window parameters on eleven routes are now bounded, including the funds-tracing hop count.
- **Server errors on bad input** now return 4xx: out-of-range IDs and offsets (SQLite and PostgreSQL), a list as the currency, negative amounts into ML scoring, impossible 3DS dates.
- New CI checks:
  - API fuzzing (Schemathesis, every operation);
  - route-wide security tests: public routes, parameter bounds, admin and platform permissions, cross-bank data leaks;
  - Bandit raised to medium severity.

### Filings
- **Customer profiles** for the bank's own customers: names, addresses, birth dates, tax and ID numbers. They are sealed with AES-256-GCM, keys rotatable, and fall back to core banking.
- **goAML.**
  - Reports are complete, with own-customer blocks and counterparty banks.
  - Lookup codes are configured per FIU.
  - Validation against the FIU's own XSD is optional.
  - `MANIFEST.json` lists incomplete reports.
  - Production refuses an export without the FIU's codes.
- **FinCEN SAR.**
  - Subjects who are the bank's customers are written from their profile: name, address, birth date, TIN, form of ID, e-mail.
  - A preflight applies BSA E-Filing's business rules before export: required parties, TIN validity, transmitter TCC, dates, US ZIP and state, narrative, counts, 60 MB limit. In production a failing batch is refused with the list of problems (422).

### Detection
- **Typology ranking.** A signal shared by many scam types (a payee-name mismatch) outranked one that names a scam (an investment narrative). Indicators are now weighted by how specific they are.
- **Sanctions on real OFAC files.**
  - Entity names containing commas were reordered as if they were people ("S.R.O. SUEX OTC").
  - Program lists kept OFAC's raw brackets.
  - Worse, countries were stored as names while payments carry ISO codes, so a *matching* country lowered the score.
  - Countries are now ISO-2 for every list, including rows already stored.
  - `add.csv` is read for OFAC addresses.
  - Tested against real SDN records.

### Integrations
- **3-D Secure:** an issuer ACS risk endpoint (EMV 3DS 2.2 AReq in, `transStatus` out) replaces the unused merchant-side simulation. Card numbers are tokenised with HMAC.
- **Liveness and deepfakes.**
  - Face liveness uses Amazon Rekognition, tested against AWS's service model.
  - Voice and video recordings are checked by Resemble Detect.
  - Both fail closed to manual review.
- **Federation:** banks check accounts against each other's confirmed-fraud sets by private-set intersection over X25519.
  - Requests are signed per peer, with a replay window.
  - An unreachable peer is reported as unavailable, never as clear.
- **Kafka:** every decision and investigation is published with an idempotent producer, without blocking scoring. CI tests it against a real broker.
- **Webhooks:**
  - timestamped HMAC signatures;
  - delivery off the request path, with retries at 1, 5, 30 and 120 minutes;
  - https-only targets in production.
- **Models:** submit, approve (four-eyes in production), deploy (atomic, hot-reloaded in every worker) and retire.
- **Fallback investigator:** the Gemini call was broken. It now sends only codes and counts.

### Scale
- **Hub accounts.**
  - Look-back windows use a server-set `scored_at` and composite indexes.
  - For a merchant with 2 million payments, fan-in fell from ~730 ms to ~45 ms and the 90-day profile from ~1.4 s to ~2 ms.
- **Missing indexes.** Databases built by Alembic alone (production mode) had no index on `riskassessment.transaction_id` or `investigationreport.transaction_id`. They are added `CONCURRENTLY`, with a chunked backfill: 25 s per million rows.
- **Deployment.**
  - PgBouncer (transaction pooling, verified with the full suite and a 4-worker cold start).
  - A migration Job, which the configuration already referred to but did not exist.
  - A distributed load-test Job, whose results merge across pods.

### SDKs
- All nine SDKs (Python, JavaScript, Go, Java, .NET, Rust, PHP, Dart, C++) score a real payment against a running API in CI.
- The C++ check now reads `SENTINEL_URL` like the others.

### Still needs outside parties
- An independent penetration test.
- Test filings through FinCEN's BSA E-Filing sandbox and each FIU's goAML test environment.
- Vendor credentials (AWS, Resemble, NIBSS, core banking) for live checks.
- A run of the load kit on multi-node hardware.
- A pilot with a bank's real traffic.

---

## [2.7.1] - 2026-11-23

Closing the gaps from the 2.7.0 review: security scanning, regulator schemas, a review of the modules not covered before, SDKs and console, and a load test with screening.

### Fixed
- **Tipping off.** The worker sent the AI investigation narrative to the customer's app. The narrative can mention a suspicious-activity report, which must not be disclosed (e.g. UK POCA s.333A, US 31 U.S.C. 5318(g)(2)). Customers now get a neutral message; analysts read the narrative in the case queue.
- **Voice and video providers ignored in production.** Setting `VOICE_PROVIDER_URL` or `VIDEO_PROVIDER_URL` switched production onto the development heuristics instead of calling the provider. Both now call the provider and fail closed to manual review.
- **Federation invented its peers.** "Querying the federation" checked this bank's own list once, then reported the answer as up to seven named Nigerian banks, rating a single hit as multi-bank corroboration (CRITICAL). It now reports one source, the shared protected store, and rates a hit HIGH.
  - The account commitment was an unkeyed hash of a guessable account number; it is now keyed.
  - The store's commitment is the HMAC the documentation always described.
  - The response MAC now binds the responder.
- **Real-time retraining overwrote the approved model.** Retraining trained the live models in place and wrote to the governed model file, so a "not promoted" challenger still served, and a production restart would refuse the unapproved file.
  - Challengers are now trained in memory and compared with the champions on the same holdout.
  - Outside production, a better challenger is swapped in.
  - In production it is registered as a draft for approval.
- **FinCEN SAR XML failed FinCEN's schema.**
  - Elements were in form order, not schema order.
  - `NonUSFinancialInstitutionIndicator` was sent as `N`, which the schema has no value for.
  - The account lacked its own association (code 5).

  The batch now validates against `EFL_SARXBatchSchema.xsd`, checked in CI.
- **goAML structure.** Countries could be empty, the counterparty account lacked `institution_name`, and `report_indicators` could be missing. The report now validates against a published FIU schema. Lookup codes are configurable per FIU (`GOAML_TRANSMODE_MAP`, `GOAML_FUNDS_CODES`, `GOAML_DEFAULT_INDICATOR`).
- **Entity linking made every payment slower over time.** It loaded the whole link table twice per payment to count new rows: 93 ms of CPU per payment on a small table, more as the table grew. Links are now counted as they are made, and the enrichment runs off the event loop.
- **Sanctions screening on OFAC-size lists** took 30–140 ms per common name; it now takes 0.01–5 ms, with identical results (see `docs/PERFORMANCE.md`).
- **Laundering-motif detection** ran one query per neighbouring account (up to 47 per payment). It is batched now, and scatter-gather counts distinct accounts, as its alert says.
- **SDKs:**
  - The Java SDK failed on every response (unknown fields) and sent `"currency": null` (422).
  - The Python and .NET SDKs defaulted the currency to NGN for every bank.
  - The JavaScript package declared a type file that did not exist and had no named `SentinelClient` export.
  - The C++ SDK parsed error pages as assessments.
- **3-D Secure request.**
  - The currency was alphabetic where the spec needs the numeric code.
  - The exponent and purchase date were missing.
  - The transaction ID was not a UUID.
  - Amounts were truncated in floating point (19.99 → 1998).
- **Kafka.** One bad message stopped the consumer. Offsets are now committed after handling, failures go to a `.dlq` topic, and TLS and SASL are supported.
- **Crypto screening.**
  - Wallet input reached the provider URL unvalidated.
  - North Korea was missing from the high-risk list, which is now configurable.
  - Malformed provider data raised.
- **Two dependencies only arrived through the optional agents.** Making CrewAI optional exposed this, and CI caught it:
  - webhooks imported `aiohttp`, and now use `httpx`;
  - tracing needed the OpenTelemetry SDK, which is now pinned.

  CI now imports every module with only the default install (`scripts/check_imports.py`).
- **Console.**
  - Amounts were always labelled naira.
  - Future times (expiries) showed as "just now".
  - A fresh score's warning showed as "[object Object]".

### Added
- **Security scanning in CI:**
  - `pip-audit`, `bandit`, `govulncheck` and `npm audit`;
  - CI also runs on `stage`;
  - an SDK job builds all nine SDKs.

  Optional agents are installed from `requirements-agents.txt`.
- **Regulator schemas.** These are vendored under `sentinel-ng-core/tests/schemas`, with their provenance.
- **Console.**
  - A Recovery holds view, where analysts can close a hold as returned to the victim or released.
  - Typologies and holds on every scored transaction.
  - Payee name, payee country and the payee name-check result on the scoring form.
- **SDKs.** The payee, name, country, balance, initiation and phone fields, plus typed `typologies`, `hold`, `customer_warning` and `policy_blocks`. The .NET SDK targets .NET 10 (LTS); .NET 6 and 8 are out of support.
- **Load testing.** `loadtest/synthetic_sanctions.py` generates an OFAC-size test list, and `bench_score.py` sends party names.

### Not done
- **An independent penetration test.** See `docs/SECURITY.md`.
- **A multi-node load test at tier-1 volume.**
- **A pilot with a bank.**

---

## [2.7.0] - 2026-11-22

Global platform and scam typologies.

### Fixed
- **Payments in foreign currencies were compared with naira thresholds**: a USD 50,000 transfer counted as "₦50,000", far below the high-value threshold. Amounts are now converted to the reporting currency before scoring and stored as `base_amount`; profiles, velocity, fan-in, backtests, training and drift all use it. A currency with no published rate goes to review (`FX_RATE_UNAVAILABLE`).
- **Sanctions screening only matched account IDs**, which never appear on a sanctions list. Payer and payee names are now screened (see below).
- The scam-wording check only knew two English words ("urgent", "immediately").

### Global
- **Country packs** for the EU (SEPA, Verification of Payee with IBAN check digits, goAML), the UK (Confirmation of Payee, UK SAR worksheet), the US (FinCEN SAR worksheet with FinCEN categories) and `intl` (any market, configured by environment), alongside Nigeria. Each carries its reporting currency, starting thresholds in that currency, required sanctions lists, large-transaction threshold, domestic countries and data region. The CBN instant-payment controls are on only in Nigeria.
- **Exchange rates** published to `PUT /v1/admin/fx/rates` and shared by every replica (`FX_RATES_PATH` seeds them, `FX_MAX_AGE_HOURS` flags stale ones); `GET /v1/fx/convert`.
- **goAML export** (`/v1/admin/regulatory/export?format=goaml`, a ZIP of STR XML files) in every pack, for the FIUs of more than 60 countries.
- Generic provider adapters (payee-name check, identity) speaking one documented JSON contract, with retries, circuit breaker and mTLS.

### Sanctions screening
- Loads the publishers' own files: **UN** consolidated XML, **OFAC** SDN (sdn.csv + alt.csv), **EU** FSF XML, the **UK Sanctions List** CSV (the single UK list since 28 January 2026) and a generic CSV (national or internal lists). Versions are stored in the database, swapped atomically, and a file under half the size of the loaded list is refused as truncated.
- Fuzzy name matching: accents, case, titles and legal-form suffixes ignored; reordered names, missing middle names, initials, typos and transliteration variants (Iwan/Ivan, Mohammed/Muhamad) matched; one shared given name is not a match; country raises or lowers the score.
- A potential match **holds the payment for compliance review** (`SANCTIONS_POTENTIAL_MATCH`); step-up authentication can't release it. Analysts record clearances for false positives (`POST /v1/sanctions/clearances`). In production, a named payment that can't be screened is held too.
- `POST /v1/sanctions/screen` for onboarding and beneficiary checks; `GET /v1/admin/sanctions/lists` shows loaded lists against the market's required ones.

### Scam typologies
- A catalogue of **43 scam and fraud typologies** (docs/SCAM_TYPOLOGIES.md): push-payment scams (safe account, impersonation, investment and pig butchering, romance, purchase, rental, invoice redirection, payroll diversion, CEO fraud, advance fee, prizes, job and task scams, family emergency, tech support, "sent by mistake" reversals, fake alerts, recovery, charity, sextortion, loan apps, collect-request and QR scams, Pix scams, elder exploitation), account takeover (SIM swap, phishing, remote access, malware, insider), card, first-party, identity, mules and laundering, with regional variants.
- Every decision names the likely typologies (`typologies` in the response), and customer warnings are specific to the scam.
- New signals, each used only when the payment carries the data: **scam wording in 16 languages**; **payee-name mismatch** from the bank's CoP/VoP check; **changed bank details** for a payee paid before by name (invoice redirection); **sending on money just received** to someone else; **escalating payments** to a recently added payee; **account draining**; **crypto on-ramps**; **new payee abroad**; **approving a payment request** from a new requester; **structuring** under the reporting threshold; **operator SIM-swap check** through the CAMARA SIM Swap API; and **established payee** (lowers the risk of large payments to long-standing payees).
- `GET /v1/typologies/coverage` shows, per typology, which signals this deployment raises and what data or integration is missing. Extend the catalogue and lexicon without a release (`TYPOLOGY_EXTRA_PATH`, `SCAM_LEXICON_PATH`).

### Benchmarking
- `scripts/benchmark.py` replays labelled history through the full pipeline on a throwaway database, using each payment's own time for every window, and reports recall, precision, false positives per fraud caught, value caught, AUC, recall at fixed alert rates, latency, and a head-to-head with the bank's current system at the same alert volume. See docs/BENCHMARK.md for the comparison protocol and the synthetic results.

### Research round (docs/RESEARCH.md)
- **Payee-check scheme codes**: send the EU VoP code (MTCH, CMTC, NMTC, NOAP) or UK CoP reason code (MBAM, BANM, PANM, BAMM, PAMM, ANNM, AC01, IVCR, ACNS, OPTO, CASS, SCNS, SCNF) as `payee_check_code`; the verdict and, for CoP, the payee's account type follow. `AC01` raises `PAYEE_ACCOUNT_NOT_FOUND`.
- **Earlier investment and romance scam detection**: `payee_risk_score` from a network or consortium receiving-account model (`PAYEE_RISK_HIGH`), `INVESTMENT_TO_PERSONAL_ACCOUNT`, `FIRST_EVER_CRYPTO_PAYMENT`, and `EARLY_ESCALATION` on the second payment.
- **Receiving-side mule detection** on incoming payments: `NEW_ACCOUNT_COLLECTING`, `INBOUND_FAN_IN`; the funds are held for review.
- **Laundering motifs** from the AMLworld benchmark's patterns: `ROUND_TRIP_CYCLE`, `SCATTER_GATHER_PATTERN`, `FAN_OUT_BURST`, and a `LAYERING` typology.
- **FinCEN SAR XML batch** (`fc2:EFilingBatchXML`, SARX) for the US pack, from FinCEN's XML user guide; goAML puts the bank's client on the correct side for incoming payments and maps indicators through `GOAML_INDICATOR_MAP`. Export formats: `default`, `goaml`, `fincen`, `fincen_worksheet`, `uk_sar`.
- **Public benchmarks**: `scripts/benchmark.py --amlworld` / `--samld` read IBM AMLworld and SAML-D directly.
- Typology ranking uses one yardstick for every typology (thorough indicator lists are no longer penalised).
- Schema: revision `0006_v27r`.

### Regional research pass (India, Brazil, Kenya, coached scams)
- **Fund tracer rewritten** to follow money in time order, first-in-first-out, down every branch to five hops. It used to ignore time and drop splits. **Recovery holds** block just the traced amount still in each account for `RECOVERY_HOLD_DAYS` (default 11, as in Brazil's MED 2.0), and payments out of those accounts go to review. Endpoints: `POST /v1/admin/trace-funds?hold_amounts=true`, `GET /v1/admin/recovery-holds`, `POST /v1/admin/recovery-holds/{id}/close`.
- New signals:
  - `REFUND_WITHOUT_RECEIPT` (the fake "sent by mistake" SMS);
  - `PAYEE_ACCOUNT_LOOKALIKE` (one character off a regular payee);
  - `IMPERSONATING_PAYEE_NAME` (a payee posing as a bank, support desk or authority);
  - `AT_LIMIT_PAYMENT`;
  - from the session SDK, `DICTATED_PAYEE_DETAILS`, `HESITATION_ON_PAYMENT` and `PAYEE_ADDED_IN_SESSION`.
- **Night limit** (`night_limit_amount`, local hours from the pack's timezone): Brazil's Pix overnight limit, available to every market.
- **Packs for India, Brazil and Kenya**; typologies `DIGITAL_ARREST` and `FAKE_AGENT_PAYBILL`; Hindi, Portuguese and Swahili scam wording; a generic `str_worksheet` export for FIU-IND and COAF.
- Schema: revision `0007_v27g`.

### Changed behaviour
- New payload fields (all optional): `sender_name`, `receiver_name`, `sender_country`, `receiver_country`, `payee_name_verdict`, `sender_balance`, `initiation`, `sender_phone`. `currency` is validated (ISO 4217 or a 4-5 letter digital currency) and defaults to the reporting currency.
- Rule units "NGN" are now "money" (shown in the pack's currency). New rules: `amount_spike_min_amount`, `inflow_spike_min_amount`, `pass_through_min_amount` (were hard-coded naira amounts), `scam_signals_enabled`, `sim_swap_check_enabled`, `sanctions_screening_enabled`, `sanctions_match_threshold`.
- Schema: run `alembic upgrade head` (revision `0005_v27`).

## [2.6.0] - 2026-11-21

Merges the `stage` branch (production hardening, jurisdiction packs, mTLS, the gateway and eleven platform capabilities) into `master` (2.3–2.5). Where both branches built the same thing, the stronger version was kept or the two were combined.

### Reliability
- **Alerts survive a NATS outage.** The core keeps undeliverable events in an `event_outbox` table and delivers them in order when NATS returns; the Go edge writes its alert in the same database transaction as the decision. Scoring never fails because the broker is down.
- **Safe retries.** Sending the same transaction again returns the original decision (`Idempotent-Replayed: true`); reusing an ID for a different payment is 409. Applies to the core and the Go edge.
- **Readiness** needs the database; Redis and NATS outages report `degraded` instead of taking pods out of rotation.

### Security
- **Gateway no longer injects the master key.** Stage's gateway added `X-Sentinel-Key` to every proxied request, giving anyone who could reach it admin rights. It now forwards each caller's own credentials.
- **No simulated success in production.** Without a connected core, reversals and Post-No-Debit restrictions raise instead of reporting success; a failed reversal keeps the case open (502). SMS and email are not "sent" without a provider.
- **Production start-up checks** (`config.py`): PostgreSQL with `sslmode=verify-full`, `tls://` NATS, `rediss://` Redis, explicit CORS origins, a populated watch list, loadable mTLS material, no mock providers, and `SENTINEL_EXPERIMENTAL` off.
- **OAuth2 client-credentials tokens** are accepted alongside managed keys and SSO, under the same scope policy. Registering a client needs `admin`.
- **Verified-key cache** (bounded; revocation clears it at once in the worker that handled it, other workers within `API_KEY_CACHE_TTL_SECONDS`, default 60).
- **Four-eyes model promotion** in production: whoever trained a model cannot promote it.
- Insider scoring and device authentication no longer fabricate results.

### Platform (from stage)
- Jurisdiction packs (`SENTINEL_JURISDICTION`), persisted transaction graph, follow-the-money tracing, entity resolution, behavioural biometrics, settlement holds, explanations, drift monitoring, artifact governance (`/v1/admin/model-artifacts`), shadow replay, bulk scoring, ECDH-PSI federation, voice enrolment.
- Channel signals on `/v1/score` (`crypto_asset`, `vasp_*`, `mcc`, `terminal_tenure_days`, `video_*`) replace the hard-coded placeholders.
- Kubernetes: gateway with configurable upstreams, network policy, Redis, Helm chart, Grafana dashboard; GitHub Actions CI. Alembic revision `0004_v26`.

### Fixed after the merge (audit of the combined code)
- **Impossible travel never fired**: the device's last position was overwritten with the current one before the comparison. Geography now compares against prior history and the transaction's own time, and every listed Nigerian city counts as domestic.
- **Scoring no longer writes history.** Base rules recorded geography and terminal activity on every call, including backtests, shadow rules, explanations and bulk jobs. Analysis is read-only; the live path records once, after the decision is stored.
- **Payment holds now work.** They were never created. A `MANUAL_REVIEW` decision returns a `hold` (also on replay); analysts release or decline it in the console's **Held payments** page or `POST /v1/holds/{id}/decision`; one decision wins, it is audited, and the outcome (or the expiry) is published on `sentinel.hold.decided`.
- **Bulk scoring gives live decisions** (lists, velocity, consortium, screening, ML, policy and the rules in force, not base rules with defaults), stores results with the job so any worker serves them, and fails jobs a restart interrupted.
- **Entity clusters**: a payment's device and IP are linked to the session owner only; linking the payee made every merchant look like shared infrastructure.
- **Explanations** read the stored decision; a recheck under today's rules is labelled as such.
- **Shadow replay** evaluates outcome-trained candidates on their own features (it used the synthetic ensemble and failed with a 500).
- **Behavioural baselines** need five sessions, not five keystrokes.
- **Trace-driven freezes** apply Post-No-Debit in the core and are audited.
- **Tenant isolation** for holds, entity links, behaviour profiles, graph edges, bulk jobs, voice enrolments, geography and replay runs.
- **Models**: outcome-trained models are stored in the database (a file on one pod was invisible to the others) and replicas pick up promotions within `CHAMPION_RECHECK_SECONDS`; legacy model files are unpickled only when their SHA-256 matches an approved governance record (refused in production).
- **Outboxes** claim rows with `SKIP LOCKED`, so replicas never publish an event twice.
- **Kubernetes**: writable `/tmp` and model volumes under the read-only root filesystem (start-up crashed), a ReadWriteMany claim for case evidence, and the watch list production requires.
- **Dependencies**: 2 critical and 34 high CVEs patched (anyio, certifi, mcp, starlette, strawberry, urllib3; pgx, x/crypto, x/text, compress, otel; jackson-databind in the Java SDK); Go 1.26; Dependabot, `go mod tidy`/`verify`, race tests and `govulncheck` in CI.
- The Go edge did not compile against the real Fiber library (`HeaderXRealIP`); CI now builds and tests it.

### Second review of the stage features
- **`/v1/tenant/score` runs the live decision pipeline** (lists, velocity, consortium, screening, ML, policy, holds and safe retries), isolated to the bank. It was base rules only; the deprecation is lifted.
- **Drift monitoring is shared by every replica.** The champion's training distribution is stored with the model, and drift is measured against its latest stored decisions using the features it actually sees. Restarts lose nothing and nothing is recorded per request; legacy models keep the per-process window.
- **The pattern graph is bounded** (`GRAPH_MAX_EDGES`, default 200,000; `GRAPH_MAX_AGE_HOURS`, default 168) and analysis is locked against concurrent inserts.
- **OAuth**: access/refresh tokens and codes stored as SHA-256 digests (tokens issued before the upgrade must be re-requested); grants and scopes enforced per client; single-use codes; refresh tokens rotate and expire (`OAUTH_REFRESH_TOKEN_DAYS`); `POST /v1/oauth/revoke` (RFC 7009) and `DELETE /v1/oauth/clients/{id}`; callers can grant only scopes they hold; a bad secret is 401 with `Cache-Control: no-store`.
- **Signed federation**: alerts, queries and replies carry an HMAC under `FEDERATION_SHARED_KEY`, a timestamp and a nonce. Replies are bound to their query, so forged or replayed answers are dropped. Peers are queried in parallel, and production refuses to federate without a key.
- **Confirmation of payee**: `GET /v1/payments/name-inquiry/{account}?expected_name=` returns MATCH / CLOSE_MATCH / NO_MATCH, ignoring order, case, accents and titles.
- **NIBSS** calls go through the resilient client (retries, circuit breaker, mTLS, an idempotency key on reports). An unreachable provider gives 503, never a silent "unknown" or "not verified".
- **KYC**: a changed watchlist file is reloaded without a restart. A broken update keeps the last good lists; outside production it used to swap in the demo lists. Hard mode now gives 503 `SCREENING_UNAVAILABLE` instead of a 500.
- **mTLS**: a mismatched key or expired certificate is refused at start-up, with a warning `MTLS_EXPIRY_WARNING_DAYS` before expiry and when the key file is readable by others.
- **Production checks**: a master key of at least 32 characters, a cutoff for the previous key, https-only CORS and OIDC, and any real notification channel.
- **Audit**: regulatory returns and fraud reports filed or failed are audited, and the export is admin only with validated dates.
- **Gateway rate limits are atomic across replicas** (a Redis sorted set in one transaction). Each replica used to read, modify and write back a JSON list, so concurrent requests overwrote each other and got through over the limit.
- **Onboarding**: an unreachable NIBSS is flagged `BVN_VERIFICATION_UNAVAILABLE` (and still held for review), not reported as a failed BVN; an unreadable registration date is flagged instead of silently ignored.
- **Fixed**: the automatic NIBSS report raised a `TypeError` (wrong argument name) and never filed.

### Changed behaviour
- PEP / sanctions screening runs once, in the base rules (it ran twice when both pipelines were active).
- The fixed regional risk table (e.g. +5 for Lagos) only scores with experimental modules on; impossible travel and device territory always count.
- `crewai` is no longer pinned to 1.11.1, whose pydantic and python-dotenv bounds made the requirements unresolvable.

---

## [2.5.0] - 2026-11-21

Fixes the flaws found in a self-review of 2.4. Several were serious: cross-bank data mixing, simulated modules adding points to live scores, a race that let parallel payments beat the ₦20,000 cap, and a start-up crash with several workers.

### Security and isolation
- **Row-level tenant isolation** (`app/tenancy.py`):
  - every query made with a tenant credential is filtered to that tenant, including joins, counts and lookups by ID; new rows are stamped automatically;
  - lists support deployment-wide entries that tenants can see but not remove;
  - tenant admins can only manage their own keys and can't change deployment-wide settings;
  - audit entries are stamped and filtered by tenant.
- **Cross-tenant attachment download closed:** attachments were reachable by ID across tenants.
- **Simulated modules switched off by default** (`SENTINEL_EXPERIMENTAL`). Voice, deepfake, crypto, merchant-tenure, cross-border, chaos and other demonstration modules no longer add points to live scores, and their endpoints answer 404.
- **Crypto detection fixed:** it was triggered by any narration containing "bit" ("orbit", "habit"); it now needs a real crypto word.
- **Hard-coded example data removed:** the mule accounts (`ACC001`, `ACC999`) and locations are now configuration, empty by default.
- **Master key controls:** it can be switched off (`SENTINEL_MASTER_KEY_ENABLED`), rotated with a cut-off (`SENTINEL_API_KEY_PREVIOUS[_UNTIL]`), and the first admin key can be created with `python -m app.bootstrap`.
- **Session attestation:**
  - a server-side Play Integrity verifier, bound to the session with a hash and a freshness check;
  - App Attest and Play verdicts accepted from the bank backend;
  - `TAMPERED_APP_OR_DEVICE`, and the optional rules `session_signals_required` and `attestation_required` (`NO_SESSION_SIGNALS`, `UNVERIFIED_APP_SESSION`);
  - attestation tokens are never stored.

### Concurrency and scale
- Scoring's database work runs off the event loop.
- A per-customer PostgreSQL advisory lock makes the new-device cap and limits hold under parallel payments: without it, 4 payments of ₦8,000 passed a ₦20,000 cap.
- Schema creation is serialised across workers (an empty database crashed all but one worker).
- Rate limits are per credential and stored in Redis, with a fallback; USSD velocity is shared through Redis.
- Workers can run as replicas (JetStream queue groups). PodDisruptionBudgets, a worker HPA and pod spreading added.
- The core counts payments the Go edge scored when applying limits, and the Go edge applies the same CBN controls from both sets of records.

### Detection quality
- **Calibration report** (a threshold is suggested only where labelled evidence covers that score band; without this guard it would have suggested alerting on every payment): fraud rate per score band, a precision/recall curve and a threshold suggestion, shown under **Rules & lab**.
- **Audit sampling** (`audit_sample_rate`): random low-risk payments go to the queue as quality-control cases, to counter label bias. Disputes now feed backtests and calibration.
- **Shadow mode** re-runs the full pipeline when a candidate changes signal rules. Backtests list the rules they can't replay and point to shadow mode.
- **Fan-in minimum amount** (`fan_in_min_amount`): a shop's many small new customers no longer look like a collection account.

### Operations
- SLA clock pause and resume, and one-time escalation of breaches (audit, event, dashboard, email). An import error in the escalation path, found while checking the console, is fixed and now tested.
- Evidence bundle export for authorities: a ZIP with a SHA-256 manifest whose hash is written to the audit log.
- Dispute resolution deadlines (`dispute_resolution_days`) with overdue reporting.
- Customer warnings per language (`WARNING_TEMPLATES_DIR`, customer `language`) and a per-warning `proceed_rate`.
- PostgreSQL backup and restore-drill scripts (checksum, restore, row counts, audit-chain check).
- New docs: `docs/MODULES.md` (status of every module) and `docs/OPERATIONS.md`.

### Testing
- SQLite now enforces foreign keys. Under PostgreSQL the suite exposed two fixture bugs that SQLite had hidden.
- CI gained a stage that runs the suite and `alembic check` against PostgreSQL, Redis and NATS JetStream.
- 34 new tests in `test_platform_v25.py`, including a concurrency test shown to fail without the lock. Results: 244 passed on PostgreSQL; 243 passed on SQLite, where the PostgreSQL-only lock test is skipped. The JetStream server test is skipped when nats-server isn't installed.
- Alembic revision `0003_v25`, verified up, down and up on PostgreSQL.

---

## [2.4.0] - 2026-11-21

Closes the gaps left open in the 2.3 competitive evaluation and implements the CBN instant-payment circular of 12 March 2026 (in force from 1 July 2026).

### Added: scam interception
- **Session intelligence**: `POST /v1/session/signals`, `session_id` on transactions, and eight session reason codes (active call, remote control, screen sharing, automation/emulator, rooted device, pasted details, app switching, new device), plus `SCAM_COACHING_PATTERN`.
- **Web session SDK** (`/sdk/sentinel-session.js`, no dependencies) and an interactive demo (`/sdk/demo.html`); Android and iOS reference code in `docs/SESSION_SDK.md`.
- **Customer scam warnings**: `customer_warning` on every score (stop or caution), with bank-replaceable wording; `POST /v1/session/warning-response`; "Stopped by scam warnings" on the overview.

### Added: CBN instant-payment controls
- Device binding (one device at a time), the ₦20,000 / 24-hour cool-down on new devices and new accounts, customer opt-out, and 24-hour instant limits (₦25m / ₦250m by default) as **policy holds** (`policy_blocks`).
- `/v1/channel/devices/bind` and `/v1/channel/customers/{id}/payment-settings`.
- **Inflow monitoring** (`direction: "inflow"`): credits to frozen accounts, inflow spikes, and `RAPID_PASS_THROUGH` mule layering on the next outflow.

### Added: intelligence and models
- **Consortium**: keyed-hash indicators, signed feeds (`/v1/consortium/feed`), verified ingest, peer sync, and `CONSORTIUM_REPORTED` scoring with sharing and use switches.
- **Outcome-trained models**: training on analyst and dispute labels, out-of-time evaluation against the rules, versioned registry with promote, retire and roll back, integrity-checked model files. The champion is served in the ML blend; the console shows provenance and the comparison.

### Added: integrations and operations
- Resilient outbound HTTP (retries, circuit breaker, idempotency, mTLS, HMAC signing).
- SMS via Termii, Africa's Talking or Twilio; SMTP email.
- Signed core-banking facade (reversal, Post-No-Debit on freeze and unfreeze, contact lookup); customer alerts use real contact details only.
- **System** page: integration health (live or simulated), consortium status, data retention.
- **Data protection**: log redaction, retention with legal hold, data-subject export (audited).
- **JetStream** durable delivery with de-duplication and acknowledged, retried worker consumption. Compose enables it with persistent storage.
- Load-test tool (`loadtest/bench_score.py`) and measured results (`docs/PERFORMANCE.md`).
- Alembic revision `0002_v24`.

### Changed
- Scoring writes the transaction and assessment in one database transaction, and shadow overrides are cached. On PostgreSQL, p50 latency fell from about 29 ms to 15 ms.
- Velocity and policy windows reuse the behavioural-profile query.

### Fixed
- New tables imported lazily were missing from the schema at start-up (the device-binding table caused 500s on a fresh database).
- On PostgreSQL the assessment could be inserted before its transaction (foreign key); the insert order is now explicit.
- Policy flags showed as raw codes in "Rules firing most" and on entity pages.
- The test suite shared the production rate limit and failed when run in full.

### Tests
- 40 new tests in `test_platform_v24.py` and 3 in `test_jetstream.py` (one runs against a real nats-server and is skipped when none is installed). **210 passed, 1 skipped**.

---

## [2.3.0] - 2026-11-21

Closes every open gap from the 2.2 backlog and adds the capabilities identified in `docs/COMPETITIVE_ANALYSIS.md` (Featurespace, Feedzai, NICE Actimize, BioCatch, Sardine, Unit21/Flagright, SEON).

### Added: decisioning
- **Reason codes** on every score (`reason_codes`: code, points, description), stored and replayable. New `app/decisioning.py` pipeline: hard stops, base rules, velocity, behavioural profile, fan-in, screening, lists, ML blend, decision, shadow.
- **Behavioural profile** signals: `AMOUNT_SPIKE_VS_PROFILE`, `FIRST_TIME_BENEFICIARY`, `NEW_CHANNEL_FOR_CUSTOMER`.
- **Mule collection detection**: `MULE_FAN_IN_PATTERN`, which counts only new sender relationships so merchants with repeat customers aren't flagged.
- **Lists** (block, watch, allow) for accounts, devices, IPs, phones, BVNs and terminals, with expiry and CSV import. Enforced by both the core and the Go edge.
- **ML blend** behind `ml_enabled` and `ml_blend_weight`; the probability is stored per decision.
- The KYC/AML watchlist screening rule is now honoured on every score.

### Added: rule lab and governance
- **Backtesting** (`POST /v1/admin/rules/simulate`) against up to 90 days of history and analyst outcomes.
- **Shadow mode** (`GET/PUT /v1/admin/rules/shadow`, `POST /v1/admin/rules/shadow/promote`) with an agreement matrix and one-click publish.
- **Rule performance** (`GET /v1/admin/rules/performance`): precision per signal with recommendations.
- **Model health** (`GET /v1/admin/model-health`): PSI drift, alert-rate trend and model metadata.

### Added: operations
- Investigations open automatically at `auto_alert_score` with a **30-minute SLA** (the CBN response rule). Includes assign, claim and release, filters for mine and unassigned, **bulk dismiss**, and an SLA-breach KPI.
- **Entity 360** (`GET /v1/admin/entities/{id}`) with a two-hop counterparty graph.
- **Case evidence attachments** with type and size limits, SHA-256 and audit.
- Console: new **Entity profile**, **Lists**, **Model health** and **Disputes** views; **Rules & lab**; reason-code panels; SLA badges; bulk actions; integrity check in **Audit log**; navigation that follows the user's permissions.

### Added: security and platform
- **Enforced least privilege**: a central scope policy (`read`, `write`, `score`, `admin`).
- **OIDC single sign-on** with PKCE in the console, JWKS or pinned-key verification, role-to-scope mapping, and `/v1/auth/config` and `/v1/auth/whoami`. SSO identities can't be overridden in the audit trail.
- **Hash-chained audit log** with `GET /v1/admin/audit/verify`.
- Tenant onboarding fixed: platform-admin only, the bank key is returned once, and banks can be approved or suspended.
- **Alembic** migrations with a baseline (`SENTINEL_SCHEMA_MANAGEMENT=alembic` for production).
- **OpenTelemetry** request spans when `OTEL_EXPORTER_OTLP_ENDPOINT` is set.

### Fixed
- USSD session velocity was a random number, so about half of all USSD traffic was flagged. It is now a real 2-minute sliding window.
- `/v1/score` returned 500 whenever an auto-alert or auto-freeze committed after the assessment (expired ORM state).
- `PUT /v1/admin/rules/{key}` shadowed the new `/rules/shadow` route; router precedence is now fixed.
- Claims were unordered when filtered by status, and resolutions recorded "AUTO" instead of the analyst.
- The background worker created duplicate investigations; it now enriches the existing queue item.

### Tests
- 25 new tests (`tests/test_platform_v23.py`), 168 in total. The Go edge risk tests now cover list enforcement.

---

## [2.2.0] - 2026-11-20

Hardening release plus a rebuilt analyst console. Story IDs refer to `docs/USER_STORIES.md`.

### Added
- **Analyst console** (`/admin.html`), rebuilt from scratch: sign-in with a personal API key; overview KPIs, hourly volume, risk mix, top rules and a live WebSocket feed; investigation queue with an evidence pane, reverse/dismiss with notes and confirmation; transaction search with a detail drawer; score tester with presets; case management; typed rule editor with validation; API key management (create, rotate, revoke, show once); audit log. Responsive and keyboard accessible.
- Rules engine (`app/rules_engine.py`): typed, range-checked, cached rules that actually drive scoring, plus cross-field ordering checks and `POST /v1/admin/rules/reset`.
- Velocity detection (`VELOCITY_LIMIT_EXCEEDED`) and optional auto-freeze at the freeze threshold.
- Console endpoints: `GET /v1/admin/overview`, `GET /v1/admin/transactions`, `GET /v1/admin/accounts/frozen`, `WS /ws/dashboard`.
- Rule-based investigation narratives when no LLM is configured or the LLM fails.
- Audit entries for case decisions, rule changes, freezes and unfreezes, exports, and API key create, rotate and revoke.
- `docs/USER_STORIES.md`: personas, epics, more than 70 stories with acceptance criteria and traceability.
- Go edge: pure, unit-tested risk engine (`risk.go`, `risk_test.go`), helper tests (`netutil_test.go`), graceful shutdown, `/ready` with a database check, `latency_ms` in responses.
- 31 new backend tests (`tests/test_console_api.py`).

### Fixed (core)
- The admin console never rendered: it relied on Tailwind, which wasn't installed, and it wasn't included in the Vite build.
- `GET /v1/cases/stats/summary` was shadowed by `/{case_id}`, and its `.count()` call crashed.
- Managed API keys were never accepted for authentication, and rotation left the old key active.
- Rule changes in the UI had no effect on scoring.
- A resolved investigation could be resolved again, which could trigger a double reversal.
- A duplicate `transaction_id` returned `500`; it now returns `409`.
- Invalid enum values on case and audit routes returned `500`; they now return `422`.
- Every score waited up to 5 seconds when NATS was down; the initial NATS connect could hang forever.
- The `/ws/alerts/{account_id}` handler referenced an undefined `notifier`, and the socket was unauthenticated.
- Worker alerts were sent to the receiver instead of the account holder, through a WebSocket manager the API process didn't own.
- The Gemini call awaited the synchronous client, so every LLM narrative failed.
- `graphql_schema.py` was a syntax error, and its resolvers built ORM objects instead of GraphQL types.
- `api_gateway.py` had missing typing imports; `telemetry.py` crashed on import without optional packages.
- Request payloads bypassed validation (table models aren't validated), which allowed negative amounts.
- `bleach.clean` corrupted identifiers by HTML-encoding `&`.
- Dashboard metrics were never recorded and the endpoint returned `500` without Redis.
- Several services created a new database engine per call; all now share one pooled engine.
- The IP allowlist trusted spoofable `X-Forwarded-For`, allowed an "unknown" client, and returned `500` instead of `403`.
- Insider-risk scores were random; they are now deterministic, and the `RESTRICED` typo is fixed.

### Fixed (Go edge)
- The rate limit was 5 requests per minute per IP, and behind the gateway every client shared one IP.
- `REDIS_URL` in URL form was passed as a host address, so BotShield silently never worked.
- Analyst freezes in the core were ignored at the edge.
- Thresholds flagged almost all real traffic: anything over ₦5,000, or an ATM withdrawal over ₦2,000. Defaults now match the core and can be set with `EDGE_*` environment variables.
- Merchant daily volume never reset.
- IPv6 clients all shared one BotShield bucket.
- Location matching was case-sensitive and non-deterministic because of map iteration order.
- Actions now use the core vocabulary (`APPROVE`, `MANUAL_REVIEW`, `MFA_REQUIRED`, `ACCOUNT_FREEZE`); previously the edge used `PASS`, `MONITOR` and `BLOCK`.
- The 37 MB compiled binary is no longer committed.

### Security
- The gateway no longer injects the master API key, which had left the gateway effectively unauthenticated.
- Constant-time key comparison in the core and the edge; BotShield now counts authentication failures.
- CSP and security headers on the UI; CORS restricted to explicit methods and headers.
- Chaos-injection endpoints are disabled when `ENV=production` unless `ALLOW_CHAOS=true`.

### Infrastructure
- `docker-compose.yml`: health-checked start order, a Redis URL for the edge, persistent volumes, infrastructure ports bound to localhost, and `.env.example`.
- k8s: backend readiness probe pointed at a non-existent `/ready`; the ingress rewrote every API path to `/`.
- Dockerfiles: non-root users and health checks; the edge runs `go vet` and `go test` during the build and enables CGO for SQLite.
- Vite multi-page build with a same-origin dev proxy; the hard-coded `:8010` and the API key were removed from the frontend.

---

## [2.0.0] - 2026-03-05

### Changed — Port Remapping (Avoids conflicts with NSP, Viral Forge, AfroAgric)
- Python Core API: `8000` → `8010`
- Go Ingestion API: `8081` → `8011`
- PostgreSQL: `5432` → `5433`
- NATS: `4222` → `4223`, HTTP `8222` → `8223`

### Added — Self-Improving Feedback Loop
- Case resolutions (`REVERSE`/`DISMISS`) now feed labels back into ML retraining buffer
- Models improve automatically from analyst decisions

### Added — Remaining Use Case Closures (92→95 Push)
- `audit_export.py` — CSV audit reports (fraud summary, case trail, model performance, federation activity) + executive summary
- `chargeback.py` — Full chargeback lifecycle: Mastercard (4837/4853/4863/4871), Visa (10.4/13.1/13.3), Verve (V01/V02/V03) with representment and arbitration
- `mobile_sdk.py` — Device registration, session management (24h TTL, max 5), HMAC transaction signing, push notification hooks
- `device_fingerprint_v2.py` — Canvas, AudioContext, WebGL, font enumeration, spoofing detection + JS SDK
- `ab_testing.py` — Canary model deployments with auto-rollback on latency/error/F1 degradation, z-test significance
- `infra/k8s/disaster-recovery.yaml` — Multi-region DR: PostgreSQL streaming replica, NATS standby, failover CronJob, daily backup

### Added — Voice/Fingerprint/Face Biometric Endpoints
- `POST /biometrics/voice/verify` — IVR/phone banking voice auth
- `POST /biometrics/fingerprint/verify` — Fingerprint verification
- `POST /biometrics/face/verify` — Face ID verification

### Documentation
- `docs/PCI_DSS.md` — PCI-DSS v4.0 compliance mapping for all 12 requirements
- `docs/ROADMAP.md` — 12-month strategic plan (87→95)
- `docs/ML_MODELS.md` — Available datasets, models, and integration reference
- Updated `API_REFERENCE.md` with 50+ endpoints
- Updated `README.md` with score 95/100

---

## [1.9.0] - 2026-03-05

### Added — PaySim Data Loader & H2O AutoML (90→92 Push)
- `paysim_loader.py` — African mobile money data loader (PaySim: 6.3M transactions, M-Pesa/Paga style)
- `h2o_adapter.py` — H2O AutoML integration (GBM, XGBoost, DRF, GLM, Deep Learning, Stacked Ensembles)
- `docs/ML_MODELS.md` — Complete reference for available fraud detection datasets and models

### Admin API Endpoints
- `POST /ml/paysim/train` — Train on PaySim mobile money data
- `POST /ml/h2o/train` — Train H2O AutoML
- `GET /ml/h2o/leaderboard` — View model leaderboard
- `GET /ml/h2o/importance` — Feature importance from best model

---

## [1.8.0] - 2026-03-05

### Added — LSTM, Feature Store & Advanced Fingerprinting (87→90 Push)
- `lstm_model.py` — Pure-Python LSTM sequence detector (7 patterns: velocity anomaly, amount escalation, night clustering, channel hopping, new recipient burst, round amount sequence, dormancy break)
- `feature_store.py` — Versioned feature store with 21 pre-registered features, TTL eviction, batch export for training
- `device_fingerprint_v2.py` — Advanced fingerprinting (canvas, audio, WebGL, fonts, screen, timezone)
- `ab_testing.py` — A/B testing harness for canary model deployments with auto-rollback
- `docs/ROADMAP.md` — Strategic 12-month plan with phased milestones

### Admin API Endpoints
- `POST /ml/lstm/score` — LSTM sequence scoring
- `GET /features/registry` — Feature definitions
- `GET /features/stats` — Feature store metrics
- `GET /features/{type}/{id}` — Entity features
- `POST /ab/create` — Create A/B experiment
- `GET /ab/{id}` — Experiment status
- `POST /ab/{id}/conclude` — Conclude experiment with z-test

---

## [1.7.0] - 2026-03-04

### Added — Graph Network Analysis & Ensemble Models (82→87 Push)
- `graph_network.py` — Fraud ring detection with 6 pattern types (fan-out, fan-in, mule chains, fraud rings via DFS, smurfing, rapid layering)
- `ensemble_scorer.py` — 4-model ensemble (XGBoost + Random Forest + Neural Net + Logistic) with soft voting and consensus detection
- `realtime_trainer.py` — Continuous model retraining with champion-challenger validation and concept drift detection
- `api_gateway.py` — JWT authentication (HMAC-SHA256), sliding window rate limiting, edge caching, correlation IDs

### Admin API Endpoints
- `POST /v1/admin/ml/ensemble/train` — Train ensemble
- `POST /v1/admin/ml/ensemble/score` — Score with per-model breakdown
- `GET /v1/admin/graph/analyze` — Full network analysis
- `GET /v1/admin/graph/account/{id}` — Account network position
- `POST /v1/admin/graph/ingest` — Feed transactions into graph
- `POST /v1/admin/ml/retrain` — Manual retrain trigger
- `GET /v1/admin/ml/retrain/status` — Retraining service status
- `GET /v1/admin/gateway/metrics` — Gateway performance
- `POST /v1/admin/gateway/token` — JWT token generation

---

## [1.6.0] - 2026-03-04

### Added — ML Pipeline & Dynamic Scoring (65→82 Push)
- `feature_engineering.py` — 35 ML features across 6 categories (transaction, temporal, behavioral, geographic, device, network)
- `ml_pipeline.py` — XGBoost/sklearn training pipeline with synthetic data generator (6 fraud types, 3% fraud ratio)
- `ml_scorer.py` — Hybrid scoring: 70% ML probability + 20% context boosts + 10% rule flags
- `kafka_adapter.py` — Apache Kafka adapter for durable event streaming (4 topics)
- `threeds_adapter.py` — EMVCo 3D Secure 2.0 integration (frictionless/challenge/reject)
- `biometric_adapter.py` — Fingerprint, Face ID, voice, NIBSS BVN, behavioral biometrics

### Admin API Endpoints
- `POST /v1/admin/ml/train` — Train single ML model
- `POST /v1/admin/ml/score` — Score with ML engine
- `GET /v1/admin/ml/status` — Model metadata

---

## [1.5.0] - 2026-03-04

### Added — Territorial Device Mapping & Geo Intelligence
- `geo_intelligence.py` — Impossible travel detection (haversine), device territory profiling, Nigerian state-level fraud heatmap, IP-to-geolocation resolver, cross-border flagging
- Enhanced Go `handlers.go` with state-level risk multipliers, international city detection, and geo-IP drift detection

### Added — Multi-Tenant Federation
- `multi_tenant.py` — Bank, BankAPIKey, InterBankAlert, InterBankCaseReferral, FederationNode models
- `tenant_service.py` — Tenant context middleware with bank isolation
- `federation_service.py` — Inter-bank alert sharing, cross-bank queries, case referrals
- `tenant_api.py` — Federation REST endpoints
- `infra/k8s/federation.yaml` — Kubernetes manifests for multi-bank deployment

---

## [1.4.0] - 2026-03-04

### Added — Remaining Use Cases
- `kyc_screening.py` — PEP/sanctions/fraud watchlist screening
- `merchant_analytics.py` — POS terminal clone/skimming detection with MerchantProfile
- `claims.py` — Full fraud claim lifecycle (SUBMITTED → INVESTIGATING → REFUNDED/DENIED)
- `/v1/claims` REST endpoints registered in main.py

### Added — Rule Configuration & CBN Reporting
- `SystemRule` model for dynamic threshold configuration
- `GET/PUT /v1/admin/rules` — Rule management endpoints
- `cbn_reporter.py` — CBN-F-102 anti-money laundering CSV export
- Admin dashboard tabs for Rules and CBN reporting

---

## [1.3.0] - 2026-03-04

### Added — Admin Dashboard & Case Management
- `admin.html` — Full-featured analyst dashboard with glassmorphism UI
- `admin.py` — Case listing and resolution (REVERSE/DISMISS) endpoints
- `core_banking_adapter.py` — Transaction reversal integration
- `admin.js` — Dynamic case loading, resolution, and tab switching

### Added — Real-Time Alerts & Notifications
- `websockets.py` — WebSocket push alerts for real-time fraud notifications
- `notifications.py` — SMS (Twilio) and email (SendGrid) fraud alert delivery

---

## [1.2.0] - 2026-03-04

### Added — Security & Infrastructure
- `security.py` — API key authentication and insider threat detection
- Rate limiting via slowapi
- Audit logging middleware
- CORS configuration

---

## [1.1.0] - 2026-03-04

### Added — Core Platform
- `main.py` — FastAPI application with health/ready endpoints
- `scorers.py` — Rule-based risk scoring (social engineering, mule account, high amount)
- `investigator.py` — Google Gemini LLM-powered investigation narratives
- `worker.py` — Async NATS worker for background investigation processing
- `broker.py` — NATS event streaming client

### Go Ingestion Service
- `main.go` — Fiber HTTP server with API key auth
- `handlers.go` — Transaction scoring with device fingerprinting and behavioral profiling
- `models.go` — GORM models (Transaction, AccountProfile, DeviceProfile)
- `database.go` — PostgreSQL/SQLite GORM setup
- `broker.go` — NATS event publisher

### Frontend
- `index.html` — Main dashboard with Evolution vs Revolution comparison
- `style.css` — Glassmorphism design system

### Infrastructure
- `docker-compose.yml` — Full stack (frontend, backend, Go, NATS, PostgreSQL)
- `Jenkinsfile` — CI/CD pipeline
- Kubernetes manifests (backend, Go service, NATS, ingress, HPA)
