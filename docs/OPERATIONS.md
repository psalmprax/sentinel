# Operations

How to run SentinelNG safely in production: tenancy, credentials, state, availability, backups and the switches that change behaviour.

## Deployment checklist

| Setting | Production value | Why |
|---|---|---|
| `ENV` | `production` | No development key fallback; start-up warnings for unsafe settings |
| `SENTINEL_SCHEMA_MANAGEMENT` | `alembic` | Run `alembic upgrade head` as a deploy step (Kubernetes Job) |
| `SENTINEL_EXPERIMENTAL` | `false` (default) | Simulated modules stay out of scores and APIs; see `MODULES.md` |
| `SENTINEL_MASTER_KEY_ENABLED` | `false`, once managed keys exist | The master key holds every permission |
| `REDIS_URL` | set | Rate limits and USSD velocity shared by every worker |
| `NATS_JETSTREAM` | `true` | Durable, acknowledged events |
| `NATS_USER`, `NATS_PASSWORD` (or `NATS_PASSWORD_FILE`) | the service's own user (`core`, `worker`, `edge`) | NATS refuses anonymous clients; each user may use only its subjects |
| `EDGE_LEGACY_ROWS` | `adopt` or `set-aside`, for the edge migration (`sentinel-go migrate`) when upgrading an edge with a bank to 2.10.3; Helm `edge.legacyRows` | What happens to the edge's rows written before 2.10.3, whose bank is unknown; set-aside is final (docs/CHANGELOG.md 2.10.3) |
| `EDGE_MIGRATION_LOCK_TIMEOUT` | `30s` (default) | How long `sentinel-go migrate` waits for the edge's table locks before giving up |
| `FEDERATION_NATS_URL`, `FEDERATION_BANK_CODE`, `FEDERATION_NATS_USER`, `FEDERATION_NATS_PASSWORD` (or `_FILE`), `FEDERATION_NATS_CA_FILE` | unset unless the bank joins a federation | The bank's own connection to the shared federation NATS (docs/FEDERATION.md); its own events stay on `NATS_URL` |
| `EDGE_FALLBACK_REVIEW_AMOUNT` | an amount, or `off` (required in production) | Payments from this amount (in `EDGE_FALLBACK_CURRENCY`) that the edge decides without the core, because it didn't answer or the edge is rules-only, are held for review, including ones that would pass with step-up authentication; such decisions carry `CORE_UNAVAILABLE` or `RULES_ONLY` |
| `EDGE_FALLBACK_CURRENCY`, `EDGE_FALLBACK_RATES` | `NGN`; e.g. `USD=1500,EUR=1650` | The currency of the amount above, and rates for others (units of it per unit). A payment in a currency without a rate is held when decided without the core |
| `EDGE_TENANT_ID` | the bank the edge serves | Required once any API key belongs to a bank; the edge refuses to start without it |
| `SCORER_MULE_ACCOUNTS`, `SCORER_BLACKLISTED_LOCATIONS` | usually empty | Use block and watch lists instead |
| `LOG_REDACTION` | `true` (default) | Masks card numbers, BVN, phones and emails in logs |

## Credentials

1. Create the first admin key without the master key:
   ```bash
   python -m app.bootstrap --name ops-admin --scopes admin,score
   ```
   The key is printed once, stored only as a hash, and the creation is audited.
2. Give integrations `score`-only keys, and analysts SSO with roles (`sentinel-admin`, `sentinel-analyst`, `sentinel-viewer`).
3. Set `SENTINEL_MASTER_KEY_ENABLED=false`.
4. To rotate the master key while it is still in use, without downtime:
   - put the new key in `SENTINEL_API_KEY`;
   - put the old key in `SENTINEL_API_KEY_PREVIOUS`;
   - set a cut-off in `SENTINEL_API_KEY_PREVIOUS_UNTIL` (ISO 8601).

   The old key stops working at the cut-off even if the variables are left in place.

## Tenancy

A deployment can serve several banks. Every tenant-owned row carries `tenant_id`, and isolation is enforced centrally (`app/tenancy.py`):
- **Reads.** Every query made with a tenant credential is filtered to that tenant, including joins, counts and lookups by ID.
- **Writes.** New rows are stamped with the tenant.
- **Shared entries.** Platform credentials (no tenant) see everything. List entries without a tenant apply to all banks, for example a regulator's list loaded by the operator. Tenants can't remove them.
- **Deployment-wide settings.** Rules, models, consortium, retention and integrations can only be changed by platform credentials.
- **Keys.** Tenant administrators can only create, list, rotate and revoke their own tenant's keys.

Requirements and limits:
- **Account IDs.** In a shared deployment they must be unique across banks. Prefix them with the bank code, e.g. `044-0123456789`.
- **Pooled models.** Models are trained on the whole deployment's data. If banks must not pool data, run one deployment per bank.
- **Shared rules.** Rules are deployment-wide; per-tenant rule sets are not supported.

## Shared state across workers

| State | Where | Notes |
|---|---|---|
| Scoring rate limit | Redis (`RATE_LIMIT_STORAGE_URI` or `REDIS_URL`) | Per credential, not per IP: behind the gateway every caller would otherwise share one IP. Falls back to per-process counting if Redis drops out. |
| USSD session velocity | Redis sorted sets | Per-process fallback, logged once |
| New-device cap, limits, velocity | PostgreSQL, with a per-customer advisory lock | Concurrent payments from one customer are decided one after another, so a cap can't be beaten by sending payments in parallel |
| Rules, lists, consortium indicators | Database, cached 5 s per process | A change reaches every worker within 5 seconds |
| Circuit breakers | Per process | Each worker trips independently; that's standard and harmless |
| Schema creation and seeding | PostgreSQL advisory lock | Workers starting together no longer race on an empty database |

## Availability

The Kubernetes manifests in `infra/k8s/` provide:
- API (HPA 2–10) and Go edge replicas, plus worker replicas (2, HPA up to 8);
- `availability.yaml`: PodDisruptionBudgets keep one pod of each tier during node drains, and pods spread across nodes.

**Workers** share durable JetStream consumers (queue groups). Each event is processed once; a crashed worker's unacknowledged events are redelivered, up to 5 times.

**PostgreSQL** is the one component SentinelNG can't make highly available itself. Use one of:
- a managed service with a synchronous standby;
- an operator such as CloudNativePG or Patroni.

Point `DATABASE_URL` at the primary's service address. The API reconnects (`pool_pre_ping`) after a failover.

**Redis and NATS.** Redis can run as a single replica: if it is lost, limits fall back per process until it returns. NATS should run as a 3-node JetStream cluster.

## Backups and restore drills

```bash
# Nightly
PGHOST=… PGUSER=… PGPASSWORD=… PGDATABASE=sentinel infra/backup/backup.sh /data/backups
# Monthly (and after any restore procedure change)
SOURCE_DB=sentinel infra/backup/restore_drill.sh /data/backups/sentinel_<stamp>.dump
```

The drill does the following, without touching production:
1. verifies the checksum;
2. restores into a scratch database;
3. compares row counts for every table with the source;
4. verifies the audit log's hash chain in the restored copy;
5. drops the scratch database.

It exits non-zero on any failure. Keep its output as audit evidence. On a busy source, run with `STRICT_COUNTS=0` or against a replica, because new rows arrive after the dump.

Attachments (`ATTACHMENT_DIR`) need their own backup, for example a volume snapshot. The evidence export embeds them with their hashes.

## SLA operations

- Investigations open with a deadline (`investigation_sla_minutes`, 30 by default). The clock runs around the clock, because the CBN's 30-minute expectation does.
- Analysts can **pause** the clock while waiting on the customer. When they resume, the deadline moves out by the paused time. Both actions are audited.
- Every minute, breached cases are **escalated once**:
  - audit entry;
  - `sentinel.sla.breach` event;
  - dashboard alert;
  - email to `SLA_ESCALATION_EMAILS`.

## Monitoring checklist

- **System page:** any integration in **Unavailable** (open circuit).
- **Model health:** PSI above 0.25, or an alert rate moving without a known cause.
- **Overview:** SLA breaches; warnings with a high `proceed_rate` (customers clicking through).
- **Disputes:** overdue count.
- **Audit log:** run **Verify integrity** weekly.
