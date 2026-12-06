# Kubernetes Deployment

The manifests intentionally do not include deployable `Secret` objects. Create `sentinel-secrets`, `nats-tls`, and `redis-tls` through an external secrets manager or with real values before applying workloads. The TLS Secrets must contain `tls.crt`, `tls.key`, and `ca.crt` and the certificates must cover the Kubernetes service DNS names. The backend, worker and Go edge mount both `ca.crt` files and trust them for NATS and Redis (`NATS_CA_FILE`, `REDIS_CA_FILE` in the configmap); before 2.9 they only trusted publicly issued certificates.

`infra/ci/kind-smoke.sh` deploys these manifests on a throwaway kind cluster in CI and checks migrations, readiness, scoring through the core and the edge, JetStream durability across a worker outage and a NATS restart, degraded mode and the edge's fallback. Release images are built and pushed by `.github/workflows/release.yml` on a `v<version>` tag.

PostgreSQL runs as its own user (uid 70) with its data in `pgdata/` on the volume. On upgrade from an earlier version, the `pgdata-layout` init container moves the existing data directory into `pgdata/` once, as that user; nothing else changes.

Required keys:

- `sentinel-api-key`
- `onboarding-hash-key` and `entity-link-pepper` (each at least 32 characters, separate from the API key).
  They key the hashes of national IDs, phones, e-mails and IPs; changing one stops old records matching. When
  upgrading a deployment that ran without them, set both to the current `sentinel-api-key` value.
- `edge-api-keys`: the Go edge's own key(s), comma-separated, at least 32 characters each. The edge no
  longer receives the core master key. When upgrading, set it to the current `sentinel-api-key`, move the
  channels that call `/ingest` to a new edge key, then remove the old one.
- `core-api-key`: the key the Go edge uses to ask the core for each decision. Create it in the core with
  only the `score` scope (`POST /v1/admin/api-keys` with `{"name": "go-edge", "scopes": ["score"]}`) and
  store the returned key. Without the core, the edge decides with its rules only.
- `model-signing-key` (at least 32 characters): signs trained models, so a model written straight into the
  database is not loaded. After adding it to an existing deployment, sign the stored models once with
  `python -m app.artifact_signing --sign-existing` (or set `MODEL_ALLOW_UNSIGNED=true` until you do).
- `gemini-api-key` when `SENTINEL_LLM_PROVIDER=google`
- `database-url` (PostgreSQL URL with `sslmode=verify-full`; point it at `pgbouncer:6432` when `pgbouncer.yaml` is deployed)
- `database-direct-url` (PostgreSQL URL that bypasses PgBouncer, used by the `sentinel-migrate` and `sentinel-edge-migrate` Jobs)
- `redis-url` (Redis URL using `rediss://`)
- `redis-password`
- `nats-core-password`, `nats-worker-password`, `nats-edge-password` (32+ random characters each, e.g.
  `openssl rand -hex 24`): NATS signs in the core, the worker and the edge as separate users, each limited to
  the subjects it uses (`nats.yaml`), and refuses anonymous clients. Since 2.10.2; add all three before
  upgrading, or NATS will not start.
- `postgres-user`
- `postgres-password`
- `postgres-db`

Example command using operator-supplied values:

```bash
kubectl create secret generic sentinel-secrets \
  --from-literal=sentinel-api-key="$SENTINEL_API_KEY" \
  --from-literal=onboarding-hash-key="$ONBOARDING_HASH_KEY" \
  --from-literal=entity-link-pepper="$ENTITY_LINK_PEPPER" \
  --from-literal=model-signing-key="$MODEL_SIGNING_KEY" \
  --from-literal=edge-api-keys="$EDGE_API_KEYS" \
  --from-literal=core-api-key="$CORE_API_KEY" \
  --from-literal=gemini-api-key="$GEMINI_API_KEY" \
  --from-literal=database-url="$DATABASE_URL" \
  --from-literal=database-direct-url="$DATABASE_DIRECT_URL" \
  --from-literal=redis-url="$REDIS_URL" \
  --from-literal=redis-password="$REDIS_PASSWORD" \
  --from-literal=nats-core-password="$(openssl rand -hex 24)" \
  --from-literal=nats-worker-password="$(openssl rand -hex 24)" \
  --from-literal=nats-edge-password="$(openssl rand -hex 24)" \
  --from-literal=postgres-user="$POSTGRES_USER" \
  --from-literal=postgres-password="$POSTGRES_PASSWORD" \
  --from-literal=postgres-db="$POSTGRES_DB"
```

Build and publish immutable images before replacing the image tags in the manifests. Validate with `kubectl apply --dry-run=server` against the target cluster and run the staging acceptance tests before production.

## Migrations, connection pooling and load testing

- `migrate-job.yaml`: runs `alembic upgrade head` before each rollout, directly against PostgreSQL.
- `edge-migrate-job.yaml`: runs `sentinel-go migrate` after it and before the edge rolls out (the edge refuses to start on an unmigrated schema in production). Upgrading from an edge older than 2.10.3: stop the edge first; the steps are at the top of the file.
- `pgbouncer.yaml`: transaction-pooling PgBouncer (2 replicas) between the API and PostgreSQL. Needs the
  `pgbouncer-auth` Secret (`userlist.txt` with SCRAM verifiers) and `pgbouncer-tls` (`tls.crt`, `tls.key`,
  `ca.crt`). Build the image from `infra/pgbouncer/Dockerfile`.
- `loadtest-job.yaml`: an indexed Job of load-generator pods on separate nodes; merge their output with
  `loadtest/aggregate.py`. For staging only. See docs/PERFORMANCE.md, "Multi-node test".
