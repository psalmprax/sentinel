# SentinelNG Helm chart

Installs the core API, the worker, the Go edge, the gateway and the console, runs database migrations before
each install and upgrade, and (optionally) NATS JetStream with its consumer-lag exporter. PostgreSQL and Redis
are external: a managed service, or `infra/k8s/postgres.yaml` / `redis.yaml` with `infra/k8s/pgbouncer.yaml`.
Pods carry the `app` labels the plain manifests' network policies select on (`sentinel-backend`, `sentinel-worker`,
`sentinel-go`, `nats`...), so the chart works with `infra/k8s/postgres.yaml`, `pgbouncer.yaml` and their policies.
The plain manifests in `infra/k8s` are what CI deploys and exercises end to end in production mode
(`infra/ci/kind-smoke.sh`); this chart renders the same workloads and is linted, rendered and schema-checked
in CI with `ci/*.yaml`.

## Before installing

1. **Database**: PostgreSQL 15+ reached with `sslmode=verify-full` - through PgBouncer for the API, worker and
   edge (`database-url`), directly for migrations (`database-direct-url`). If its certificate comes from a private
   CA, put that CA in a Secret (`ca.crt`) named by `tls.databaseCaSecret` and add
   `sslrootcert=/etc/sentinel/tls/database-ca.crt` to both URLs.
2. **NATS and Redis TLS**: Secrets with `ca.crt` named by `tls.natsCaSecret` / `tls.redisCaSecret` (the in-chart
   NATS also needs `tls.crt` and `tls.key` for `<release>-sentinel-ng-nats`). NATS signs in the core, the worker
   and the edge as separate users (`nats-core-password`, `nats-worker-password`, `nats-edge-password` in the
   Secret), each limited to the subjects it uses; with your own NATS (`natsUrl`), create the users named in
   `nats.users` there.
3. **KYC watchlist**: `kubectl create configmap sentinel-kyc-watchlist --from-file=watchlist.json` (required in
   production; PEP, sanctions and known-fraud lists).
4. **Secrets**, one of:
   - `secrets.existingSecret`: a Secret you manage (External Secrets, Sealed Secrets) with the keys listed in
     `values.yaml`;
   - `secrets.mode: files` with `secrets.filesVolume` (e.g. the Secrets Store CSI driver backed by Vault, AWS
     KMS / Secrets Manager, GCP Secret Manager or Azure Key Vault). The core and edge read `NAME_FILE` at start-up,
     so secrets never sit in the pod environment;
   - `secrets.values.*`: the chart creates the Secret (fine for staging; for production prefer the above).

```bash
helm install sentinel infra/helm/sentinel-ng -n sentinel --create-namespace -f my-values.yaml
```

## Rotating the hashing keys

`ONBOARDING_HASH_KEY` and `ENTITY_LINK_PEPPER` key the hashes of national IDs, phones, e-mails and IPs. To rotate,
put the new key in place and the old one in `*_PREVIOUS` (via `secrets.extraKeys`, e.g.
`ONBOARDING_HASH_KEY_PREVIOUS: onboarding-hash-key-previous`): records hashed with the old key keep matching;
entity links are re-hashed with the new key as accounts transact. Remove the previous key after 30 days
(onboarding checks look back 30 days). `SENTINEL_API_KEY_PREVIOUS` with `SENTINEL_API_KEY_PREVIOUS_UNTIL` does the
same for the master key.

## Monitoring

The core, edge and NATS pods carry `prometheus.io/*` scrape annotations. With the Prometheus Operator, set
`metrics.prometheusRule.enabled=true` for the alert rules in `files/alerts.yml` (degraded mode, the edge deciding
alone, error rates, slow scoring, event and re-score backlogs, worker lag, stale FATF lists, block-rate spikes).

## Main values

| Value | Default | |
|---|---|---|
| `image.registry` / `image.tag` | `sentinel-registry.local` / chart version | images `backend`, `worker`, `go-ingestion`, `gateway`, `frontend` |
| `config.*` | production settings | the core's environment (ConfigMap) |
| `backend.autoscaling.*`, `worker.autoscaling.*` | 2-10, 2-8 | CPU HPA |
| `backend.attachments.*` | 20Gi ReadWriteMany | case evidence, kept on uninstall |
| `edge.enabled`, `edge.tenantId`, `edge.rulesOnly` | true, "", false | the Go edge asks the core within `edge.coreTimeoutMs`; `edge.tenantId` is required once any API key belongs to a bank |
| `migrations.enabled` | true | `alembic upgrade head` as a pre-install/pre-upgrade hook |
| `ingress.enabled` | false | routes to the gateway |
| `networkPolicy.enabled` | true | the core accepts the gateway, worker, edge and Prometheus; NATS accepts the core, worker, edge and Prometheus (exporter) |
| `nats.enabled` | true | JetStream with the consumer-lag exporter |
| `nats.users` | core, worker, edge | NATS user of each service |

Requires Kubernetes 1.25+.
