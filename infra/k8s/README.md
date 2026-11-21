# Kubernetes Deployment

The manifests intentionally do not include deployable `Secret` objects. Create `sentinel-secrets`, `nats-tls`, and `redis-tls` through an external secrets manager or with real values before applying workloads. The TLS Secrets must contain `tls.crt`, `tls.key`, and `ca.crt` and the certificates must cover the Kubernetes service DNS names.

Required keys:

- `sentinel-api-key`
- `jwt-secret` (at least 32 characters)
- `gemini-api-key` when `SENTINEL_LLM_PROVIDER=google`
- `database-url` (PostgreSQL URL with `sslmode=verify-full`)
- `redis-url` (Redis URL using `rediss://`)
- `redis-password`
- `postgres-user`
- `postgres-password`
- `postgres-db`

Example command using operator-supplied values:

```bash
kubectl create secret generic sentinel-secrets \
  --from-literal=sentinel-api-key="$SENTINEL_API_KEY" \
  --from-literal=jwt-secret="$JWT_SECRET" \
  --from-literal=gemini-api-key="$GEMINI_API_KEY" \
  --from-literal=database-url="$DATABASE_URL" \
  --from-literal=redis-url="$REDIS_URL" \
  --from-literal=redis-password="$REDIS_PASSWORD" \
  --from-literal=postgres-user="$POSTGRES_USER" \
  --from-literal=postgres-password="$POSTGRES_PASSWORD" \
  --from-literal=postgres-db="$POSTGRES_DB"
```

Build and publish immutable images before replacing the image tags in the manifests. Validate with `kubectl apply --dry-run=server` against the target cluster and run the staging acceptance tests before production.
