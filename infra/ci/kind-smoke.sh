#!/usr/bin/env bash
# Deploy the Kubernetes manifests on a throwaway kind cluster and prove they work end to end.
#
#   1. migrations run as the migrate Job, then the backend, worker and Go edge become ready
#   2. a payment scored by the core, and one scored through the Go edge, which asks the core
#   3. NATS JetStream durability: alerts published while the worker is down survive a NATS restart
#      and are delivered when the worker comes back
#   4. degraded mode: with Redis down, a larger payment is held for review (DEGRADED_SHARED_STATE)
#   5. the edge's fallback: with the core down the edge decides and queues the payment; the queue
#      drains once the core is back
#   6. metrics the alert rules watch are exported (core, edge, NATS exporter); the network policy lets
#      the edge reach the core and (where the CNI enforces policies) keeps other pods out
#   7. NATS refuses pods outside its network policy, clients without credentials and wrong passwords,
#      and admits the worker's user (the core and the edge prove theirs by becoming ready)
#
# It runs in production mode (ENV=production, every start-up check on): PostgreSQL serves TLS, the API,
# worker and edge reach it through PgBouncer with sslmode=verify-full, migrations connect directly with
# verify-full, NATS and Redis use TLS, all with a CA made here; a populated KYC watchlist.
# What differs from production, and why:
#   - The attachments volume is ReadWriteOnce: kind's local storage can't provide ReadWriteMany.
#   - One replica of each workload, and CPU requests lowered to 50m (limits unchanged), to fit a 4-CPU runner.
# Requires: docker, kind, kubectl, openssl, python3. Images must already be built (see ci.yml).
set -euo pipefail

VERSION="$(python3 -c "import re;print(re.search(r'APP_VERSION = \"([^\"]+)\"', open('sentinel-ng-core/app/config.py').read()).group(1))")"
K8S=infra/k8s
WORK="$(mktemp -d)"
KEY="ci-master-key-$(openssl rand -hex 16)"
EDGE_KEY="ci-edge-key-$(openssl rand -hex 16)"

log() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

dump() {
  log "diagnostics"
  kubectl get pods -o wide || true
  kubectl get events --sort-by=.lastTimestamp | tail -40 || true
  for app in sentinel-backend sentinel-worker sentinel-go; do
    echo "--- logs: $app"; kubectl logs -l app=$app --tail=80 --all-containers || true
  done
  echo "--- previous container: sentinel-go"; kubectl logs deployment/sentinel-go --previous --tail=40 || true
  kubectl logs job/sentinel-migrate --tail=80 || true
  kubectl logs job/sentinel-edge-migrate --tail=80 || true
  kubectl logs nats-0 --tail=40 --all-containers || true
  kubectl logs postgres-0 -c postgres --tail=40 || true
  kubectl logs -l app=pgbouncer --tail=40 || true
}
trap 'dump' ERR

log "cluster"
kind create cluster --name sentinel --wait 180s
for image in backend worker go-ingestion; do
  kind load docker-image --name sentinel "sentinel-registry.local/$image:$VERSION"
done
kind load docker-image --name sentinel sentinel-registry.local/pgbouncer:1.22

log "TLS: a private CA for PostgreSQL, PgBouncer, NATS and Redis"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=sentinel-ci-ca" \
  -keyout "$WORK/ca.key" -out "$WORK/ca.crt" 2>/dev/null
cert() {   # name, service
  local san="DNS:$2,DNS:$2.default,DNS:$2.default.svc,DNS:$2.default.svc.cluster.local,DNS:localhost"
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$2" -keyout "$WORK/$1.key" -out "$WORK/$1.csr" 2>/dev/null
  openssl x509 -req -in "$WORK/$1.csr" -CA "$WORK/ca.crt" -CAkey "$WORK/ca.key" -CAcreateserial -days 2 \
    -extfile <(printf "subjectAltName=%s\nextendedKeyUsage=serverAuth" "$san") -out "$WORK/$1.crt" 2>/dev/null
  kubectl create secret generic "$1-tls" --from-file=tls.crt="$WORK/$1.crt" --from-file=tls.key="$WORK/$1.key" \
    --from-file=ca.crt="$WORK/ca.crt"
}
cert nats nats-service
cert redis redis-service
cert postgres postgres-service
cert pgbouncer pgbouncer
kubectl create secret generic sentinel-database-ca --from-file=ca.crt="$WORK/ca.crt"

log "secrets and configuration"
PGPASS="$(openssl rand -hex 16)"
REDISPASS="$(openssl rand -hex 16)"
# Passwords NATS would misread unquoted (a number followed by letters): start.sh must quote them
NATS_WORKER_PASS="6$(openssl rand -hex 24)"
TLSQ="sslmode=verify-full&sslrootcert=/etc/sentinel/tls/database-ca.crt"
DB_URL="postgresql://sentinel:$PGPASS@pgbouncer:6432/sentinel?$TLSQ"
DIRECT_URL="postgresql://sentinel:$PGPASS@postgres-service:5432/sentinel?$TLSQ"
kubectl create secret generic sentinel-secrets \
  --from-literal=postgres-user=sentinel --from-literal=postgres-password="$PGPASS" --from-literal=postgres-db=sentinel \
  --from-literal=database-url="$DB_URL" --from-literal=database-direct-url="$DIRECT_URL" \
  --from-literal=redis-password="$REDISPASS" --from-literal=redis-url="rediss://:$REDISPASS@redis-service:6379/0" \
  --from-literal=sentinel-api-key="$KEY" --from-literal=core-api-key="$KEY" --from-literal=edge-api-keys="$EDGE_KEY" \
  --from-literal=onboarding-hash-key="$(openssl rand -hex 32)" --from-literal=entity-link-pepper="$(openssl rand -hex 32)" \
  --from-literal=model-signing-key="$(openssl rand -hex 32)" --from-literal=gemini-api-key=unused \
  --from-literal=nats-core-password="2026-$(openssl rand -hex 24)" --from-literal=nats-worker-password="$NATS_WORKER_PASS" \
  --from-literal=nats-edge-password="9e$(openssl rand -hex 24)"
echo '{"pep": [], "sanctions": ["CI-SANCTIONED-1"], "known_fraud": []}' > "$WORK/watchlist.json"
kubectl create configmap sentinel-kyc-watchlist --from-file=watchlist.json="$WORK/watchlist.json"

kubectl apply -f "$K8S/configmap.yaml"
[ "$(kubectl get configmap sentinel-config -o jsonpath='{.data.ENV}')" = "production" ] || fail "configmap ENV is not production"
kubectl apply -f "$K8S/networkpolicy.yaml"

# The manifests request CPU for production nodes; a 4-CPU runner can't schedule them all (limits stay as shipped).
fit() { kubectl set resources "$@" --requests=cpu=50m > /dev/null; }

log "data services"
kubectl apply -f "$K8S/postgres.yaml" -f "$K8S/redis.yaml" -f "$K8S/nats.yaml"
fit statefulset/postgres -c postgres
fit statefulset/redis
fit statefulset/nats -c nats
kubectl rollout status statefulset/postgres --timeout=240s
kubectl rollout status statefulset/redis --timeout=240s
kubectl rollout status statefulset/nats --timeout=240s

log "PgBouncer (verify-full to PostgreSQL; SCRAM secret copied from pg_authid)"
SCRAM="$(kubectl exec postgres-0 -c postgres -- psql -U sentinel -d sentinel -Atc \
  "select rolpassword from pg_authid where rolname = 'sentinel'")"
case "$SCRAM" in SCRAM-SHA-256*) ;; *) fail "no SCRAM secret for sentinel";; esac
printf '"sentinel" "%s"\n' "$SCRAM" > "$WORK/userlist.txt"
kubectl create secret generic pgbouncer-auth --from-file=userlist.txt="$WORK/userlist.txt"
kubectl apply -f "$K8S/pgbouncer.yaml"
kubectl scale deployment pgbouncer --replicas=1
fit deployment/pgbouncer
kubectl rollout status deployment pgbouncer --timeout=180s

log "migrations (the migrate Job)"
kubectl apply -f "$K8S/migrate-job.yaml"
kubectl wait --for=condition=complete job/sentinel-migrate --timeout=300s
kubectl apply -f "$K8S/edge-migrate-job.yaml"
kubectl wait --for=condition=complete job/sentinel-edge-migrate --timeout=300s

log "workloads"
sed 's/ReadWriteMany/ReadWriteOnce/' "$K8S/backend.yaml" | kubectl apply -f -
kubectl apply -f "$K8S/worker.yaml" -f "$K8S/go-service.yaml"
for d in sentinel-backend sentinel-worker sentinel-go; do kubectl scale deployment "$d" --replicas=1; fit "deployment/$d"; done
for d in sentinel-backend sentinel-worker sentinel-go; do kubectl rollout status deployment "$d" --timeout=300s; done

log "toolbox pods"
# The toolbox calls the core as the gateway does (the network policy admits the gateway); the intruder is
# any other pod.
kubectl run toolbox --image=curlimages/curl:8.11.1 --restart=Never --labels=app=sentinel-gateway --command -- sleep 7200
kubectl run intruder --image=curlimages/curl:8.11.1 --restart=Never --command -- sleep 7200
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata: {name: natsbox}
spec:
  containers:
  - name: natsbox
    image: natsio/nats-box:0.14.5
    command: ["sleep", "7200"]
    volumeMounts: [{name: tls, mountPath: /tls, readOnly: true}]
  volumes: [{name: tls, secret: {secretName: nats-tls}}]
EOF
# Prometheus's namespace: the network policy lets it scrape the NATS exporter.
kubectl create namespace monitoring
kubectl run scraper -n monitoring --image=curlimages/curl:8.11.1 --restart=Never --command -- sleep 7200
kubectl wait --for=condition=Ready pod/toolbox pod/natsbox pod/intruder --timeout=180s
kubectl wait -n monitoring --for=condition=Ready pod/scraper --timeout=180s

core() {   # method path [json]
  kubectl exec toolbox -- curl -sS -X "$1" "http://backend-service:8000$2" -H "X-Sentinel-Key: $KEY" \
    -H "Content-Type: application/json" ${3:+-d "$3"}
}
edge() {
  kubectl exec toolbox -- curl -sS -X POST "http://sentinel-go:8081/v1/score" -H "X-Sentinel-Key: $EDGE_KEY" \
    -H "Content-Type: application/json" -d "$1"
}
payment() {   # id sender amount
  printf '{"transaction_id": "%s", "sender_id": "%s", "receiver_id": "CI-PAYEE-%s", "amount": %s, "currency": "NGN", "channel": "WEB", "timestamp": "%s"}' \
    "$1" "$2" "$1" "$3" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
}
field() { python3 -c "import json,sys; d=json.load(sys.stdin); print(d$1)"; }
pending() {   # from NATS's monitoring port inside its pod (clients need a NATS user and the policy's labels)
  kubectl exec nats-0 -c nats -- wget -qO- 'http://127.0.0.1:8222/jsz?accounts=true&streams=true&consumers=true' \
    | python3 -c "
import json, sys
found = [c for a in json.load(sys.stdin).get('account_details', []) for st in a.get('stream_detail', [])
         if st.get('name') == 'SENTINEL' for c in st.get('consumer_detail', []) if c.get('name') == 'sentinel-worker-alerts']
print(found[0]['num_pending'] + found[0]['num_ack_pending'] if found else 0)"
}

log "1. scoring through the core and through the edge"
out="$(core POST /v1/score "$(payment CI-1 CI-S1 25000)")"; echo "$out" | head -c 400; echo
[ "$(echo "$out" | field "['transaction_id']")" = "CI-1" ] || fail "core did not score CI-1"
out="$(edge "$(payment CI-2 CI-S2 25000)")"; echo "$out" | head -c 400; echo
[ "$(echo "$out" | field "['scored_by']")" = "sentinel-ng-core" ] || fail "the edge did not get the core's decision"

log "2. JetStream durability across a worker outage and a NATS restart"
kubectl scale deployment sentinel-worker --replicas=0
kubectl wait --for=delete pod -l app=sentinel-worker --timeout=120s || true
before="$(pending)"
for i in 1 2 3; do core POST /v1/score "$(payment CI-ALERT-$i CI-S3 1500000)" > /dev/null; done
sleep 5
queued="$(pending)"; echo "pending before=$before after=$queued"
[ "$queued" -ge $((before + 3)) ] || fail "alerts were not queued in JetStream while the worker was down"
kubectl delete pod nats-0
kubectl rollout status statefulset/nats --timeout=180s
kubectl wait --for=condition=Ready pod/nats-0 --timeout=180s
after_restart="$(pending)"; echo "pending after NATS restart=$after_restart"
[ "$after_restart" -ge 3 ] || fail "queued alerts were lost when NATS restarted"
kubectl scale deployment sentinel-worker --replicas=1
kubectl rollout status deployment sentinel-worker --timeout=180s
for _ in $(seq 1 30); do [ "$(pending)" = "0" ] && break; sleep 4; done
[ "$(pending)" = "0" ] || fail "the worker did not consume the queued alerts"

log "3. degraded mode: Redis down"
kubectl scale statefulset redis --replicas=0
kubectl wait --for=delete pod/redis-0 --timeout=120s || true
sleep 8
out=""
for i in 1 2 3 4 5; do
  out="$(core POST /v1/score "$(payment CI-DEG-$i CI-DEG-S$i 600000)")"
  grep -q DEGRADED_SHARED_STATE <<< "$out" && break
  sleep 6
done
echo "$out" | head -c 600; echo
grep -q DEGRADED_SHARED_STATE <<< "$out" || fail "no degraded-mode hold with Redis down"
core GET /v1/admin/degraded | head -c 400; echo
kubectl scale statefulset redis --replicas=1
kubectl rollout status statefulset/redis --timeout=180s

log "4. the edge decides alone while the core is down, and the core catches up"
kubectl scale deployment sentinel-backend --replicas=0
kubectl wait --for=delete pod -l app=sentinel-backend --timeout=120s || true
out="$(edge "$(payment CI-EDGE-1 CI-S4 25000)")"; echo "$out" | head -c 400; echo
[ "$(echo "$out" | field "['core_rescore']")" = "queued" ] || fail "the edge did not queue the payment for the core"
kubectl scale deployment sentinel-backend --replicas=1
kubectl rollout status deployment sentinel-backend --timeout=300s
for _ in $(seq 1 30); do
  backlog="$(kubectl exec toolbox -- curl -sS http://sentinel-go:8081/ready | field "['rescore_backlog']")"
  [ "$backlog" = "0" ] && break; sleep 4
done
[ "$backlog" = "0" ] || fail "the edge's re-score backlog did not drain"
out="$(core GET "/v1/admin/transactions?q=CI-EDGE-1&limit=5")"
grep -q DECIDED_AT_EDGE_FIRST <<< "$out" || fail "the core's re-score of CI-EDGE-1 is missing or unmarked"

log "6. metrics for the alert rules, and the network policy"
metrics="$(kubectl exec toolbox -- curl -sS http://backend-service:8000/metrics)"
for m in sentinel_dependency_up sentinel_outbox_backlog sentinel_fatf_lists_age_days sentinel_decisions_total; do
  grep -q "^$m" <<< "$metrics" || fail "core /metrics lacks $m"
done
metrics="$(kubectl exec toolbox -- curl -sS http://sentinel-go:8081/metrics)"
for m in sentinel_edge_rescore_backlog sentinel_edge_outbox_backlog sentinel_edge_core_circuit_open; do
  grep -q "^$m" <<< "$metrics" || fail "edge /metrics lacks $m"
done
# Captured, then searched without a pipe: with pipefail, grep -q closing a pipe early fails the writer
# (curl exit 23, or echo on output larger than the pipe buffer) even on a match.
metrics="$(kubectl exec -n monitoring scraper -- curl -sS http://nats-service.default.svc:7777/metrics)"
grep -q '^jetstream_consumer_num_pending' <<< "$metrics" || {
  echo "$metrics" | grep -v '^#' | head -20; fail "the NATS exporter does not report consumer lag"; }
# kind's CNI (kindnetd, kind 0.24+) enforces NetworkPolicy: a pod the policy does not name must be refused.
if kubectl exec intruder -- curl -sS -m 5 -o /dev/null http://backend-service:8000/health 2>/dev/null; then
  fail "an unlabelled pod reached the core: the network policy is not enforced"
fi
echo "network policy enforced: an unlabelled pod cannot reach the core; the edge and gateway can"

log "7. NATS admits only our workloads, and only signed-in clients"
natsping() {   # pod [user password]
  kubectl exec "$1" -- nats -s tls://nats-service:4222 --tlsca /tls/ca.crt --timeout 5s \
    ${2:+--user "$2" --password "$3"} rtt > /dev/null 2>&1
}
# The unlabelled natsbox holds valid worker credentials but is not one of our workloads.
if natsping natsbox worker "$NATS_WORKER_PASS"; then fail "a pod outside the network policy reached NATS"; fi
# A client pod labelled as the worker (created now: earlier steps select the worker's pods by label).
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata: {name: natsclient, labels: {app: sentinel-worker}}
spec:
  containers:
  - name: natsbox
    image: natsio/nats-box:0.14.5
    command: ["sleep", "7200"]
    volumeMounts: [{name: tls, mountPath: /tls, readOnly: true}]
  volumes: [{name: tls, secret: {secretName: nats-tls}}]
EOF
kubectl wait --for=condition=Ready pod/natsclient --timeout=180s
if natsping natsclient; then fail "NATS accepted a client without credentials"; fi
if natsping natsclient worker wrong-password; then fail "NATS accepted a wrong password"; fi
natsping natsclient worker "$NATS_WORKER_PASS" || fail "NATS refused the worker's credentials"
kubectl delete pod natsclient --wait=false
ready="$(kubectl exec toolbox -- curl -sS http://sentinel-go:8081/ready)"; echo "$ready"
[ "$(echo "$ready" | field "['checks']['nats']")" = "True" ] || fail "the edge did not sign in to NATS"
echo "NATS: outsiders and anonymous clients refused; the worker's user signs in"

log "all checks passed"
trap - ERR
