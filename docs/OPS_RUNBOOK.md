# SentinelNG Operations Runbook

> **Document Version:** 2.0.0  
> **Last Updated:** 2026-03-06

This runbook provides operational guidance for the SentinelNG fraud detection platform.

---

## Table of Contents

1. [Incident Response](#incident-response)
2. [Common Issues](#common-issues)
3. [Degraded Mode](#degraded-mode)
4. [Maintenance Tasks](#maintenance-tasks)
5. [Scaling Procedures](#scaling-procedures)
6. [Backup & Recovery](#backup--recovery)
7. [Security Procedures](#security-procedures)
8. [Monitoring](#monitoring)

---

## Incident Response

### Critical Incidents (SEV1)

**Definition:** Complete system outage or security breach

**Response Time:** 15 minutes

**Actions:**
1. Acknowledge alert via PagerDuty
2. Check system status: `kubectl get pods -n sentinel`
3. Review recent deployments: `kubectl rollout history deployment/sentinel-ng`
4. Check logs: `kubectl logs -l app=sentinel-ng -n sentinel --tail=100`
5. If needed, rollback: `kubectl rollout undo deployment/sentinel-ng`

**Escalation Path:**
- Level 1: On-call Engineer
- Level 2: Engineering Manager
- Level 3: CTO

### High Priority (SEV2)

**Definition:** Partial system degradation affecting fraud detection

**Response Time:** 30 minutes

**Actions:**
1. Identify affected component
2. Check component health: `curl http://sentinel-api/v1/health`
3. Review component logs
4. Apply fix or rollback as needed

### Medium Priority (SEV3)

**Definition:** Minor issues, non-critical features affected

**Response Time:** 4 hours

---

## Common Issues

### Issue: High CPU Usage on API Pods

**Symptoms:** Slow response times, increased latency

**Diagnosis:**
```bash
# Check pod CPU
kubectl top pods -n sentinel

# Check for runaway queries
kubectl exec -it <pod> -- psql -c "SELECT * FROM pg_stat_activity"
```

**Resolution:**
1. Scale up replicas: `kubectl scale deployment sentinel-ng --replicas=6`
2. Identify long-running queries
3. Restart affected pods if needed

### Issue: Database Connection Pool Exhausted

**Symptoms:** "Too many connections" errors

**Diagnosis:**
```bash
# Check current connections
kubectl exec -it <pod> -- psql -c "SELECT count(*) FROM pg_stat_activity"
```

**Resolution:**
1. Increase pool size in config
2. Check for connection leaks in code
3. Restart application pods

### Issue: Redis Cache Miss Rate High

**Symptoms:** Slow transaction processing

**Diagnosis:**
```bash
# Check Redis info
redis-cli info stats | grep keyspace
```

**Resolution:**
1. Verify Redis pod health
2. Check network connectivity
3. Review cache TTL settings

### Issue: NATS Message Queue Backlog

**Symptoms:** Transactions queued but not processed

**Diagnosis:**
```bash
# Check NATS consumer lag
nats consumer info <subject>
```

**Resolution:**
1. Scale up worker pods
2. Check worker pod logs for errors
3. Restart stuck workers

---

## Degraded Mode

`GET /v1/admin/degraded` shows which dependencies are down (probed every 5 s, or in a drill) and the policy in force.

| Dependency down | What happens | What to do |
|---|---|---|
| Redis | Scoring continues on in-process counters; payments at or above the review amount (a tenth of the jurisdiction's large-transaction threshold, `DEGRADED_REVIEW_AMOUNT`) go to review with `DEGRADED_SHARED_STATE`. The core reconnects in the background. | Restore Redis; review the held payments; expect a larger queue meanwhile |
| NATS | Decisions unchanged; alerts and webhook events wait in the outbox (`outbox_backlog` on `/v1/ready`) | Restore NATS; the backlog drains by itself |
| Core (seen from the Go edge) | The edge decides with its rules within its 150 ms budget, stops calling the core for 30 s after 5 failures, and queues each payment (`rescore_backlog` on the edge's `/ready`); the core scores them when it is back and marks them `DECIDED_AT_EDGE_FIRST` | Restore the core; watch `rescore_backlog` fall to zero; review re-scored payments that would have been held, since the money has already moved |
| Database | The core answers 503 | Restore the database; the edge has decided and queued meanwhile |

**Drills.** Rehearse the policy and the alerting without an outage. Platform administrators only; in production
they also need `ALLOW_DEGRADED_DRILLS=true`.

```bash
curl -X POST "$CORE/v1/admin/degraded/drills" -H "X-Sentinel-Key: $PLATFORM_ADMIN_KEY" \
     -H "Content-Type: application/json" -d '{"dependency": "redis", "minutes": 10}'
curl -X DELETE "$CORE/v1/admin/degraded/drills" -H "X-Sentinel-Key: $PLATFORM_ADMIN_KEY"
```

Decisions made during a drill carry `DEGRADED_SHARED_STATE` with `DEGRADED_DRILL`.

---

## Maintenance Tasks

### Daily Tasks

| Task | Frequency | Command/Action |
|------|-----------|-----------------|
| Health Check | Daily | Review Grafana dashboard |
| Log Review | Daily | Check for errors in last 24h |
| Backup Verification | Daily | Confirm backup completion |
| Alert Review | Daily | Acknowledge/resolve alerts |

### Weekly Tasks

| Task | Frequency | Command/Action |
|------|-----------|-----------------|
| Database Vacuum | Weekly | `VACUUM ANALYZE;` |
| Log Rotation | Weekly | Confirm old logs archived |
| Security Patch Review | Weekly | Review available updates |
| Capacity Planning | Weekly | Review metrics trends |

### Monthly Tasks

| Task | Frequency | Command/Action |
|------|-----------|-----------------|
| Security Audit | Monthly | Review access logs |
| Performance Tuning | Monthly | Optimize queries |
| Disaster Recovery Test | Monthly | Run DR drill |
| Dependency Updates | Monthly | Update dependencies |

---

## Scaling Procedures

### Scale API Pods

```bash
# Manual scale
kubectl scale deployment sentinel-api --replicas=5 -n sentinel

# Or use HPA
kubectl autoscale deployment sentinel-api --min=3 --max=10 --cpu-percent=70 -n sentinel
```

### Scale Worker Pods

```bash
# Scale fraud workers
kubectl scale deployment sentinel-worker --replicas=10 -n sentinel
```

### Scale Database

```bash
# For PostgreSQL with patroni
kubectl patch postgresql sentinel-db -n sentinel -p '{"spec":{"replicas":3}}'
```

---

## Backup & Recovery

### Automated Backups

- **Database:** Daily at 02:00 UTC (retained 30 days)
- **Redis:** Every 5 minutes (RDB snapshots)
- **Configuration:** GitOps repository

### Manual Backup

```bash
# Backup PostgreSQL
kubectl exec -it postgresql-0 -n sentinel -- pg_dump -U postgres sentinel > backup.sql

# Backup Redis
kubectl exec -it redis-0 -n sentinel -- redis-cli SAVE
```

### Restore Procedure

```bash
# Restore PostgreSQL
kubectl exec -i postgresql-0 -n sentinel -- psql -U postgres sentinel < backup.sql

# Verify
kubectl exec -it postgresql-0 -n sentinel -- psql -U postgres -c "SELECT count(*) FROM transactions"
```

---

## Security Procedures

### API Key Rotation

```bash
# Generate new key
kubectl exec -it <pod> -n sentinel -- python -c "from app.security import generate_key; print(generate_key())"

# Update in secrets manager
kubectl create secret generic sentinel-secrets --from-literal=api-key=<new-key> --dry-run=client -o yaml | kubectl apply -f -
```

### Block Malicious IP

```bash
# Add to blacklist
kubectl exec -it redis-0 -n sentinel -- redis-cli SADD blocked_ips "1.2.3.4"

# Verify
kubectl exec -it redis-0 -n sentinel -- redis-cli SMEMBERS blocked_ips
```

---

## Monitoring

### Key Metrics

| Metric | Alert Threshold | Dashboard |
|--------|-----------------|-----------|
| API Latency p99 | > 500ms | Grafana > API |
| Fraud Detection Rate | < 95% | Grafana > Fraud |
| Database Connections | > 80% | Grafana > Database |
| Queue Backlog | > 1000 | Grafana > Workers |
| Error Rate | > 1% | Grafana > Errors |

### Dashboards

- **Main Dashboard:** `/api/v1/grafana/dashboards/main`
- **Fraud Metrics:** `/api/v1/grafana/dashboards/fraud`
- **System Health:** `/api/v1/grafana/dashboards/health`

### Log Locations

| Component | Location |
|-----------|----------|
| API Logs | `logs/sentinel-api/` |
| Worker Logs | `logs/sentinel-worker/` |
| Access Logs | `logs/nginx/access.log` |
| Audit Logs | `logs/audit/` |

---

## Emergency Contacts

| Role | Name | Phone | Email |
|------|------|-------|-------|
| On-Call Engineer | - | +234-XXX-XXXX | oncall@sentinel.ng |
| Engineering Manager | - | +234-XXX-XXXX | eng-manager@sentinel.ng |
| Security Lead | - | +234-XXX-XXXX | security@sentinel.ng |
| CTO | - | +234-XXX-XXXX | cto@sentinel.ng |

---

## Useful Commands

```bash
# Check all pod status
kubectl get pods -n sentinel -o wide

# View pod logs
kubectl logs -f deployment/sentinel-api -n sentinel

# Execute into pod
kubectl exec -it <pod-name> -n sentinel -- /bin/bash

# Check resource usage
kubectl top pods -n sentinel

# Port forward to local
kubectl port-forward svc/sentinel-api 8000:8000 -n sentinel

# View events
kubectl get events -n sentinel --sort-by='.lastTimestamp'
```

---

*For issues not covered in this runbook, contact the on-call engineer.*
