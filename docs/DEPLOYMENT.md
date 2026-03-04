# SentinelNG Deployment Guide

This guide covers deploying SentinelNG to production using Docker Compose and Kubernetes.

---

## Table of Contents

1. [Docker Compose (Development)](#docker-compose-development)
2. [Kubernetes (Production)](#kubernetes-production)
3. [Environment Variables](#environment-variables)
4. [Database Setup](#database-setup)
5. [NATS Configuration](#nats-configuration)
6. [Security Configuration](#security-configuration)

---

## Docker Compose (Development)

### Quick Start

```bash
# Clone and start
git clone https://github.com/psalmprax/sentinel.git
cd sentinel
docker-compose up -d
```

### Services

| Service | Port | Description |
|---------|------|-------------|
| frontend | 5173 | Vite dashboard |
| backend | 8000 | Python FastAPI |
| go-service | 8081 | Go ingestion |
| nats | 4222 | Message broker |
| postgres | 5432 | Database |

### Access

- Frontend: http://localhost:5173
- Admin: http://localhost:5173/admin.html
- API: http://localhost:8000
- API Docs: http://localhost:8000/docs
- NATS: localhost:4222

---

## Kubernetes (Production)

### Prerequisites

- Kubernetes 1.24+
- Helm 3.x
- kubectl configured

### Quick Deploy

```bash
# Deploy namespace and base resources
kubectl apply -f infra/k8s/

# Or use Helm (if available)
helm install sentinel ./helm/sentinel
```

### Components

#### 1. Backend Deployment
```bash
kubectl apply -f infra/k8s/backend.yaml
```

#### 2. Go Service Deployment
```bash
kubectl apply -f infra/k8s/go-service.yaml
```

#### 3. NATS Cluster
```bash
kubectl apply -f infra/k8s/nats.yaml
```

#### 4. PostgreSQL
```bash
kubectl apply -f infra/k8s/postgres.yaml
```

#### 5. Ingress
```bash
kubectl apply -f infra/k8s/ingress.yaml
```

#### 6. HPA (Auto-scaling)
```bash
kubectl apply -f infra/k8s/hpa.yaml
```

---

## Environment Variables

### Backend (.env)

```env
# Database
DATABASE_URL=postgresql://user:pass@host:5432/sentinel

# NATS
NATS_URL=nats://nats-service:4222

# Security
SENTINEL_API_KEY=sk_your_production_key
ENV=production

# CORS
CORS_ALLOWED_ORIGINS=https://yourbank.com,https://admin.yourbank.com

# LLM
GEMINI_API_KEY=your_gemini_key
```

### Go Service (.env)

```env
DATABASE_URL=postgresql://user:pass@host:5432/sentinel
NATS_URL=nats://nats-service:4222
SENTINEL_API_KEY=sk_your_production_key
PORT=8081
BANK_CODE=your_bank_code
```

### Kubernetes (ConfigMap)

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: sentinel-config
data:
  DATABASE_URL: "postgresql://user:pass@postgres:5432/sentinel"
  NATS_URL: "nats://nats-service:4222"
  ENV: "production"
  CORS_ALLOWED_ORIGINS: "https://yourbank.com"
```

---

## Database Setup

### PostgreSQL

```sql
-- Create database
CREATE DATABASE sentinel;

-- Create user
CREATE USER sentinel WITH PASSWORD 'your_password';
GRANT ALL PRIVILEGES ON DATABASE sentinel TO sentinel;
```

### Migrations

```bash
# Run migrations
python -c "from app.database import init_db; init_db()"
```

---

## NATS Configuration

### Topics

| Topic | Purpose |
|-------|---------|
| `federation.alerts.broadcast` | Inter-bank alerts |
| `federation.alerts.{bank_code}` | Bank-specific alerts |
| `federation.query` | Cross-bank queries |
| `sentinel.risk.alert` | Risk events |
| `sentinel.investigation.completed` | Investigation results |

### Cluster Setup

For production, use a NATS cluster:

```yaml
# infra/k8s/nats.yaml
spec:
  replicas: 3
  arguments:
    - --cluster
    - nats://0.0.0.0:6222
```

---

## Security Configuration

### 1. API Keys

Generate secure API keys:

```bash
# Python
python -c "import secrets; print('sk_' + secrets.token_urlsafe(32))"

# Go
openssl rand -base64 32
```

### 2. Secrets (Kubernetes)

```bash
# Create secrets
kubectl create secret generic sentinel-secrets \
  --from-literal=sentinel-api-key='sk_your_key' \
  --from-literal=gemini-api-key='your_gemini_key' \
  --from-literal=postgres-password='your_db_password'
```

### 3. Network Policies

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: sentinel-isolation
spec:
  podSelector:
    matchLabels:
      app: sentinel-backend
  policyTypes:
    - Ingress
    - Egress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: sentinel-frontend
  egress:
    - to:
        - podSelector:
            matchLabels:
              app: postgres
```

---

## Health Checks

### Liveness Probe

```yaml
livenessProbe:
  httpGet:
    path: /health
    port: 8000
  initialDelaySeconds: 30
  periodSeconds: 10
```

### Readiness Probe

```yaml
readinessProbe:
  httpGet:
    path: /ready
    port: 8000
  initialDelaySeconds: 5
  periodSeconds: 5
```

---

## Monitoring

### Prometheus Metrics

Access at: `http://localhost:8000/metrics`

Key metrics:
- `http_requests_total` - Request count
- `http_request_duration_seconds` - Latency
- `risk_score_distribution` - Risk score buckets

### Grafana Dashboard

Import from: `infra/grafana/dashboard.json`

---

## Backup & Recovery

### Database Backup

```bash
# Backup
kubectl exec -it postgres-0 -- pg_dump -U sentinel sentinel > backup.sql

# Restore
kubectl exec -i postgres-0 -- psql -U sentinel sentinel < backup.sql
```

### Automated Backups

```bash
# Schedule daily backups
kubectl apply -f infra/backup_cronjob.yaml
```

---

## Scaling

### Horizontal Pod Autoscaler

```yaml
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: sentinel-backend-hpa
spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: sentinel-backend
  minReplicas: 2
  maxReplicas: 20
  metrics:
    - type: Resource
      resource:
        name: cpu
        target:
          type: Utilization
          averageUtilization: 70
```

---

## Troubleshooting

### Check Logs

```bash
kubectl logs -l app=sentinel-backend
```

### Check Status

```bash
kubectl get pods
kubectl get services
kubectl describe deployment sentinel-backend
```

### Common Issues

| Issue | Solution |
|-------|----------|
| NATS connection failed | Check NATS_URL env var |
| Database connection failed | Verify DATABASE_URL |
| API key invalid | Regenerate key |
| Rate limited | Check slowapi config |
