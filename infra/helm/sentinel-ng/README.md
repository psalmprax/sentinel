# SentinelNG Helm Chart

## Installation

```bash
# Add repository
helm repo add sentinelng https://psalmprax.github.io/sentinelNG

# Install
helm install sentinel-ng sentinelng/sentinel-ng

# Upgrade
helm upgrade sentinel-ng sentinelng/sentinel-ng
```

## Values

| Parameter | Description | Default |
|-----------|-------------|---------|
| `replicaCount` | Number of replicas | 3 |
| `image.repository` | Image repository | sentinel-registry.local |
| `image.pullPolicy` | Image pull policy | IfNotPresent |
| `service.type` | Service type | ClusterIP |
| `service.port` | Service port | 8000 |
| `ingress.enabled` | Enable ingress | true |
| `ingress.hostname` | Ingress hostname | sentinel.example.com |
| `resources.limits.cpu` | CPU limit | 2000m |
| `resources.limits.memory` | Memory limit | 4Gi |
| `resources.requests.cpu` | CPU request | 500m |
| `resources.requests.memory` | Memory request | 1Gi |
| `autoscaling.enabled` | Enable HPA | true |
| `autoscaling.minReplicas` | Min replicas | 2 |
| `autoscaling.maxReplicas` | Max replicas | 10 |
| `autoscaling.targetCPUUtilizationPercentage` | Target CPU | 70 |
| `config.database.url` | Database URL | postgresql://postgres:5432/sentinel |
| `config.redis.url` | Redis URL | redis://redis:6379/0 |
| `config.nats.url` | NATS URL | nats://nats:4222 |

## Components

This chart includes:

- **Backend API** - Python FastAPI service
- **Go Ingestion** - High-throughput transaction ingestion
- **Frontend** - Admin dashboard
- **PostgreSQL** - Primary database
- **Redis** - Caching layer
- **NATS** - Message broker

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    SentinelNG Architecture                   │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  ┌─────────┐    ┌──────────┐    ┌───────────────────┐    │
│  │Ingress  │───▶│ Backend  │───▶│ PostgreSQL        │    │
│  │(nginx) │    │(FastAPI) │    │                   │    │
│  └─────────┘    └────┬─────┘    └───────────────────┘    │
│                     │                                      │
│         ┌──────────┼──────────┐                          │
│         ▼          ▼          ▼                          │
│   ┌─────────┐ ┌───────┐ ┌──────────┐                    │
│   │  Redis  │ │ NATS  │ │Go Service│                    │
│   │(Cache)  │ │(Queue)│ │Ingestion │                    │
│   └─────────┘ └────────┘ └──────────┘                    │
│                                                             │
└─────────────────────────────────────────────────────────────┘
```

## Security

- TLS/SSL enabled by default
- Network policies configured
- Secrets managed via Kubernetes secrets
- Pod security policies applied

## Monitoring

- Prometheus metrics exposed on `/metrics`
- Grafana dashboards available
- Health checks on `/v1/health`
- Readiness checks on `/v1/ready`
