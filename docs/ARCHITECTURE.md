# SentinelNG Architecture

Detailed system architecture for the SentinelNG fraud detection platform.

---

## Executive Summary for Investors & Board Members

### What This System Does

SentinelNG is the "security guard" that watches every bank transaction in real-time. Here's the simple version:

```
Customer makes payment → Our system analyzes it in <100ms → 
If suspicious: Block or flag it → If clean: Let it through
```

### Technology Stack (Plain English)

| Layer | Technology | What It Does |
|-------|------------|--------------|
| Frontend | Vite + Vanilla JS | Admin dashboard for analysts |
| API Gateway | Python FastAPI | The "front door" that handles all requests |
| High-Speed Processing | Go Language | A fast edge in front of the core, with rules of its own if the core doesn't answer |
| Message Queue | NATS + Kafka | Organizes transaction traffic |
| Database | PostgreSQL | Stores transaction history securely |
| Cache | Redis | Super-fast memory for instant checks |
| Machine Learning | Python | Smart detection using AI models |

### Why This Architecture Matters

1. **Speed** - Uses Go (the same language Google uses) for ultra-fast transaction processing
2. **Scalability** - Built on Kubernetes, can grow from 1 to 1000 banks seamlessly
3. **Reliability** - Has backup systems (chaos engineering) that automatically recover from failures
4. **Security** - Multi-layer encryption and authentication at every entry point

---

## System Overview

SentinelNG is a polyglot microservices architecture designed for high-throughput fraud detection with multi-bank federation capabilities.

### Technology Stack

| Layer | Technology |
|-------|------------|
| Frontend | Vite + Vanilla JS |
| API Gateway | Python FastAPI |
| High-Throughput Ingestion | Go (Fiber) |
| Message Broker | NATS + Kafka |
| Database | PostgreSQL |
| Cache | Redis |
| ML | Python (Scikit-learn, TensorFlow) |
| Container | Docker + Kubernetes |

---

## Component Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                            CLIENTS                                          │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐       │
│  │ Mobile App  │  │  Web App    │  │ Core Banking│  │ Partner Bank│       │
│  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘       │
└─────────┼────────────────┼────────────────┼────────────────┼───────────────┘
          │                │                │                │
          └────────────────┴────────────────┴────────────────┘
                                   │
                                   ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                          EDGE LAYER                                         │
│  ┌─────────────────────────────────────────────────────────────────────┐    │
│  │                     Load Balancer / Ingress                          │    │
│  └─────────────────────────────────────────────────────────────────────┘    │
│                                   │                                         │
│                    ┌──────────────┴──────────────┐                         │
│                    ▼                             ▼                         │
│         ┌────────────────────┐      ┌────────────────────┐                │
│         │  Go Ingestion API  │      │  Python Core API   │                │
│         │   (Fiber/Gin)      │      │    (FastAPI)      │                │
│         │   Port: 8081       │      │    Port: 8000     │                │
│         └─────────┬──────────┘      └─────────┬──────────┘                │
│                   │                            │                           │
└───────────────────┼────────────────────────────┼───────────────────────────┘
                    │                            │
                    └──────────────┬─────────────┘
                                   │
                                   ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                         SERVICE LAYER                                       │
│                                                                             │
│  ┌─────────────┐    ┌─────────────┐    ┌─────────────┐    ┌──────────┐  │
│  │   Scorer    │    │  Investigator│    │    Admin    │    │  Claims  │  │
│  │  (Rules)    │    │    (LLM)     │    │   Service  │    │ Service  │  │
│  └─────────────┘    └─────────────┘    └─────────────┘    └──────────┘  │
│                                                                             │
│  ┌─────────────┐    ┌─────────────┐    ┌─────────────┐                   │
│  │   Tenant    │    │  Federation  │    │     KYC     │                   │
│  │  Service    │    │   Service    │    │  Screening  │                   │
│  └─────────────┘    └─────────────┘    └─────────────┘                   │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
                                   │
                                   ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                      MESSAGE / EVENT LAYER                                  │
│                                                                             │
│    ┌──────────────────────────────────────────────────────────────────┐    │
│    │                         NATS / Kafka                             │    │
│    │                                                                   │    │
│    │  federation.alerts.*    │  sentinel.risk.*    │  sentinel.*      │    │
│    └──────────────────────────────────────────────────────────────────┘    │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
                                   │
                                   ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                        DATA LAYER                                           │
│                                                                             │
│  ┌─────────────────┐  ┌─────────────────┐  ┌─────────────────┐             │
│  │   PostgreSQL    │  │     Redis       │  │   Federation    │             │
│  │   (Primary)     │  │    (Cache)      │  │      DB         │             │
│  │                 │  │                 │  │   (Shared)      │             │
│  └─────────────────┘  └─────────────────┘  └─────────────────┘             │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## Core Components

### 1. Go Ingestion Service

**Purpose:** High-throughput transaction intake

**Technology:** Go + Fiber + GORM

**Features:**
- Sub-100ms response time
- Device fingerprinting
- Account behavioral profiling
- NATS event publishing
- PostgreSQL persistence

**Key Files:**
- `sentinel-ng-go/main.go` - Entry point
- `sentinel-ng-go/handlers.go` - HTTP handlers
- `sentinel-ng-go/database.go` - GORM integration
- `sentinel-ng-go/broker.go` - NATS client

### 2. Python Core API

**Purpose:** Investigation, admin, claims, federation

**Technology:** Python + FastAPI + SQLModel

**Features:**
- LLM-powered investigations (Gemini)
- Case management
- Claims workflow
- Inter-bank federation
- Regulatory reporting (CBN-F-102)

**Key Files:**
- `sentinel-ng-core/app/main.py` - FastAPI app
- `sentinel-ng-core/app/scorers.py` - Risk rules
- `sentinel-ng-core/app/investigator.py` - LLM integration
- `sentinel-ng-core/app/security.py` - Insider threat & Auth (includes cross-branch & off-hours checks)
- `sentinel-ng-core/app/admin.py` - Case management
- `sentinel-ng-core/app/claims.py` - Claims workflow

### 3. Async Worker

**Purpose:** Background processing

**Technology:** Python + NATS

**Features:**
- Risk alert processing
- Async investigation generation
- Report persistence

**Key Files:**
- `sentinel-ng-core/app/worker.py` - Worker entry point

---

## Data Models

### Core Entities

```
Transaction
├── transaction_id (PK)
├── sender_id
├── receiver_id
├── amount
├── currency
├── channel
├── location
├── branch_id
├── branch_city
├── timestamp
└── [device fingerprints]

AccountProfile
├── account_id (PK)
├── status
├── home_branch
└── [activity stats]

RiskAssessment
├── id (PK)
├── transaction_id (FK)
├── risk_score
├── risk_level
├── recommended_action
├── flags
└── analysis

InvestigationReport
├── id (PK)
├── transaction_id (FK)
├── narrative (LLM-generated)
├── liability_assignment
└── status

FraudClaim
├── id (PK)
├── transaction_id
├── claimant_account_id
├── claim_type
├── status
└── [resolution fields]

Bank (Multi-tenant)
├── id (PK)
├── bank_code
├── bank_name
├── status
└── [federation config]

InterBankAlert
├── id (PK)
├── alert_type
├── severity
├── account_id
├── originating_bank_id
└── target_banks
```

---

## Event Flow

### Transaction Scoring Flow

```
1. Client sends transaction to Go API
         │
         ▼
2. Go API validates & persists transaction
         │
         ▼
3. Calculate static risk score (rules)
         │
         ▼
4. Update account behavioral profile
         │
         ▼
5. Publish risk event to NATS
         │
         ▼
6. If high risk, trigger async investigation
         │
         ▼
7. Return risk assessment to client
```

### Inter-Bank Alert Flow

```
1. Bank A detects fraud (high risk score)
         │
         ▼
2. Bank A calls /v1/tenant/alerts/share
         │
         ▼
3. Federation service creates InterBankAlert
         │
         ▼
4. Publish to NATS (federation.alerts.broadcast)
         │
         ▼
5. All federation banks receive alert
         │
         ▼
6. Banks update their watchlists
```

---

## Security Architecture

### Authentication Flow

```
Request ──▶ API Key Validation ──▶ Tenant Lookup ──▶ Authorization ──▶ Handler
            │                         │                    │
            ▼                         ▼                    ▼
      Hash & match           Get bank_id from        Check endpoint
      API key                key record              permissions
```

### Tenant Isolation

- **Database**: Each bank has isolated records (bank_id foreign key)
- **API Keys**: Unique per bank, hashed in database
- **NATS Topics**: Bank-specific subjects (`federation.alerts.{bank_code}`)

---

## Scalability

### Horizontal Scaling

| Component | Scaling Strategy |
|-----------|-----------------|
| Go API | HPA (CPU 70%, 2-20 replicas) |
| Python API | HPA (CPU 70%, 2-10 replicas) |
| Worker | HPA (queue depth, 1-5 replicas) |
| NATS | Cluster (3+ nodes) |
| PostgreSQL | Read replicas |
| Redis | Cluster mode |

### Performance targets (design goals, not measurements)

| Metric | Target |
|--------|--------|
| P99 Latency | <100ms |
| Throughput | Set per bank from a load test on its hardware; measured figures are in [PERFORMANCE.md](PERFORMANCE.md) |
| Availability | 99.9% |
| Data Retention | 7 years |

---

## Federation Architecture

### Multi-Bank Setup

```
┌─────────────────────────────────────────────────────────────────┐
│                    Federation Network                            │
│                                                                  │
│   ┌─────────┐    ┌─────────┐    ┌─────────┐    ┌─────────┐    │
│   │  Zenith │◀──▶│  GTB    │◀──▶│ Access  │◀──▶│  Stanbic│    │
│   │  Bank   │    │  Bank   │    │  Bank   │    │  Bank   │    │
│   └────┬────┘    └────┬────┘    └────┬────┘    └────┬────┘    │
│        │              │              │              │           │
│        └──────────────┴──────────────┴──────────────┘           │
│                              │                                    │
│                              ▼                                    │
│                    ┌─────────────────┐                          │
│                    │  Shared NATS    │                          │
│                    │    Cluster      │                          │
│                    └─────────────────┘                          │
│                              │                                    │
│                              ▼                                    │
│                    ┌─────────────────┐                          │
│                    │  Federation DB  │                          │
│                    │  (Shared)       │                          │
│                    └─────────────────┘                          │
└─────────────────────────────────────────────────────────────────┘
```

### Sharing Levels

| Level | Description |
|-------|-------------|
| `none` | No sharing |
| `peers` | Share with connected banks only |
| `all` | Share with entire federation |

---

## Observability

### Metrics

- **Prometheus**: Time-series metrics
- **Grafana**: Dashboards
- **Logrus**: Structured logging
- **OpenTelemetry**: Distributed tracing

### Key Metrics

```prometheus
# Request rate
rate(http_requests_total[5m])

# Error rate
rate(http_requests_total{status=~"5.."}[5m])

# Latency
histogram_quantile(0.99, http_request_duration_seconds_bucket)

# Risk distribution
risk_score_distribution{risk_level="CRITICAL"}
```
