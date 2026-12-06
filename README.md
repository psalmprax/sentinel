# SentinelNG 🛡️

**AI-Powered Real-Time Fraud Detection Platform for African Banking**

[![License](https://img.shields.io/badge/License-Proprietary-blue)](#)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8)](sentinel-ng-go/)
[![Python](https://img.shields.io/badge/Python-3.12-3776AB)](sentinel-ng-core/)
[![Kubernetes](https://img.shields.io/badge/K8s-Ready-326CE5)](infra/k8s/)

---

## Overview

SentinelNG is a dual-stack fraud detection platform built for Nigerian banks and adaptable to any financial institution. It combines **high-throughput Go ingestion** with **Python AI/ML scoring** to detect fraud in real time (measured figures: [docs/PERFORMANCE.md](docs/PERFORMANCE.md)).

### Key Differentiators

| Feature | Description |
|---------|-------------|
| 🏦 **Multi-Bank Federation** | Inter-bank fraud intelligence sharing via NATS/Kafka |
| 🤖 **Models trained on the bank's own outcomes** | Versioned registry, out-of-time evaluation, signed models, shadow replay before promotion |
| 🎯 **APP scams and mules** | Session signals, scam wording, customer warnings, fan-in, new and dormant collecting accounts |
| 🔑 **Risk-based authentication** | Step-up that skips SMS OTP during calls, remote control or after a SIM swap |
| 👤 **Insider risk** | Leads from staff audit events: accounts touched then defrauded, overrides, exports |
| 🧠 **LLM Investigations** | Google Gemini-powered narrative investigation reports |
| 🕸️ **Graph Network Analysis** | Fraud rings, mule chains, smurfing, per bank from stored payments |
| 🌍 **Geo Intelligence** | Impossible travel detection, device territory profiling |
| 🔐 **3D Secure 2.0 + Biometrics** | EMVCo 3DS, Face ID, Fingerprint, Voice, BVN integration |
| 📱 **Session SDK** | Device binding and in-session signals from the bank's web and mobile apps |
| 💳 **Chargeback Management** | Mastercard/Visa/Verve lifecycle with representment |
| 📋 **CBN Compliance** | Automated CBN-F-102 regulatory reporting |

---

## Architecture

```
 Bank channels (mobile, web, USSD, branch, core banking)
        │ POST /v1/score                       │ POST /ingest/score   (optional fast path)
        ▼                                      ▼
┌───────────────────────┐            ┌──────────────────┐
│ Python Core (FastAPI) │            │ Go Edge (Fiber)  │  rules only; alerts (score ≥ 20) go to the
│ full decision, :8000  │            │ :8081            │  core over NATS for investigation
└──────────┬────────────┘            └────────┬─────────┘
           │                                  │
           ▼                                  ▼
     PostgreSQL ◀──── NATS / Kafka ◀──── outbox events
           │
   ML models · cases · consortium · recall · regulatory filings · analyst console
```

**Which entry point.** `POST /v1/score` on the core is the full decision: rules, ML, mule and inbound
checks, consortium intelligence, scam wording, payee checks, customer warnings, holds and recall. The Go
edge is a rules-only fast path for very high volumes (it checks amounts, velocity, freezes, lists and
limits, in under 100 ms). It does not run the mule, consortium, scam-wording or warning checks, and only its
alerts reach the core. Route customer payments to `/v1/score`; use the edge only for channels where that
trade-off is acceptable. The edge has its own keys (`EDGE_API_KEYS`), never the core's master key.

| Component | Technology | Purpose |
|-----------|------------|---------|
| **Edge Ingestion** | Go + Fiber | Optional rules-only fast path (sub-100 ms) |
| **Core API** | Python + FastAPI | AI investigation, admin, federation |
| **ML Engine** | XGBoost, scikit-learn | Fraud classification trained on confirmed outcomes |
| **Message Broker** | NATS + Kafka | Real-time streaming & durable replay |
| **Database** | PostgreSQL | Persistent storage |
| **Frontend** | Vite + Vanilla JS | Analyst dashboard |
| **Container** | Docker + Kubernetes | Production deployment |

---

## Quick Start

### Prerequisites

- Python 3.12+
- Go 1.26+
- PostgreSQL 15+
- NATS Server 2.10+
- Docker & Docker Compose (optional)

### 1. Clone & Setup

```bash
git clone https://github.com/psalmprax/sentinel.git
cd sentinel
```

### 2. Python Core API

```bash
cd sentinel-ng-core
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Configure environment
cp .env.example .env
# Edit .env with your GEMINI_API_KEY, DATABASE_URL, etc.

# Start the API
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

### 3. Go Ingestion Service

```bash
cd sentinel-ng-go
go mod tidy
go run .
# Runs on port 8081
```

### 4. Frontend (public site + analyst console)

```bash
cd sentinel-ng
npm install
npm run dev
# http://localhost:5173           public site
# http://localhost:5173/admin.html analyst console (sign in with SENTINEL_API_KEY or an sk_ key)
```

The dev server proxies `/v1` and `/ws` to the core (`:8000`) and `/ingest` to the Go edge (`:8081`), mirroring the production gateway. Nothing is hard-coded in the bundle.

### 5. Docker Compose (all-in-one)

```bash
cp .env.example .env        # set SENTINEL_API_KEY
docker compose up -d --build
# http://localhost:8010/            public site
# http://localhost:8010/admin.html  analyst console
# http://localhost:8010/docs        API reference
```

### 6. Tests

```bash
cd sentinel-ng-core && pytest -q        # 244 tests on PostgreSQL (DATABASE_URL=postgresql://…), 243 on SQLite
cd sentinel-ng-core && alembic check    # schema matches migrations
cd sentinel-ng-go && go test ./...      # edge risk engine (also runs in the Docker build)
```

---

## API Quickstart

### Score a Transaction

```bash
curl -X POST http://localhost:8010/v1/score \
  -H "Content-Type: application/json" \
  -H "X-Sentinel-Key: your_api_key" \
  -d '{
    "transaction_id": "TXN_001",
    "sender_id": "ACC_001",
    "receiver_id": "ACC_002",
    "amount": 500000,
    "currency": "NGN",
    "channel": "WEB",
    "location": "Lagos",
    "timestamp": "2024-01-15T14:30:00Z"
  }'
```

### ML-Powered Scoring

```bash
curl -X POST "http://localhost:8010/v1/admin/ml/score?amount=500000&channel=WEB&currency=NGN" \
  -H "X-Sentinel-Key: your_api_key"
```

### Train a model on your own outcomes

```bash
# Needs resolved cases and claims (confirmed fraud and legitimate); evaluates on the newest 25%
curl -X POST "http://localhost:8000/v1/admin/models/train" -H "X-Sentinel-Key: your_api_key"
curl "http://localhost:8000/v1/admin/models" -H "X-Sentinel-Key: your_api_key"
```

### Graph Network Analysis

```bash
curl http://localhost:8000/v1/admin/graph/analyze \
  -H "X-Sentinel-Key: your_api_key"
```

### Dashboard Metrics

```bash
# Get fraud summary
curl http://localhost:8000/v1/metrics/summary?hours=24 \
  -H "X-Sentinel-Key: your_api_key"

# Get fraud trends
curl http://localhost:8000/v1/metrics/fraud-trends?days=7 \
  -H "X-Sentinel-Key: your_api_key"
```

### Case Management

```bash
# Create case
curl -X POST http://localhost:8000/v1/cases \
  -H "X-Sentinel-Key: your_api_key" \
  -H "Content-Type: application/json" \
  -d '{"title": "Suspected fraud", "priority": "high"}'

# List cases
curl http://localhost:8000/v1/cases?status=open \
  -H "X-Sentinel-Key: your_api_key"
```

### API Key Management

```bash
# Create API key
curl -X POST "http://localhost:8000/v1/admin/api-keys?name=MyApp&scopes=read,write" \
  -H "X-Sentinel-Key: your_api_key"

# List API keys
curl http://localhost:8000/v1/admin/api-keys \
  -H "X-Sentinel-Key: your_api_key"
```

### Audit Logs

```bash
curl "http://localhost:8000/v1/admin/audit?action=LOGIN&limit=50" \
  -H "X-Sentinel-Key: your_api_key"
```

---

## Module Reference

### Scoring & Detection

| Module | File | Description |
|--------|------|-------------|
| Static Rules Scorer | `scorers.py` | Heuristic-based risk rules |
| Decision pipeline | `decisioning.py` | Lists, rules, behaviour, mules, scams, policy, reasons |
| Feature Engineering | `feature_engineering.py` | 35 ML features across 6 categories |
| Feature Store | `feature_store.py` | Versioned feature management (21 features) |
| Model artifacts | `ml_pipeline.py`, `model_governance.py` | Approved, integrity-checked model files |
| Champion/challenger | `model_registry.py`, `shadow_replay.py` | Train, compare on held-out outcomes, replay history, promote or roll back |

### Analysis & Intelligence

| Module | File | Description |
|--------|------|-------------|
| Graph Network | `graph_network.py`, `graph_store.py` | Fraud ring, mule chain, smurfing detection per bank |
| Access risk | `access_risk.py` | Login takeover and risk-based authentication |
| Insider risk | `insider_risk.py` | Staff activity analytics |
| Cross-border | `cross_border_adapter.py` | FATF lists, correspondent exposure, UETR |
| Degraded mode | `degraded_mode.py` | Policy and drills for Redis, NATS and database outages |
| Geo Intelligence | `geo_intelligence.py` | Impossible travel, device territory profiling |
| KYC Screening | `kyc_screening.py` | PEP/sanctions/fraud watchlist checks |
| Merchant Analytics | `merchant_analytics.py` | POS terminal fraud detection |
| LLM Investigator | `investigator.py` | Gemini-powered investigation narratives |

### Integration & Federation

| Module | File | Description |
|--------|------|-------------|
| Federation Service | `federation_service.py` | Inter-bank alert sharing via NATS |
| Tenant Service | `tenant_service.py` | Multi-bank tenant isolation |
| Kafka Adapter | `kafka_adapter.py` | Durable event streaming |
| 3DS risk-based authentication | `threeds_rba.py` | Issuer ACS risk decision for EMV 3DS 2.2 AReqs (`POST /v1/3ds/authentication-risk`) |
| Biometric Adapter | `biometric_adapter.py` | Face ID, fingerprint, voice, BVN verification |
| Core Banking | `core_banking_adapter.py` | Transaction reversal integration |
| OAuth2 Provider | `oauth2.py` | OAuth2/OIDC for bank integrations |
| Webhooks | `webhooks.py` | External notification system |
| MPC Federation | `mpc_federation.py` | Multi-party computation federation |

### Operations & Security (New)

| Module | File | Description |
|--------|------|-------------|
| Audit Logging | `audit.py` | Structured audit trail with PII masking |
| API Key Manager | `api_key_manager.py` | API key rotation and management |
| Metrics Service | `metrics.py` | Dashboard fraud trends and stats |
| Case Management | `case_management.py` | Investigation workflow system |
| IP Allowlist | `ip_allowlist.py` | IP-based access control middleware |

### Admin & Compliance

| Module | File | Description |
|--------|------|-------------|
| Admin API | `admin.py` | Case management, rules, ML, graph, 50+ endpoints |
| Claims Workflow | `claims.py` | Customer dispute lifecycle |
| Chargeback Mgmt | `chargeback.py` | MC/Visa/Verve chargeback lifecycle |
| Audit Export | `audit_export.py` | CSV reports and executive summaries |
| CBN Reporter | `cbn_reporter.py` | CBN-F-102 regulatory CSV export |
| Notifications | `notifications.py` | SMS/email fraud alerts |
| WebSockets | `websockets.py` | Real-time push alerts |

---

## Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `SENTINEL_API_KEY` | API authentication key | — |
| `GEMINI_API_KEY` | Google Gemini API key | — |
| `DATABASE_URL` | PostgreSQL connection string | `sqlite:///sentinel.db` |
| `NATS_URL` | NATS broker URL | `nats://localhost:4223` |
| `KAFKA_BROKERS` | Kafka broker addresses | `localhost:9092` |
| `REDIS_URL` | Redis connection URL | `redis://localhost:6380/0` |
| `ONBOARDING_HASH_KEY` | Keys the hashes of national IDs and phones (32+ chars, required in production) | — |
| `ENTITY_LINK_PEPPER` | Keys the hashes of phones, e-mails and IPs in entity links (32+ chars, required in production) | — |
| `MODEL_SIGNING_KEY` | Signs trained models; unsigned ones are not loaded (32+ chars, required in production) | — |
| `JWT_TTL_HOURS` | JWT token expiry (hours) | `24` |
| `CORS_ALLOWED_ORIGINS` | Explicit comma-separated trusted origins (`*` refused in production) | `http://localhost:7400` |
| `TRUSTED_PROXY_HOPS` | Reverse proxies in front of the core whose `X-Forwarded-For` entry is trusted | `0` |
| `GEMINI_MODEL` | Gemini model used for investigation narratives | `gemini-2.5-flash` |
| `ALLOW_DEGRADED_DRILLS` | Allow degraded-mode drills when `ENV=production` | `false` |
| `EDGE_RATE_LIMIT_PER_MINUTE` | Go edge: requests per client per minute | `600` |
| `EDGE_CRITICAL_AMOUNT` / `EDGE_HIGH_AMOUNT` / `EDGE_ELEVATED_AMOUNT` | Go edge amount bands (NGN) | `1000000` / `500000` / `100000` |
| `TRUSTED_PROXIES` | Go edge: CIDRs allowed to set `X-Real-IP` | — |
| `OIDC_ISSUER` / `OIDC_AUDIENCE` | Enable SSO: expected token issuer and audience | — |
| `OIDC_JWKS_URL` or `OIDC_PUBLIC_KEY` | Where token signing keys come from | `<issuer>/.well-known/jwks.json` |
| `OIDC_CLIENT_ID` / `OIDC_AUTHORIZE_URL` / `OIDC_TOKEN_URL` | Console PKCE sign-in endpoints | — |
| `OIDC_ROLES_CLAIM` / `OIDC_ROLE_SCOPES` | Claim holding roles; JSON role→scopes map | `roles` / `sentinel-*` roles |
| `SENTINEL_SCHEMA_MANAGEMENT` | `auto` (create + additive migrations) or `alembic` | `auto` |
| `ATTACHMENT_DIR` / `MAX_ATTACHMENT_MB` | Case evidence storage and size limit | `/tmp/sentinel_attachments` / `10` |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | Enable OpenTelemetry request tracing | — |
| `NATS_JETSTREAM` | Durable, acknowledged event delivery | `false` (`true` in Compose) |
| `CORE_BANKING_URL` (+ `_API_KEY`, `_SIGNING_SECRET`, `_CLIENT_CERT/KEY` or `_MTLS_CERT_PATH/_KEY_PATH/_CA_PATH`, `_CA_BUNDLE`) | Core-banking facade for reversals, Post-No-Debit and contacts | simulated outside production; refused in production |
| `SMS_PROVIDER` (`termii`, `africastalking`, `twilio`, `http`) + provider keys | Customer SMS alerts | simulated outside production |
| `NOTIFICATION_PROVIDER_URL` / `NOTIFICATION_PROVIDER_API_KEY` | The bank's own notification service (`SMS_PROVIDER=http`, or email when SMTP is unset) | — |
| `SMTP_HOST` / `SMTP_FROM` (+ `SMTP_USER`, `SMTP_PASSWORD`) | Customer email alerts | simulated |
| `CONSORTIUM_MEMBER_ID` / `CONSORTIUM_KEY` / `CONSORTIUM_SIGNING_SECRET` / `CONSORTIUM_PEERS` | Shared intelligence with other banks | off |
| `CONSORTIUM_KEY_ID` / `CONSORTIUM_PREVIOUS_KEYS` | Coordinated HMAC key rotation and overlap lookup | `legacy` / empty |
| `STRATEGIC_GRAPH_EDGE_LIMIT` | Maximum relevant historical edges loaded for a live temporal motif query | `5000` |
| `CONSORTIUM_MAX_FEED_AGE_SECONDS` | Maximum accepted age of an incoming signed consortium feed | `86400` |

| `DATA_RETENTION_DAYS` / `SESSION_SIGNAL_RETENTION_DAYS` | Retention periods | `1825` / `90` |
| `LOG_REDACTION` | Mask card numbers, BVN, phones and emails in logs | `true` |
| `WARNING_TEMPLATES_PATH` | Custom wording (and languages) for customer scam warnings | built-in English |
| `MODEL_MIN_LABELS` | Labelled outcomes needed before a model can be trained | `200` |
| `SENTINEL_EXPERIMENTAL` | Let client-supplied voice and video signals add to scores (never in production) | `false` |
| `SENTINEL_MASTER_KEY_ENABLED` | Accept the deployment master key; switch off after `python -m app.bootstrap` | `true` |
| `SENTINEL_API_KEY_PREVIOUS` / `_UNTIL` | Previous master key accepted until a cut-off, for rotation | — |
| `SCORER_MULE_ACCOUNTS` / `SCORER_BLACKLISTED_LOCATIONS` | Extra static rules (prefer block/watch lists) | empty |
| `RATE_LIMIT_STORAGE_URI` (or `RATE_LIMIT_STORAGE_URL`) | Shared rate-limit storage | `REDIS_URL` |
| `PLAY_INTEGRITY_PACKAGE` + `GOOGLE_APPLICATION_CREDENTIALS` | Verify Android attestation tokens server-side | off |
| `SLA_ESCALATION_EMAILS` | Who is emailed when an investigation breaches its SLA | — |
| `WARNING_TEMPLATES_DIR` | Per-language customer warning templates | built-in English |
| `SENTINEL_JURISDICTION` | Jurisdiction pack (identity, fraud intelligence, name inquiry, regulatory export); see `docs/JURISDICTION_PACKS.md` | `ng` |
| `KYC_WATCHLIST_PATH` | PEP / sanctions / known-fraud list file (required in production) | demo lists in development |
| `API_KEY_CACHE_TTL_SECONDS` | How long a verified managed key is cached per process (revocation clears it at once locally) | `60` |
| `ENV` | Environment (development/production) | `development` |
| `MODEL_DIR` | ML model persistence directory | `/tmp/sentinel_models` |
| `THREEDS_PAN_KEY` | Key (32+ characters) used to pseudonymise card numbers in 3DS requests; required in production | — |
| `BIOMETRIC_ENABLED` | Enable biometric auth | `false` |
| `BIOMETRIC_PROVIDER` | Configured biometric service provider (must be real when enabled) | — |
| `BVN_API_URL` | NIBSS BVN verification API URL | — |
| `IP_ALLOWLIST` | Comma-separated IP allowlist | — |
| `IP_DENYLIST` | Comma-separated IP denylist | — |
| `RATE_LIMIT_DEFAULT` | Default requests per window | `100` |
| `RATE_LIMIT_WINDOW` | Rate limit window in seconds | `60` |
| `BACKUP_DIR` | Backup storage directory | `/backups` |
| `S3_BACKUP_BUCKET` | S3 bucket for backups | — |

---

## Project Structure

```
sentinel/
├── sentinel-ng-core/          # Python FastAPI backend
│   └── app/
│       ├── main.py            # FastAPI application entry
│       ├── models.py          # SQLModel data models
│       ├── scorers.py         # Rule-based scoring
│       ├── ml_scorer.py       # ML dynamic scoring
│       ├── ml_pipeline.py     # Training pipeline
│       ├── feature_engineering.py
│       ├── graph_network.py   # Fraud ring detection
│       ├── geo_intelligence.py
│       ├── investigator.py    # LLM investigation
│       ├── admin.py           # Admin API endpoints
│       ├── claims.py          # Dispute workflow
│       ├── federation_service.py
│       ├── multi_tenant.py    # Multi-bank models
│       ├── tenant_api.py      # Tenant-aware endpoints
│       ├── kafka_adapter.py    # Kafka streaming
│       ├── threeds_rba.py      # 3DS 2.2 risk-based authentication (issuer ACS)
│       ├── biometric_adapter.py
│       ├── kyc_screening.py
│       ├── merchant_analytics.py
│       ├── cbn_reporter.py    # CBN-F-102 reports
│       ├── notifications.py    # SMS/Email alerts
│       ├── websockets.py      # Real-time push
│       ├── worker.py          # Async NATS worker
│       ├── broker.py          # NATS client
│       ├── database.py         # DB session management
│       ├── security.py        # Auth middleware
│       ├── audit.py           # Audit logging & PII masking
│       ├── api_key_manager.py # API key rotation
│       ├── metrics.py         # Dashboard metrics
│       ├── case_management.py # Investigation workflow
│       ├── ip_allowlist.py    # IP access control
│       ├── oauth2.py          # OAuth2/OIDC provider
│       ├── webhooks.py        # External notifications
│       └── migrations.py       # Schema migrations
├── sentinel-ng-go/            # Go high-throughput ingestion
│   ├── main.go                # Server, auth, rate limits, shutdown
│   ├── risk.go / risk_test.go # Pure, unit-tested edge risk engine
│   ├── handlers.go            # Transaction scoring
│   ├── models.go              # GORM models
│   ├── database.go
│   └── broker.go             # NATS publisher
├── sentinel-ng/               # Frontend (Vite, vanilla JS)
│   ├── index.html / main.js   # Public site with live scoring demo
│   ├── admin.html             # Analyst console entry
│   ├── console/               # Console app: views, UI kit, styles
│   └── shared/api.js          # API client (same-origin, session keys)
├── infra/
│   └── k8s/                   # Kubernetes manifests
│       ├── backend.yaml
│       ├── go-service.yaml
│       ├── federation.yaml
│       ├── nats.yaml
│       ├── ingress.yaml
│       └── hpa.yaml
├── docs/                      # Documentation
│   ├── API_REFERENCE.md
│   ├── ARCHITECTURE.md
│   ├── DEPLOYMENT.md
│   ├── ML_GUIDE.md
│   ├── ML_MODELS.md           # Available datasets & models
│   ├── ROADMAP.md             # 12-month strategic plan
│   ├── PCI_DSS.md             # PCI-DSS compliance guide
│   ├── FEDERATION.md
│   ├── SECURITY.md
│   └── CHANGELOG.md
├── docker-compose.yml
├── Jenkinsfile
└── README.md                  # ← You are here
```

---

## Documentation

| Document | Description |
|----------|-------------|
| [API Reference](docs/API_REFERENCE.md) | Complete endpoint documentation |
| [Architecture](docs/ARCHITECTURE.md) | System design and component overview |
| [Deployment](docs/DEPLOYMENT.md) | Docker Compose and Kubernetes guides |
| [ML Guide](docs/ML_GUIDE.md) | Model training, features, and retraining |
| [ML Models](docs/ML_MODELS.md) | Available datasets, models, and integrations |
| [Federation](docs/FEDERATION.md) | Multi-bank setup and inter-bank alerts |
| [Security](docs/SECURITY.md) | Authentication, encryption, compliance |
| [PCI-DSS](docs/PCI_DSS.md) | PCI-DSS v4.0 compliance mapping |
| [Roadmap](docs/ROADMAP.md) | 12-month strategic plan (87→95) |
| [User Stories](docs/USER_STORIES.md) | Personas, epics, stories and acceptance criteria |
| [Operations](docs/OPERATIONS.md) | Production checklist, tenancy, credentials, shared state, availability, backups, SLA |
| [Modules](docs/MODULES.md) | Status of every module: core, platform, integration, experimental, not wired |
| [Session SDK](docs/SESSION_SDK.md) | Session signals, web SDK, Android and iOS reference, customer warnings |
| [Integrations](docs/INTEGRATIONS.md) | Core banking contract, SMS and email, NIBSS, consortium, JetStream |
| [Compliance](docs/COMPLIANCE.md) | CBN instant-payment controls, NDPA, MLPPA, PCI DSS and ISO 27001 mapping |
| [Performance](docs/PERFORMANCE.md) | Measured throughput and latency, scaling plan, how to reproduce |
| [Competitive Analysis](docs/COMPETITIVE_ANALYSIS.md) | SentinelNG vs Featurespace, Feedzai, Actimize, BioCatch, Sardine, Unit21/Flagright, SEON |
| [Changelog](docs/CHANGELOG.md) | Version history |

---

## Release Status: Staging Hardening Required

The repository contains development fixtures and optional provider adapters. It is not a production certification; use `anti_hullicination.md` and the deployment runbook as the release gate.


Strategic detector modes, consortium key rotation, privacy boundaries and the real-holdout release gate are described in [docs/STRATEGIC_FRAUD_INTELLIGENCE.md](docs/STRATEGIC_FRAUD_INTELLIGENCE.md).

What has been verified, and how, is in [docs/CHANGELOG.md](docs/CHANGELOG.md) for each release. Detection quality
has not yet been measured on a bank's own history: [docs/BENCHMARK.md](docs/BENCHMARK.md) describes how.

---

## License

Proprietary. All rights reserved.

---

**Built with ❤️ for African Banking Security**