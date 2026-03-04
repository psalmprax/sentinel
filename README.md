# SentinelNG 🛡️

**AI-Powered Real-Time Fraud Detection Platform for African Banking**

[![Score](https://img.shields.io/badge/Platform%20Score-87%2F100-brightgreen)](docs/ARCHITECTURE.md)
[![License](https://img.shields.io/badge/License-Proprietary-blue)](#)
[![Go](https://img.shields.io/badge/Go-1.21-00ADD8)](sentinel-ng-go/)
[![Python](https://img.shields.io/badge/Python-3.12-3776AB)](sentinel-ng-core/)
[![Kubernetes](https://img.shields.io/badge/K8s-Ready-326CE5)](infra/k8s/)

---

## Overview

SentinelNG is a dual-stack fraud detection platform built for Nigerian banks and adaptable to any financial institution. It combines **high-throughput Go ingestion** with **Python AI/ML scoring** to detect fraud in real-time with sub-100ms latency.

### Key Differentiators

| Feature | Description |
|---------|-------------|
| 🏦 **Multi-Bank Federation** | Inter-bank fraud intelligence sharing via NATS/Kafka |
| 🤖 **Ensemble ML Models** | XGBoost + Random Forest + Neural Net + Logistic Regression |
| 🧠 **LLM Investigations** | Google Gemini-powered narrative investigation reports |
| 🕸️ **Graph Network Analysis** | Fraud ring detection, mule chain tracing, smurfing detection |
| 🌍 **Geo Intelligence** | Impossible travel detection, device territory profiling |
| 🔐 **3D Secure 2.0 + Biometrics** | EMVCo 3DS, Face ID, Fingerprint, NIBSS BVN integration |
| 📋 **CBN Compliance** | Automated CBN-F-102 regulatory reporting |

---

## Architecture

```
┌─────────────┐     ┌─────────────┐     ┌──────────────┐
│  Mobile/Web  │────▶│  Go Edge    │────▶│  NATS/Kafka  │
│   Clients    │     │  (Fiber)    │     │   Streaming  │
└─────────────┘     │  Port 8081  │     └──────┬───────┘
                    └──────┬──────┘            │
                           │                   ▼
                    ┌──────▼──────┐     ┌──────────────┐
                    │  PostgreSQL │◀────│ Python Core  │
                    │  Database   │     │  (FastAPI)   │
                    └─────────────┘     │  Port 8000   │
                                        └──────┬───────┘
                                               │
                              ┌────────────────┼────────────────┐
                              ▼                ▼                ▼
                        ┌──────────┐    ┌──────────┐    ┌──────────┐
                        │ ML/AI    │    │ Admin    │    │ Federation│
                        │ Scoring  │    │ Dashboard│    │ Service  │
                        └──────────┘    └──────────┘    └──────────┘
```

| Component | Technology | Purpose |
|-----------|------------|---------|
| **Edge Ingestion** | Go + Fiber | Sub-100ms transaction scoring |
| **Core API** | Python + FastAPI | AI investigation, admin, federation |
| **ML Engine** | XGBoost, scikit-learn | Ensemble fraud classification |
| **Message Broker** | NATS + Kafka | Real-time streaming & durable replay |
| **Database** | PostgreSQL | Persistent storage |
| **Frontend** | Vite + Vanilla JS | Analyst dashboard |
| **Container** | Docker + Kubernetes | Production deployment |

---

## Quick Start

### Prerequisites

- Python 3.12+
- Go 1.21+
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

### 4. Frontend Dashboard

```bash
cd sentinel-ng
npm install
npm run dev
# Runs on port 5173
```

### 5. Docker Compose (All-in-One)

```bash
docker-compose up -d
```

---

## API Quickstart

### Score a Transaction

```bash
curl -X POST http://localhost:8000/v1/score \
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
curl -X POST "http://localhost:8000/v1/admin/ml/score?amount=500000&channel=WEB&currency=NGN" \
  -H "X-Sentinel-Key: your_api_key"
```

### Train ML Model

```bash
curl -X POST "http://localhost:8000/v1/admin/ml/train?n_samples=50000" \
  -H "X-Sentinel-Key: your_api_key"
```

### Graph Network Analysis

```bash
curl http://localhost:8000/v1/admin/graph/analyze \
  -H "X-Sentinel-Key: your_api_key"
```

---

## Module Reference

### Scoring & Detection

| Module | File | Description |
|--------|------|-------------|
| Static Rules Scorer | `scorers.py` | Heuristic-based risk rules |
| ML Scorer | `ml_scorer.py` | Hybrid ML + rules dynamic scoring |
| Ensemble Scorer | `ensemble_scorer.py` | 4-model stack with soft voting |
| Feature Engineering | `feature_engineering.py` | 35 ML features across 6 categories |
| ML Pipeline | `ml_pipeline.py` | XGBoost training with synthetic data |
| Real-Time Trainer | `realtime_trainer.py` | Continuous retraining from Kafka |

### Analysis & Intelligence

| Module | File | Description |
|--------|------|-------------|
| Graph Network | `graph_network.py` | Fraud ring, mule chain, smurfing detection |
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
| 3DS Adapter | `threeds_adapter.py` | EMVCo 3D Secure 2.0 hooks |
| Biometric Adapter | `biometric_adapter.py` | Face ID, fingerprint, BVN verification |
| Core Banking | `core_banking_adapter.py` | Transaction reversal integration |

### Admin & Compliance

| Module | File | Description |
|--------|------|-------------|
| Admin API | `admin.py` | Case management, rules, ML, graph endpoints |
| Claims Workflow | `claims.py` | Customer dispute lifecycle |
| CBN Reporter | `cbn_reporter.py` | CBN-F-102 regulatory CSV export |
| API Gateway | `api_gateway.py` | JWT auth, rate limiting, edge cache |
| Notifications | `notifications.py` | SMS/email fraud alerts |
| WebSockets | `websockets.py` | Real-time push alerts |

---

## Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `SENTINEL_API_KEY` | API authentication key | — |
| `GEMINI_API_KEY` | Google Gemini API key | — |
| `DATABASE_URL` | PostgreSQL connection string | `sqlite:///sentinel.db` |
| `NATS_URL` | NATS broker URL | `nats://localhost:4222` |
| `KAFKA_BROKERS` | Kafka broker addresses | `localhost:9092` |
| `JWT_SECRET` | JWT signing secret | auto-generated |
| `CORS_ALLOWED_ORIGINS` | Allowed CORS origins | `*` |
| `THREEDS_ENABLED` | Enable 3D Secure | `false` |
| `BIOMETRIC_ENABLED` | Enable biometric auth | `false` |
| `ENV` | Environment (development/production) | `development` |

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
│       ├── ensemble_scorer.py # Ensemble model stacking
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
│       ├── api_gateway.py     # JWT + rate limiting
│       ├── kafka_adapter.py   # Kafka streaming
│       ├── threeds_adapter.py # 3D Secure 2.0
│       ├── biometric_adapter.py
│       ├── kyc_screening.py
│       ├── merchant_analytics.py
│       ├── cbn_reporter.py    # CBN-F-102 reports
│       ├── notifications.py   # SMS/Email alerts
│       ├── websockets.py      # Real-time push
│       ├── worker.py          # Async NATS worker
│       ├── broker.py          # NATS client
│       ├── database.py        # DB session management
│       └── security.py        # Auth middleware
├── sentinel-ng-go/            # Go high-throughput ingestion
│   ├── main.go
│   ├── handlers.go            # Transaction scoring
│   ├── models.go              # GORM models
│   ├── database.go
│   └── broker.go              # NATS publisher
├── sentinel-ng/               # Frontend dashboard
│   ├── index.html             # Main dashboard
│   ├── admin.html             # Analyst dashboard
│   ├── admin.js               # Admin logic
│   └── style.css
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
| [Federation](docs/FEDERATION.md) | Multi-bank setup and inter-bank alerts |
| [Security](docs/SECURITY.md) | Authentication, encryption, compliance |
| [Changelog](docs/CHANGELOG.md) | Version history |

---

## Platform Score: 87/100

| Category | Score | Details |
|----------|-------|---------|
| Core Fraud Detection | 90% | Rule-based + ML + Graph + Geo |
| ML/AI Sophistication | 75% | Ensemble models, auto-retraining |
| Multi-Bank Federation | 90% | Inter-bank alerts, case referrals |
| Production Hardening | 75% | K8s, rate limiting, JWT, caching |
| Authentication | 80% | 3DS 2.0, biometrics, BVN |
| Compliance | 85% | CBN-F-102, KYC/AML screening |

---

## License

Proprietary. All rights reserved.

---

**Built with ❤️ for African Banking Security**