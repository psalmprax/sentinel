# SentinelNG - Enterprise Fraud Detection Platform

<p align="center">
  <img src="https://img.shields.io/badge/Version-1.4.0-brightgreen" alt="Version">
  <img src="https://img.shields.io/badge/License-MIT-blue" alt="License">
  <img src="https://img.shields.io/badge/Stack-Python%20%2B%20Go-orange" alt="Stack">
</p>

**SentinelNG** is an enterprise-grade fraud detection and prevention platform designed for financial institutions. It combines real-time transaction scoring, machine learning, inter-bank federation, and comprehensive case management to detect and prevent financial fraud at scale.

---

## 🚀 Quick Start

### Prerequisites

- Docker & Docker Compose
- Kubernetes (for production)
- Python 3.11+
- Go 1.21+ (for the ingestion service)

### Running Locally

```bash
# Clone the repository
git clone https://github.com/psalmprax/sentinel.git
cd sentinel

# Start with Docker Compose
docker-compose up -d

# Access the services
# Frontend: http://localhost:5173
# Admin Dashboard: http://localhost:5173/admin.html
# API: http://localhost:8010
# API Docs: http://localhost:8010/docs
# Go Ingestion: http://localhost:8011
```

---

## 📋 Features

### Core Fraud Detection
- **Real-time Transaction Scoring** - Sub-100ms risk assessment
- **Device Fingerprinting** - IMEI, IP, device fingerprint tracking
- **Behavioral Profiling** - Account-based velocity and pattern analysis
- **ML-Powered Scoring** - Ensemble models with real-time inference

### Multi-Bank Federation
- **Inter-Bank Alerts** - Share fraud intelligence across banks
- **Cross-Bank Queries** - Query account history across federation
- **Case Referrals** - Collaborative investigation workflow

### Authentication & Security
- **API Key Authentication** - Per-bank tenant isolation
- **3D Secure 2.0** - Mastercard-compatible authentication
- **Biometric Integration** - Fingerprint/Face authentication
- **Rate Limiting** - Built-in DDoS protection

### Operations
- **Case Management** - Analyst dashboard for fraud investigation
- **Customer Claims** - Dispute workflow management
- **Merchant Analytics** - POS terminal fraud detection
- **Regulatory Reporting** - CBN-F-102 AML reporting

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                         SentinelNG Platform                          │
├─────────────────────────────────────────────────────────────────────┤
│                                                                      │
│  ┌─────────────────┐    ┌─────────────────┐    ┌───────────────┐ │
│  │  Frontend UI    │    │   Admin UI      │    │ Federation    │ │
│  │  (Demo/Dashboard│    │  (Case Mgmt)    │    │ Portal        │ │
│  └────────┬────────┘    └────────┬────────┘    └───────┬───────┘ │
│           │                      │                     │          │
│           └──────────────────────┼─────────────────────┘          │
│                                  │                                  │
│                    ┌─────────────▼─────────────┐                   │
│                    │      API Gateway         │                   │
│                    │   (Authentication/Rate   │                   │
│                    │    Limiting/Tenant)      │                   │
│                    └─────────────┬─────────────┘                   │
│                                  │                                  │
│     ┌────────────────────────────┼────────────────────────────┐    │
│     │                            │                            │    │
│     ▼                            ▼                            ▼    │
│ ┌─────────────┐         ┌─────────────┐              ┌──────────┐ │
│ │ Go Ingestion│         │ Python Core │              │  Worker  │ │
│ │  (Fiber)   │         │  (FastAPI)  │              │ (Async)  │ │
│ └──────┬──────┘         └──────┬──────┘              └────┬─────┘ │
│        │                        │                           │       │
│        └────────────────────────┼───────────────────────────┘       │
│                                 │                                   │
│                        ┌────────▼────────┐                         │
│                        │  NATS / Kafka   │                         │
│                        │  (Event Bus)     │                         │
│                        └────────┬────────┘                         │
│                                 │                                   │
│          ┌──────────────────────┼──────────────────────┐           │
│          │                      │                      │           │
│          ▼                      ▼                      ▼           │
│   ┌─────────────┐      ┌─────────────┐       ┌─────────────┐     │
│   │ PostgreSQL  │      │  Federation │       │   Redis     │     │
│   │ (Primary)   │      │     DB      │       │  (Cache)    │     │
│   └─────────────┘      └─────────────┘       └─────────────┘     │
│                                                                      │
└──────────────────────────────────────────────────────────────────────┘
```

---

## 📖 Documentation

- [API Reference](API_REFERENCE.md) - Complete endpoint documentation
- [Deployment Guide](DEPLOYMENT.md) - Kubernetes & Docker deployment
- [Architecture Overview](ARCHITECTURE.md) - System design details
- [Integration Guide](INTEGRATION.md) - How to integrate with your bank
- [Federation Setup](FEDERATION.md) - Multi-bank configuration
- [ML Model Guide](ML_MODELS.md) - Machine learning components

---

## 🔌 API Endpoints

### Core Scoring
```bash
# Score a transaction
POST /v1/score
POST /v1/tenant/score  # Multi-bank aware
```

### Case Management
```bash
GET  /v1/admin/cases
POST /v1/admin/cases/{id}/resolve
```

### Inter-Bank
```bash
GET  /v1/tenant/alerts
POST /v1/tenant/alerts/share
GET  /v1/tenant/query/{account_id}
POST /v1/tenant/cases/refer
```

### Claims
```bash
POST /v1/claims
GET  /v1/claims
PUT  /v1/claims/{id}/resolve
```

---

## 🏢 Use Cases

### For Individual Banks
- Real-time fraud detection for transactions
- Device and behavioral analysis
- Case management for investigations
- Customer claim handling

### For Banking Federations
- Inter-bank fraud intelligence sharing
- Cross-bank account queries
- Collaborative case investigations
- Shared watchlists

---

## 📊 Performance

| Metric | Value |
|--------|-------|
| Transaction Scoring Latency | <100ms (P99) |
| API Throughput | 10,000 TPS (Go service) |
| ML Model Inference | <20ms |
| Federation Alert Share | <50ms |

---

## 🛡️ Security

- API Key + JWT authentication
- Tenant isolation at database level
- Rate limiting (per-bank)
- Input sanitization
- Audit logging
- TLS encryption

---

## 📄 License

MIT License - See [LICENSE](LICENSE) for details.

---

## 🤝 Contributing

Contributions are welcome! Please read our [Contributing Guide](CONTRIBUTING.md) first.

---

<p align="center">
  <strong>Shielding Nigeria's Finances</strong>
</p>
