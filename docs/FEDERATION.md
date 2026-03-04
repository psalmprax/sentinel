# SentinelNG Multi-Bank Federation

Guide to configuring and operating the inter-bank fraud intelligence sharing network.

---

## Overview

SentinelNG's federation allows multiple banks to share fraud intelligence in real-time while maintaining data isolation per tenant.

```
┌──────────────┐     ┌──────────────┐     ┌──────────────┐
│  Zenith Bank │     │   GTBank     │     │  Access Bank │
│  (Tenant)    │     │  (Tenant)    │     │  (Tenant)    │
└──────┬───────┘     └──────┬───────┘     └──────┬───────┘
       │                    │                    │
       └────────────────────┼────────────────────┘
                            │
                    ┌───────▼───────┐
                    │  NATS Cluster │
                    │ (Federation)  │
                    └───────┬───────┘
                            │
                    ┌───────▼───────┐
                    │  Federation   │
                    │   Database    │
                    └───────────────┘
```

---

## Key Models

### Bank
Each participating bank is a tenant with its own API keys and configuration.

| Field | Description |
|-------|-------------|
| `bank_code` | Unique identifier (e.g., "044" for Access) |
| `bank_type` | COMMERCIAL, MICROFINANCE, DIGITAL, PAYMENT_SERVICE |
| `sharing_level` | "none", "peers", "all" |
| `is_federation_enabled` | Enable/disable inter-bank sharing |

### InterBankAlert
Fraud alerts shared between federation participants.

| Field | Description |
|-------|-------------|
| `alert_type` | MULE_DETECTED, COMPROMISED_CARD, PHISHING, SUSPICIOUS_PATTERN |
| `severity` | LOW, MEDIUM, HIGH, CRITICAL |
| `target_banks` | "ALL" or specific bank codes |

### InterBankCaseReferral
Formal investigation referrals between banks.

---

## NATS Topics

| Topic | Purpose |
|-------|---------|
| `federation.alerts.broadcast` | Alerts to all banks |
| `federation.alerts.{bank_code}` | Alerts to specific bank |
| `federation.query` | Cross-bank account queries |
| `federation.cases.{bank_code}` | Case referral notifications |

---

## API Endpoints

### Register a Bank
```bash
curl -X POST http://localhost:8010/v1/tenant/banks \
  -H "X-Sentinel-Key: admin_key" \
  -d "bank_code=zenith&bank_name=Zenith%20Bank&bank_type=COMMERCIAL"
```

### Share an Alert
```bash
curl -X POST http://localhost:8010/v1/tenant/alerts/share \
  -H "X-Sentinel-Key: bank_key" \
  -d "alert_type=MULE_DETECTED&severity=HIGH&account_id=ACC_999&description=Suspected%20mule"
```

### Query Cross-Bank
```bash
curl http://localhost:8010/v1/tenant/query/ACC_999 \
  -H "X-Sentinel-Key: bank_key"
```

---

## Kubernetes Deployment

Each bank gets its own namespace for data isolation:

```bash
kubectl apply -f infra/k8s/federation.yaml
```

This creates:
- `nats-federation` — 3-node NATS cluster
- `federation-postgres` — Shared federation database
- `federation-portal` — Bank registration API
- `bank-zenith` namespace — Example bank deployment
- `bank-gtb` namespace — Second bank deployment
- `NetworkPolicy` — Inter-namespace isolation

---

## Sharing Levels

| Level | What's Shared |
|-------|---------------|
| `none` | No data shared (standalone mode) |
| `peers` | Alerts shared with approved partner banks only |
| `all` | Alerts broadcast to entire federation |

---

## Security

- Each bank authenticates with its own API key
- Bank API keys are hashed (SHA-256) before storage
- NATS connections use TLS in production
- NetworkPolicies enforce pod-level isolation between bank namespaces
- Federation database stores only shared intelligence, not raw transactions
