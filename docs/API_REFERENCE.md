# SentinelNG API Reference

Complete API documentation for the SentinelNG fraud detection platform.

---

## Authentication

All API endpoints require authentication via the `X-Sentinel-Key` header.

### Headers

```http
X-Sentinel-Key: sk_your_api_key_here
```

For multi-bank mode, also include:

```http
X-Bank-Code: zenith
```

---

## Base URLs

| Service | URL |
|---------|-----|
| Python Core API | `http://localhost:8000` |
| Go Ingestion API | `http://localhost:8081` |
| API Documentation | `http://localhost:8000/docs` |

---

## Endpoints

### Core Endpoints

#### Root
```http
GET /
```

**Response:**
```json
{
  "status": "online",
  "system": "SentinelNG Core",
  "version": "1.4.0"
}
```

#### Health Check
```http
GET /health
```

**Response:**
```json
{
  "status": "healthy",
  "timestamp": 1699999999.999,
  "database": "connected",
  "nats": "connected"
}
```

#### Readiness Check
```http
GET /ready
```

**Response:**
```json
{
  "status": "ready"
}
```

---

### Transaction Scoring

#### Score Transaction (Core)
```http
POST /v1/score
```

**Headers:**
```http
Content-Type: application/json
X-Sentinel-Key: sk_your_key
```

**Request Body:**
```json
{
  "transaction_id": "TXN_123456",
  "sender_id": "ACC_001",
  "receiver_id": "ACC_002",
  "amount": 50000.00,
  "currency": "NGN",
  "channel": "ATM",
  "location": "Lagos, Nigeria",
  "timestamp": "2024-01-15T10:30:00Z"
}
```

**Response:**
```json
{
  "transaction_id": "TXN_123456",
  "risk_score": 25.0,
  "risk_level": "MEDIUM",
  "recommended_action": "MONITOR",
  "flags": ["HIGH_AMOUNT"],
  "analysis": "Elevated risk detected (25%). Triggered rules: HIGH_AMOUNT"
}
```

#### Score Transaction (Tenant-Aware)
```http
POST /v1/tenant/score
```

Same as above, but with automatic tenant isolation.

---

### Investigation

#### Investigate Transaction
```http
GET /v1/investigate/{transaction_id}?score=25&flags=HIGH_AMOUNT
```

**Headers:**
```http
X-Sentinel-Key: sk_your_key
```

**Response:**
```json
{
  "transaction_id": "TXN_123456",
  "narrative": "### [SENTINEL-LLM] Investigation Report\n\nAnalysis identifies...",
  "liability_assignment": "DETERMINED_BY_AI",
  "status": "COMPLETED"
}
```

---

### Inter-Bank Federation

#### Get Federation Alerts
```http
GET /v1/tenant/alerts?status=ACTIVE&limit=50
```

**Headers:**
```http
X-Sentinel-Key: sk_tenant_key
X-Bank-Code: zenith
```

**Response:**
```json
{
  "alerts": [
    {
      "id": 1,
      "alert_type": "MULE_DETECTED",
      "severity": "HIGH",
      "account_id": "ACC_999",
      "account_bank_code": "gtb",
      "description": "Account flagged as mule",
      "transaction_id": "TXN_789",
      "amount": 500000,
      "created_at": "2024-01-15T10:00:00Z"
    }
  ]
}
```

#### Share Alert
```http
POST /v1/tenant/alerts/share
```

**Request Body:**
```json
{
  "alert_type": "HIGH_RISK_TRANSACTION",
  "severity": "HIGH",
  "account_id": "ACC_888",
  "description": "Suspected phishing attempt",
  "transaction_id": "TXN_456",
  "amount": 250000,
  "target_banks": "ALL"
}
```

#### Cross-Bank Query
```http
GET /v1/tenant/query/{account_id}
```

**Response:**
```json
{
  "account_id": "ACC_999",
  "queried_by": "zenith",
  "banks_queried": 5,
  "mule_cluster_hits": 2,
  "known_alerts": [...],
  "status": "COMPLETED"
}
```

---

### Case Management

#### List Cases
```http
GET /v1/admin/cases
```

**Headers:**
```http
X-Sentinel-Key: sk_admin_key
```

**Response:**
```json
{
  "cases": [
    {
      "investigation_id": 1,
      "transaction_id": "TXN_123",
      "status": "PENDING",
      "narrative": "...",
      "transaction_amount": 500000,
      "transaction_currency": "NGN"
    }
  ]
}
```

#### Resolve Case
```http
POST /v1/admin/cases/{investigation_id}/resolve?action=REVERSE&resolution_notes=Confirmed fraud
```

**Actions:** `REVERSE` | `DISMISS`

---

### Claims Management

#### Submit Claim
```http
POST /v1/claims
```

**Request Body:**
```json
{
  "transaction_id": "TXN_123",
  "claimant_account_id": "ACC_001",
  "claim_type": "UNAUTHORIZED_TXN",
  "description": "I did not make this transaction",
  "amount_disputed": 50000
}
```

#### List Claims
```http
GET /v1/claims?status=SUBMITTED
```

#### Resolve Claim
```http
PUT /v1/claims/{claim_id}/resolve?new_status=REFUNDED&resolution_notes=Approved
```

---

### Bank Management

#### Register Bank
```http
POST /v1/tenant/banks
```

**Request Body:**
```json
{
  "bank_code": "zenith",
  "bank_name": "Zenith Bank",
  "bank_type": "COMMERCIAL"
}
```

#### List Banks
```http
GET /v1/tenant/banks
```

---

### Case Referrals

#### Create Referral
```http
POST /v1/tenant/cases/refer
```

**Request Body:**
```json
{
  "receiving_bank_code": "gtb",
  "subject_account_id": "ACC_555",
  "case_type": "FRAUD_INVESTIGATION",
  "description": "Account involved in suspected BEC scam"
}
```

#### Get Referrals
```http
GET /v1/tenant/cases/referrals?direction=received
```

---

## WebSocket

### Real-time Alerts

Connect to `/ws/alerts` for real-time fraud notifications.

```javascript
const ws = new WebSocket('ws://localhost:8000/ws/alerts');

ws.onmessage = (event) => {
  const alert = JSON.parse(event.data);
  console.log('New alert:', alert);
};
```

---

## Error Responses

| Status Code | Description |
|-------------|-------------|
| 400 | Bad Request - Invalid input |
| 401 | Unauthorized - Missing API key |
| 403 | Forbidden - Invalid API key |
| 404 | Not Found |
| 429 | Too Many Requests - Rate limited |
| 500 | Internal Server Error |

**Error Format:**
```json
{
  "error": "Error description",
  "error_id": 1699999999.999
}
```

---

## Rate Limits

| Endpoint | Limit |
|----------|-------|
| `/v1/score` | 100/minute |
| `/v1/tenant/score` | 100/minute |
| Other endpoints | 60/minute |

---

## Webhooks

Configure webhooks for real-time notifications:

```http
POST /v1/webhooks
```

**Request Body:**
```json
{
  "url": "https://your-bank.com/webhook",
  "events": ["FRAUD_ALERT", "CASE_RESOLVED"],
  "secret": "your_webhook_secret"
}
```
