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

### OAuth2 (bank integrations)

```http
POST /v1/oauth/clients            # admin; grant only scopes you hold
POST /v1/oauth/token              # client_credentials, authorization_code, refresh_token
POST /v1/oauth/revoke             # RFC 7009; always 200
DELETE /v1/oauth/clients/{id}     # deactivates the client and its tokens at once
```

Send `Authorization: Bearer <access_token>`. Refresh tokens rotate on use and expire after `OAUTH_REFRESH_TOKEN_DAYS`. A wrong client secret is `401 invalid_client`.

### Global (2.7)

```http
PUT  /v1/admin/fx/rates                     # admin: {"base": "USD", "rates": {"EUR": 0.92, "NGN": 1500}, "as_of": "..."}
GET  /v1/admin/fx/rates
GET  /v1/fx/convert?amount=100&currency=GBP&to=EUR
POST /v1/admin/sanctions/lists/{UN|OFAC|EU|UK|CUSTOM}   # admin, multipart: file (+ alt_file for OFAC alt.csv)
GET  /v1/admin/sanctions/lists              # loaded lists vs the market's required lists
POST /v1/sanctions/screen                   # {"name": "...", "country": "DE"}
POST /v1/sanctions/clearances               # {"name", "source", "ref", "reason"}: a cleared false positive
GET  /v1/typologies                         # the scam / fraud typology catalogue
GET  /v1/typologies/coverage                # per typology: live signals and missing data
GET  /v1/admin/regulatory/export?format=goaml      # or fincen (BSA XML batch), fincen_worksheet, uk_sar, str_worksheet
POST /v1/admin/trace-funds?transaction_id=...&max_hops=5&hold_amounts=true&hold_days=11
GET  /v1/admin/recovery-holds?account_id=...&status=ACTIVE
POST /v1/admin/recovery-holds/{id}/close?outcome=RETURNED|RELEASED
```

Session signals (`POST /v1/session/signals`) also accept `payee_added_this_session`,
`longest_pause_ms` and `beneficiary_typing` (`keystrokes`, `mean_interval_ms`, `std_interval_ms` on the
account-number field), the cues of a victim being talked through a payment.

`POST /v1/score` accepts `sender_name`, `receiver_name`, `sender_country`, `receiver_country`,
`payee_name_verdict` (`MATCH` | `CLOSE_MATCH` | `NO_MATCH` | `UNAVAILABLE`), `sender_balance`,
`initiation` (`push` | `request_to_pay` | `qr` | `standing_order` | `card` | `direct_debit`) and
`sender_phone` (E.164), plus `payee_check_code` (the VoP or CoP scheme code), `payee_account_type`
(`personal` | `business`) and `payee_risk_score` (0-100, from a receiving-account risk service). The
response adds `typologies`: the likely scam or fraud types, most
likely first, each with its confidence and the signals that matched.

### Confirmation of payee

```http
GET /v1/payments/name-inquiry/{account_number}?bank_code=058&expected_name=Adaeze%20Okafor
```

Returns the account name and, with `expected_name`, `match.verdict`: `MATCH`, `CLOSE_MATCH` (likely a typo) or `NO_MATCH` (a common sign of a push-payment scam or mule). `503` when the provider can't answer.

---

## Base URLs

| Service | URL |
|---------|-----|
| Python Core API | `http://localhost:8010` |
| Go Ingestion API | `http://localhost:8011` |
| API Documentation | `http://localhost:8010/docs` |
| NATS Monitoring | `http://localhost:8223` |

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
  "version": "2.0.0"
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
  "branch_id": "B102",
  "branch_city": "Lagos",
  "timestamp": "2024-01-15T10:30:00Z"
}
```

**Response:**
```json
{
  "id": 4182,
  "transaction_id": "TXN_123456",
  "risk_score": 55.0,
  "risk_level": "MEDIUM",
  "recommended_action": "MANUAL_REVIEW",
  "flags": "SUBSTANTIAL_AMOUNT,NEW_DEVICE",
  "analysis": "Elevated risk detected (55%) ...",
  "reason_codes": [
    {"code": "NEW_DEVICE", "points": 35.0, "description": "First payment from this device", "related": []},
    {"code": "SUBSTANTIAL_AMOUNT", "points": 20.0, "description": "Amount above the substantial threshold", "related": []}
  ],
  "investigation_id": 917,
  "customer_warning": null,
  "policy_blocks": [],
  "hold": {
    "hold_id": "hold_3f9c1a0b5e7d2c4a8b61",
    "state": "PENDING_HELD",
    "expires_at": "2026-11-21T10:45:00+00:00",
    "expiry_action": "auto_release"
  }
}
```

`recommended_action` is one of `APPROVE`, `MANUAL_REVIEW`, `MFA_REQUIRED`, `ACCOUNT_FREEZE`.

**Retries are safe.** Sending the same transaction again (same ID, parties and amount), for example after a timeout, returns the original decision with the header `Idempotent-Replayed: true`. Reusing an ID for a different payment returns `409`.

**Holds.** When the decision is `MANUAL_REVIEW`, `hold` is present: keep the funds until the hold is decided. The outcome is published on NATS subject `sentinel.hold.decided` (`state` is `RELEASED`, `DECLINED`, `AUTO_RELEASED_TIMEOUT` or `AUTO_DECLINED_TIMEOUT`); you can also poll `GET /v1/holds/{hold_id}`. Expiry follows `HOLD_EXPIRY_ACTION` after `HOLD_TTL_SECONDS` (default 15 minutes). Set `PAYMENT_HOLDS_ENABLED=false` to turn holds off.

#### Decide a held payment
```http
POST /v1/holds/{hold_id}/decision
{"action": "RELEASE" | "DECLINE", "analyst": "a.okafor", "notes": "Customer confirmed by call-back"}
```
Requires `write`. SSO users are always recorded as themselves; `analyst` names the person for key-authenticated case systems. Only one decision can win (`409` for the rest). Audited.

#### Score Transaction (Tenant-Aware)
```http
POST /v1/tenant/score
X-Bank-Code: GTB
```

The same decision pipeline, response, holds and retries as `POST /v1/score`, isolated to the bank (its bank code is the tenant). The bank's own copy is also written to its per-bank tables, and high-risk results are shared with the federation when the bank participates.

---

### Investigation

#### Investigate Transaction
```http
GET /v1/investigate/{transaction_id}?score=25&flags=HIGH_AMOUNT
```

---

### Inter-Bank Federation

#### Get Federation Alerts
```http
GET /v1/tenant/alerts?status=ACTIVE&limit=50
```

#### Share Alert
```http
POST /v1/tenant/alerts/share
```

#### Cross-Bank Query
```http
GET /v1/tenant/query/{account_id}
```

Federation messages are signed with `FEDERATION_SHARED_KEY` (HMAC-SHA256, with a timestamp and nonce). Each reply is bound to its query, unsigned or forged replies are dropped, and production returns `FEDERATION_NOT_CONFIGURED` without a key.

---

### Case Management

#### List Cases
```http
GET /v1/admin/cases
```

#### Resolve Case (with ML feedback loop)
```http
POST /v1/admin/cases/{investigation_id}/resolve?action=REVERSE&resolution_notes=Confirmed fraud
```

**Actions:** `REVERSE` (fraud → trains ML) | `DISMISS` (false positive → trains ML)

**Response includes ML feedback status:**
```json
{
  "status": "success",
  "new_status": "REVERSED_BY_ANALYST",
  "ml_feedback": {
    "fed_to_trainer": true,
    "label": "FRAUD",
    "buffer_size": 42
  }
}
```

---

### Claims Management

#### Submit Claim
```http
POST /v1/claims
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

### ML & AI Endpoints

#### Train Single ML Model
```http
POST /v1/admin/ml/train?n_samples=50000
```

#### ML Score Transaction
```http
POST /v1/admin/ml/score?amount=500000&channel=WEB&currency=NGN
```

#### ML Model Status
```http
GET /v1/admin/ml/status
```

#### Train Ensemble
```http
POST /v1/admin/ml/ensemble/train?n_samples=50000
```

#### Ensemble Score
```http
POST /v1/admin/ml/ensemble/score?amount=500000
```

#### Get Insider Risk Score
```http
GET /v1/insider-score/{staff_id}?branch_id=B102&access_time=2
```

**Parameters:**
- `branch_id` (Optional): The branch being accessed (checks for cross-branch anomalies).
- `access_time` (Optional): Hour of day (0-23) to check for off-hours access.

#### LSTM Sequence Score
```http
POST /v1/admin/ml/lstm/score?account_id=ACC001
```

#### Train on PaySim Data
```http
POST /v1/admin/ml/paysim/train?n_samples=50000
```

#### Train H2O AutoML
```http
POST /v1/admin/ml/h2o/train?n_samples=50000&max_runtime_secs=300
```

#### H2O Leaderboard
```http
GET /v1/admin/ml/h2o/leaderboard
```

#### H2O Feature Importance
```http
GET /v1/admin/ml/h2o/importance
```

#### Manual Retrain
```http
POST /v1/admin/ml/retrain
```

#### Retrain Status
```http
GET /v1/admin/ml/retrain/status
```

---

### Graph Network Analysis

#### Full Network Analysis
```http
GET /v1/admin/graph/analyze
```

#### Account Network Position
```http
GET /v1/admin/graph/account/{account_id}
```

#### Ingest Transaction into Graph
```http
POST /v1/admin/graph/ingest?sender=ACC001&receiver=ACC002&amount=50000
```

---

### Feature Store

#### Feature Registry
```http
GET /v1/admin/features/registry
```

#### Feature Store Stats
```http
GET /v1/admin/features/stats
```

#### Entity Features
```http
GET /v1/admin/features/{entity_type}/{entity_id}
```

---

### A/B Testing

#### Create Experiment
```http
POST /v1/admin/ab/create?experiment_id=lstm_v1&challenger_traffic_pct=10
```

#### Experiment Status
```http
GET /v1/admin/ab/{experiment_id}
```

#### Conclude Experiment
```http
POST /v1/admin/ab/{experiment_id}/conclude
```

#### List All Experiments
```http
GET /v1/admin/ab
```

---

### Audit & Reporting

#### Executive Summary
```http
GET /v1/admin/audit/summary
```

#### Export Fraud Summary CSV
```http
GET /v1/admin/audit/export/fraud-summary
```

**Response:** CSV file download

#### CBN-F-102 Report
```http
POST /v1/admin/cbn/report
```

---

### Chargeback Management

#### File Chargeback
```http
POST /v1/admin/chargebacks?transaction_id=TXN_123&card_scheme=mastercard&reason_code=4837&amount=50000
```

#### List Chargebacks
```http
GET /v1/admin/chargebacks?status=FIRST_CHARGEBACK
```

#### Resolve Chargeback
```http
POST /v1/admin/chargebacks/{chargeback_id}/resolve?winner=ISSUER&notes=Customer refunded
```

---

### Mobile SDK

#### SDK Configuration
```http
GET /v1/admin/mobile/config
```

#### Register Device
```http
POST /v1/admin/mobile/register?account_id=ACC001&device_id=DEV123&os_type=android
```

#### Mobile Stats
```http
GET /v1/admin/mobile/stats
```

---

### Biometrics

#### Verify Voice
```http
POST /v1/admin/biometrics/voice/verify?account_id=ACC001
```

#### Verify Fingerprint
```http
POST /v1/admin/biometrics/fingerprint/verify?account_id=ACC001
```

#### Verify Face ID
```http
POST /v1/admin/biometrics/face/verify?account_id=ACC001
```

---

### API Gateway

#### Gateway Metrics
```http
GET /v1/admin/gateway/metrics
```

#### Generate JWT Token
```http
POST /v1/admin/gateway/token?bank_code=zenith&role=analyst&tier=premium
```

---

### Bank Management

#### Register Bank
```http
POST /v1/tenant/banks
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

#### Get Referrals
```http
GET /v1/tenant/cases/referrals?direction=received
```

---

## WebSocket

### Real-time Alerts

Connect to `/ws/alerts` for real-time fraud notifications.

```javascript
const ws = new WebSocket('ws://localhost:8010/ws/alerts');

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

---

## Rate Limits

| Tier | Limit |
|------|-------|
| Free | 60/minute |
| Standard | 300/minute |
| Premium | 1000/minute |
| Unlimited | No limit |

