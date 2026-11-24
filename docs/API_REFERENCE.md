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
Platform administrators only: a bank's own admin key (one with a tenant) gets 403 here and on
`PATCH /v1/tenant/banks/{bank_code}/status`.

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

### 3-D Secure risk-based authentication

```http
POST /v1/3ds/authentication-risk
```
Called by the issuer's ACS with the EMV 3DS 2.2 AReq data elements (`threeDSServerTransID`, `deviceChannel`,
`acctNumber`, `purchaseAmount`, `purchaseCurrency` as the ISO 4217 numeric code, `purchaseExponent`,
`purchaseDate` as `YYYYMMDDHHMMSS` UTC, `acctInfo`, browser or SDK fields). Returns `transStatus`
(`Y` frictionless, `C` challenge, `R`/`N` refused with `transStatusReason` 11 suspected fraud) with the reason
codes. Needs the `score` permission. Card numbers are pseudonymised with `THREEDS_PAN_KEY` before storage.

---

### Customer profiles (KYC details for filings)

```http
PUT    /v1/admin/customer-profiles                # upsert a JSON list; fields: GET .../schema
GET    /v1/admin/customer-profiles/schema
GET    /v1/admin/customer-profiles/{account_id}
DELETE /v1/admin/customer-profiles/{account_id}
```
Names, addresses, birth dates, tax and ID numbers of the bank's own customers, sealed with AES-256-GCM
(`CUSTOMER_DATA_KEYS`, rotatable). goAML and FinCEN exports use them for subjects who are the bank's customers.
`GET /v1/admin/regulatory/export?format=fincen` answers **422** with a list of problems when the batch would
fail BSA E-Filing's checks (TINs, required parties, dates, ZIP and state, narrative), and 503 when the filer
settings (`FINCEN_*`) are incomplete in production.

---

### Model deployment

```http
GET  /v1/admin/model-artifacts?name=
POST /v1/admin/model-artifacts/{record_id}/submit
POST /v1/admin/model-artifacts/{record_id}/approve      # a different person from the submitter in production
POST /v1/admin/model-artifacts/{record_id}/reject
POST /v1/admin/model-artifacts/{record_id}/deploy       # atomic swap; every worker reloads it
POST /v1/admin/model-artifacts/{record_id}/retire
GET  /v1/admin/model-artifacts/{record_id}/verify-integrity
```

---

### Webhooks

```http
GET    /v1/admin/webhooks
POST   /v1/admin/webhooks            # {"name": "...", "url": "https://...", "events": ["risk.alert", "hold.decided"]}
DELETE /v1/admin/webhooks/{webhook_id}
```
Each delivery carries `X-Sentinel-Signature: t=<unix time>,v1=<HMAC-SHA256 of "t.body">` with the secret returned
at registration; reject signatures older than five minutes. Events: `risk.alert`, `hold.decided`,
`investigation.completed`. `X-Sentinel-Delivery` stays the same across retries (1, 5, 30 and 120 minutes), so
deduplicate on it.

---

### Federation (peer banks)

```http
POST /v1/federation/check?bank_code=&account=     # ask the configured peers about one account
GET  /v1/federation/psi/snapshot                  # peer-to-peer, signed
POST /v1/federation/psi/evaluate                  # peer-to-peer, signed
```
Private-set intersection on X25519: a peer learns only whether the account is on the other bank's list.
The `/psi/` routes authenticate the calling bank by its request signature, not by an API key.

---

### Liveness and deepfake checks

```http
POST /v1/identity/liveness/challenge?account_id=
POST /v1/identity/liveness/verify?challenge_id=&payload=&signature=
POST /v1/voice/deepfake-check              # multipart recording
POST /v1/identity/video/deepfake-check     # multipart recording
```
AWS Rekognition Face Liveness and Resemble Detect when configured; without a provider in production they answer
"manual review", never a pass.

---

### Sanctions lists

```http
POST /v1/admin/sanctions/lists/{source}    # multipart: file, plus alt_file and add_file for OFAC
```
For OFAC send `sdn.csv` as `file`, `alt.csv` as `alt_file` and `add.csv` as `add_file` (addresses carry the
countries). Countries are stored as ISO-2 codes so they can be compared with the payment's country.

---

### Consortium network

```http
POST /v1/consortium/network-score              {"entity_type": "account", "value": "..."} -> {score 0-100, reporters}
POST /v1/admin/consortium/disputes             dispute other banks' reports about your own customer
GET  /v1/admin/consortium/disputes?direction=incoming|outgoing&status=
POST /v1/admin/consortium/disputes/{id}/resolve   {"action": "uphold" | "retract"}
POST /v1/consortium/disputes                   peer-to-peer, signed (X-Consortium-Signature)
```
Reports are weighted by confidence, category, age (half-life 90 days) and the reporter's track record. A
disputed report stops counting at the disputing bank at once; a retracted one leaves every member's data at
their next sync.

---

### Inter-bank recall and recovery

```http
POST /v1/admin/recalls                {"transaction_id", "reason", "follow_trace": false}
GET  /v1/admin/recalls?direction=&status=
GET  /v1/admin/recovery/metrics?days=90   confirmed losses, returned (locally and by recall), recovery rate
POST /v1/admin/trace-funds?...&recall_other_banks=true
POST /v1/consortium/recalls           peer-to-peer, signed: hold what is left of a payment that arrived here
POST /v1/consortium/recalls/{message_id}/status   peer-to-peer, signed: what happened to our recall
```
Recall statuses: SENT, DELIVERY_FAILED, RECEIVED, HELD, PARTIALLY_HELD, FUNDS_GONE, NOT_FOUND, RETURNED,
RELEASED. The receiving bank matches the payment by `session_id` (the rail's end-to-end reference: the NIP
session ID, Pix endToEndId, PI-SPI or GIP reference...; see docs/pilot/RUNBOOK.md), otherwise by account,
amount and time; holds never exceed the amount asked for.

---

### Account opening

```http
GET  /v1/identity/id-types                     national IDs accepted, by country, and what is checked
POST /v1/identity/onboard                      {"id_type": "GH_GHANA_CARD", "id_number": "GHA-123456789-0",
                                                "phone", "email", "device_id", "ip_address", "account_id"}
```
`id_type` covers NG_BVN, NG_NIN, GH_GHANA_CARD, KE_NATIONAL_ID, KE_KRA_PIN, ZA_ID, EG_NATIONAL_ID, TZ_NIDA,
RW_NID, UG_NIN, BR_CPF, MX_CURP, US_SSN, UK_NINO, IN_PAN, IN_AADHAAR_REF (an Aadhaar Data Vault reference
key: raw Aadhaar numbers are refused), PK_CNIC, ID_NIK, BD_NID, PASSPORT and NATIONAL_ID_OTHER (both with
`id_country`). Check digits and embedded birth dates are verified where the number has them; others are
format checks. `bvn` alone is still accepted as NG_BVN. A malformed number is a 422. NIBSS verifies BVNs; other
IDs from the pack's own countries go to the pack's identity provider, and foreign IDs are flagged
`IDENTITY_NOT_VERIFIABLE_HERE` without points. The response adds `identity_verified` and `id_type`.

Onboarding also checks for mule-farm patterns (the same identity opening repeatedly,
`IDENTITY_REPEAT_OPENINGS`; one device or phone behind several identities; devices or phones other banks
reported). Identity numbers and phones are kept only as keyed hashes, phones in E.164 form. Pass
`account_id` once the account exists: a risky opening that starts receiving money from strangers raises
`RISKY_OPENING_RECEIVING`, and with the rule `inbound_restrict_enabled` the account is restricted (a debit
restriction: Post-No-Debit in Nigeria) so the money stays recoverable.

---

### Warnings and scam intelligence

```http
GET  /v1/admin/warnings/templates?language=yo     warnings with their SMS and USSD forms
POST /v1/admin/warnings/experiments               {"name", "warning_code", "variants": [{"name": "control"}, {...}]}
GET  /v1/admin/warnings/experiments/{id}/results  cancel rate per wording, fraud after proceeding, p-value
POST /v1/admin/warnings/experiments/{id}/stop
POST /v1/admin/scam-intel/reports                 {"reports": ["what the victim said", ...], "language": "fr"}
GET  /v1/admin/scam-intel/emerging?days=30&language=fr   candidate scam phrases for an analyst
POST /v1/admin/scam-intel/phrases                 {"phrase", "family", "language"}: joins the narrative lexicon
```
`customer_warning` in the score response carries `sms` and `ussd` texts, `sms_encoding` (GSM-7: 160
characters per SMS, 182 per USSD screen; UCS-2: 70 and 80), `direction` (`rtl` for Arabic) and, during an
experiment, `variant`. Languages: en, pcm, yo, ha, ig, fr, pt, es, sw, ar, hi; all but English are drafts
until a native speaker marks them reviewed. French, Portuguese and Spanish SMS drop the accents GSM-7 lacks
(ç, ã, ê...) so they stay one SMS. Reports are mined in their own language: its stop words, and character
n-grams for scripts written without spaces (Thai, Chinese, Japanese, Khmer, Lao, Myanmar).

---

### Core banking mapping

```http
GET  /v1/admin/integrations/core-banking/mapping   operations covered and problems in CORE_BANKING_MAPPING
POST /v1/admin/integrations/core-banking/test      {"operation": "profile" | "contact", "account_id"}
```

---

### Case outcomes and labels

`PATCH /v1/cases/{case_id}` needs `outcome` (`fraud_confirmed`, `legitimate`, `inconclusive`) to resolve or
close a case; it becomes the linked payment's label. `GET /v1/admin/models/labels` shows labels by source and
the label debt (alerts nobody has concluded on).

---

### Pilot

```http
GET  /v1/admin/pilot/readiness                     settings that would reach customers during a shadow pilot
POST /v1/admin/pilot/history                       CSV of past payments (stored, never scored); currency per row
                                                   or default_currency, converted to the reporting currency
POST /v1/admin/pilot/incumbent                     CSV of the current system's decisions
POST /v1/admin/pilot/outcomes                      CSV of confirmed outcomes
GET  /v1/admin/pilot/comparison?days=90&format=json|md   both systems at the same alert volume
```
See docs/pilot/RUNBOOK.md.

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

