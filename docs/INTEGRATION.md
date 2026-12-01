# SentinelNG Integration Guide

This guide explains how to integrate SentinelNG with your bank's core banking systems.

---

## Integration at a Glance (For Business Teams)

### What Does "Integration" Mean?

Integration means connecting SentinelNG to your bank's existing computer systems. Think of it like adding a security checkpoint - every time a customer makes a transaction, it passes through SentinelNG first.

### Why Integration Matters

| Integration Type | What It Does | Business Benefit |
|-----------------|--------------|------------------|
| Core Banking | Checks every transaction | Stop fraud at source |
| Channel (ATM/POS) | Monitors all channels | Consistent protection |
| Case Management | Workflow for analysts | Faster resolution |
| Federation | Share intel with other banks | Catch cross-bank fraud |

### How Easy Is It?

**Very easy.** There are SDKs in 9 programming languages. Your IT team just needs to:

1. Add our SDK to your code (like adding any library)
2. Call our scoring API when a transaction happens
3. Handle the response (approve/deny/review)

**Average integration time:** 2-3 weeks for a major bank

### SDKs Available

We speak every language your developers might need:

| Language | Use Case |
|----------|----------|
| Python | AI/ML systems, data science |
| Go | High-performance microservices |
| Java | Enterprise banking systems |
| JavaScript | Web applications |
| C++ | Legacy systems |
| Rust | High-speed trading |
| PHP | Web applications |
| Dart/Flutter | Dart services and Flutter back-office tools |
| .NET | Microsoft ecosystem |

Every SDK has the same calls (names follow each language's style; CI runs each one against a live API):

| Call | Endpoint | Key needs |
|---|---|---|
| score transaction | `POST /v1/score` | score |
| authorize | `POST /v1/authorize`: ALLOW, STEP_UP (with the methods still safe) or DENY before a login or a sensitive change | score |
| session check | `POST /v1/auth/session-check`: takeover risk; report login outcomes here | score |
| score cross-border | `POST /v1/cross-border/score` | score |
| report staff activity | `POST /v1/staff-activity` | write |
| insider score / insider leads / open insider case | `GET /v1/insider-score/{staff}`, `GET /v1/insider-leads`, `POST /v1/insider-score/{staff}/case` | admin |

Keys are server-side secrets: call SentinelNG from the bank's back end, never from an app on a customer's phone.

---

## Integration Overview

SentinelNG provides REST APIs that can be integrated into your existing banking infrastructure.

```
┌─────────────────────────────────────────────────────────────────┐
│                     Your Bank Systems                           │
│                                                                  │
│  ┌─────────────┐    ┌─────────────┐    ┌─────────────┐        │
│  │Core Banking │────│  Channel    │────│  Fraud      │        │
│  │  System     │    │  (ATM/POS)  │    │  Team       │        │
│  └──────┬──────┘    └──────┬──────┘    └──────┬──────┘        │
│         │                  │                  │                │
│         └──────────────────┼──────────────────┘                │
│                            │                                   │
│                            ▼                                   │
│                 ┌─────────────────────┐                       │
│                 │   SentinelNG API    │                       │
│                 │   (Integration)     │                       │
│                 └─────────────────────┘                       │
└─────────────────────────────────────────────────────────────────┘
```

---

## Integration Points

### 1. Transaction Authorization

Integrate fraud scoring into your transaction authorization flow.

#### Flow

```
1. Customer initiates transaction
         │
         ▼
2. Your core banking sends request to SentinelNG
         │
         ▼
3. SentinelNG returns risk score & action
         │
         ▼
4. Your system approves/blocks based on action
```

#### Example Integration (Python)

```python
import requests

SENTINEL_API = "https://api.sentinelng.com"
API_KEY = "sk_your_key"

def score_transaction(transaction_data):
    response = requests.post(
        f"{SENTINEL_API}/v1/score",
        json=transaction_data,
        headers={"X-Sentinel-Key": API_KEY}
    )
    
    result = response.json()
    
    # Take action based on recommendation
    if result["recommended_action"] == "BLOCK":
        decline_transaction(transaction_data, "FRAUD_DETECTED")
    elif result["recommended_action"] == "MFA":
        require_additional_verification(transaction_data)
    else:
        approve_transaction(transaction_data)
    
    return result
```

#### Example Integration (Java)

```java
import okhttp3.*;

public class SentinelClient {
    private final OkHttpClient client = new OkHttpClient();
    private static final String API_URL = "https://api.sentinelng.com/v1/score";
    
    public RiskAssessment scoreTransaction(Transaction txn) {
        RequestBody body = RequestBody.create(
            MediaType.parse("application/json"),
            toJson(txn)
        );
        
        Request request = new Request.Builder()
            .url(API_URL)
            .addHeader("X-Sentinel-Key", API_KEY)
            .post(body)
            .build();
        
        return parseResponse(client.newCall(request).execute());
    }
}
```

---

### 2. Real-time Alerts (WebSocket)

Receive fraud alerts in real-time.

```javascript
const ws = new WebSocket('wss://api.sentinelng.com/ws/alerts');

ws.onopen = () => {
  console.log('Connected to SentinelNG alerts');
};

ws.onmessage = (event) => {
  const alert = JSON.parse(event.data);
  
  switch(alert.type) {
    case 'FRAUD_ALERT':
      notifyFraudTeam(alert);
      freezeAccount(alert.account_id);
      break;
    case 'HIGH_RISK_TRANSACTION':
      requireMFA(alert.transaction_id);
      break;
  }
};
```

---

### 3. Webhook Notifications

Receive HTTP callbacks for important events.

```python
from flask import Flask, request, jsonify

app = Flask(__name__)

@app.route('/webhook', methods=['POST'])
def handle_webhook():
    payload = request.json
    
    event_type = payload.get('event_type')
    
    if event_type == 'FRAUD_ALERT':
        # Handle fraud alert
        log_fraud_alert(payload)
        notify_investigators(payload)
    
    elif event_type == 'CASE_RESOLVED':
        # Update case status
        update_case_in_system(payload)
    
    return jsonify({'status': 'received'})
```

---

### 4. Batch Processing

For high-volume transaction analysis.

```python
import requests

def batch_score_transactions(transactions):
    response = requests.post(
        f"{SENTINEL_API}/v1/batch/score",
        json={"transactions": transactions},
        headers={"X-Sentinel-Key": API_KEY}
    )
    return response.json()["results"]
```

---

## Integration Checklist

### Pre-Integration

- [ ] Register for SentinelNG account
- [ ] Get API credentials (API key)
- [ ] Review API documentation
- [ ] Set up webhook endpoints (optional)

### Technical Integration

- [ ] Implement transaction scoring API
- [ ] Handle risk actions (APPROVE/BLOCK/MFA/REVIEW)
- [ ] Set up real-time alerts (WebSocket/Webhook)
- [ ] Implement case management (optional)
- [ ] Set up claims handling (optional)

### Testing

- [ ] Test with sandbox environment
- [ ] Verify error handling
- [ ] Test timeout scenarios
- [ ] Load test integration
- [ ] Test failover scenarios

### Production

- [ ] Move to production API endpoint
- [ ] Configure rate limits
- [ ] Set up monitoring/alerting
- [ ] Document runbooks
- [ ] Train operations team

---

## API Response Handling

### Action Mapping

| SentinelNG Action | Your System Action |
|------------------|-------------------|
| `APPROVE` | Process transaction normally |
| `BLOCK` | Decline transaction |
| `MFA_REQUIRED` | Trigger step-up authentication |
| `ACCOUNT_FREEZE` | Freeze account & alert fraud team |
| `MANUAL_REVIEW` | Queue for analyst review |

### Error Handling

```python
def safe_score_transaction(txn_data, max_retries=3):
    for attempt in range(max_retries):
        try:
            return score_transaction(txn_data)
        except requests.exceptions.Timeout:
            if attempt == max_retries - 1:
                # Default to review on timeout (fail-secure)
                return {"recommended_action": "MANUAL_REVIEW"}
        except requests.exceptions.ConnectionError:
            log_error("SentinelNG unavailable")
    
    return {"recommended_action": "MANUAL_REVIEW"}
```

---

## Configuration

### Recommended Timeouts

| Operation | Timeout |
|-----------|---------|
| Transaction Scoring | 500ms |
| Investigation | 2s |
| Batch Processing | 30s |

### Rate Limits

| Plan | Requests/Minute |
|------|----------------|
| Starter | 100 |
| Professional | 1,000 |
| Enterprise | 10,000+ |

---

## NIBSS Integration Guide

SentinelNG is designed to integrate seamlessly with NIBSS (Nigerian Interbank Settlement Scheme), enhancing fraud detection capabilities while respecting NIBSS's role in the national payment ecosystem.

### Integration Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                    Nigerian Payment Ecosystem                        │
├─────────────────────────────────────────────────────────────────────┤
│                                                                      │
│   Bank Channel ──► SentinelNG ──► NIBSS ──► Destination Bank         │
│   (Mobile/Web)    (Fraud Scoring)   (Routing)    (Settlement)       │
│                                                                      │
└─────────────────────────────────────────────────────────────────────┘
```

### NIBSS Integration Points

#### 1. BVN Verification

SentinelNG integrates with NIBSS BVN API for identity verification:

```python
from app.bvn_adapter import BVNVerifier

bvn_verifier = BVNVerifier()

async def verify_bvn(bvn_number: str, bio_data: dict):
    """Verify BVN against NIBSS with biometric matching."""
    result = await bvn_verifier.verify(
        bvn=bvn_number,
        fingerprint=bio_data.get("fingerprint"),
        face=bio_data.get("face")
    )
    
    if result.is_verified:
        # Link BVN to account
        await link_bvn_to_account(result.bvn_details)
    
    return result
```

#### 2. NIBSS Fraud Database Lookup

Check transactions against NIBSS fraud intelligence:

```python
from app.nibss_fraud_db import NIBSSFraudDB

fraud_db = NIBSSFraudDB()

async def check_nibss_blacklist(account_id: str) -> FraudCheckResult:
    """Check if account is flagged in NIBSS fraud database."""
    result = await fraud_db.lookup(
        account=account_id,
        include_history=True  # Get fraud history
    )
    
    if result.is_blacklisted:
        # Apply enhanced scrutiny
        return FraudCheckResult(
            risk_factor="NIBSS_BLACKLIST",
            score=100,
            action="BLOCK"
        )
    
    return result
```

#### 3. Transaction Notification to NIBSS

Report suspicious transactions to NIBSS:

```python
from app.nibss_reporter import NIBSSReporter

reporter = NIBSSReporter()

async def report_to_nibss(transaction: Transaction, reason: str):
    """Report suspicious transaction to NIBSS fraud intelligence."""
    await reporter.submit_suspicious_activity(
        transaction_id=transaction.transaction_id,
        amount=transaction.amount,
        parties={"sender": transaction.sender_id, "receiver": transaction.receiver_id},
        suspicion_reason=reason,
        bank_code="058"  # Your bank code
    )
```

#### 4. NIBSS NIP Integration

For Instant Payments (NIP) transactions:

```python
from app.nip_adapter import NIPAdapter

nip_adapter = NIPAdapter()

async def score_nip_transaction(nip_message: NIPMessage) -> RiskAssessment:
    """Score NIP transaction before submission to NIBSS."""
    # Convert NIP message to SentinelNG format
    txn = Transaction(
        transaction_id=nip_message.rrn,
        sender_id=nip_message.sender_account,
        receiver_id=nip_message.recipient_account,
        amount=nip_message.amount,
        channel="NIP",
        location=nip_message.sender_location,
        timestamp=nip_message.transaction_time
    )
    
    # Get risk score
    score = await scorer.calculate_risk(txn)
    
    # Return recommendation
    return RiskAssessment(
        transaction_id=txn.transaction_id,
        risk_score=score.risk_score,
        recommended_action=score.recommendation,
        flags=score.flags
    )
```

### Configuration

```yaml
# NIBSS Integration Configuration
nibss:
  # BVN API (NIBSS Production)
  bvn_api_url: "https://api.nibss.gov.ng/bvn"
  bvn_api_key: "${NIBSS_BVN_API_KEY}"
  
  # Fraud Database
  fraud_db_url: "https://fraud.nibss.gov.ng/api"
  fraud_api_key: "${NIBSS_FRAUD_API_KEY}"
  
  # NIP Gateway
  nip_gateway_url: "https://nip-gateway.nibss.gov.ng"
  bank_code: "058"
  
  # Retry Configuration
  timeout_seconds: 5
  max_retries: 3
```

### Environment Variables

```bash
# NIBSS Credentials
NIBSS_BVN_API_KEY=your_bvn_api_key
NIBSS_FRAUD_API_KEY=your_fraud_api_key
NIBSS_NIP_API_KEY=your_nip_api_key
NIBSS_BANK_CODE=058
```

### What SentinelNG Adds Beyond NIBSS

| NIBSS Provides | SentinelNG Adds |
|---------------|-----------------|
| Basic fraud flags | ML-powered risk scoring |
| BVN verification | Behavioral biometrics |
| Transaction routing | Device fingerprinting |
| Settlement | Impossible travel detection |
| Blacklist lookup | Real-time behavioral analysis |
| | Per-bank custom rules |
| | AI investigation reports |
| | Case management workflow |

---

## Sandbox Testing

Use the sandbox environment for testing:

```
Sandbox API: https://sandbox-api.sentinelng.com
Sandbox Key: sk_sandbox_xxx
```

### Test Scenarios

```python
# Test high-risk transaction
high_risk_txn = {
    "transaction_id": "TXN_TEST_001",
    "sender_id": "ACC_MULE_001",  # Known mule account
    "amount": 5000000,  # Very high amount
    ...
}

# Test social engineering
social_engineering_txn = {
    "transaction_id": "TXN_TEST_002",
    "description": "Urgently need funds",  # Trigger word
    ...
}
```

---

## Monitoring

### Key Metrics to Track

| Metric | Description |
|--------|-------------|
| `sentinel_api_latency` | Time to get risk score |
| `sentinel_api_errors` | Failed API calls |
| `sentinel_block_rate` | % of transactions blocked |
| `sentinel_mfa_rate` | % requiring MFA |

### Example Dashboard Query

```prometheus
# API latency
rate(sentinel_api_duration_seconds_sum[5m]) 
/ rate(sentinel_api_duration_seconds_count[5m])

# Block rate
sum(rate(sentinel_actions_total{action="BLOCK"}[5m])) 
/ sum(rate(sentinel_actions_total[5m]))
```

---

## Support

- **Email**: support@sentinelng.com
- **Slack**: #sentinel-integration
- **Documentation**: docs.sentinelng.com
- **Status**: status.sentinelng.com
