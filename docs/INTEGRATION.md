# SentinelNG Integration Guide

This guide explains how to integrate SentinelNG with your bank's core banking systems.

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
