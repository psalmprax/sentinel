# SentinelNG ML Guide

Guide to the machine learning pipeline, model training, and dynamic scoring.

---

## Overview

SentinelNG uses a **hybrid scoring architecture**:

```
Transaction → Feature Extraction (35 features)
                    │
           ┌───────┴───────┐
           ▼               ▼
      ML Model (70%)  Rule Flags (10%)
           │               │
           └───────┬───────┘
                   │
            Context Boosts (20%)
           (KYC + Geo + Merchant)
                   │
                   ▼
           Final Score (0-100)
```

---

## Feature Categories

### 1. Transaction Features (9)
- `amount`, `amount_log`, `amount_normalized`
- `is_round_amount`, `is_small_test`, `is_large`
- `channel_code`, `is_card_not_present`, `currency_risk`

### 2. Temporal Features (9)
- `hour_of_day`, `hour_sin`, `hour_cos` (cyclical encoding)
- `day_of_week`, `is_weekend`, `is_night`
- `is_business_hours`, `is_month_end`, `is_month_start`

### 3. Behavioral Features (7)
- `withdrawal_deposit_ratio`, `projected_ratio_after_txn`
- `is_ratio_spike`, `amount_deviation_from_avg`
- `account_status_risk`, `is_dormant_account`, `is_high_velocity`

### 4. Geographic Features (6)
- `has_location`, `has_ip`, `ip_changed`
- `is_cross_border`, `distance_from_home_km`, `regional_risk_score`

### 5. Device Features (5)
- `has_imei`, `has_device_fp`
- `imei_changed`, `device_changed`, `both_device_and_ip_changed`

### 6. Network Features (4)
- `is_self_transfer`, `is_new_recipient`
- `has_terminal`, `is_blacklisted_terminal`

---

## Ensemble Model Architecture

| Model | Weight | Purpose |
|-------|--------|---------|
| XGBoost/GradientBoosting | 40% | Primary – highest individual accuracy |
| Random Forest (50 stumps) | 25% | Decorrelated from boosting for diversity |
| Neural Network (2-layer MLP) | 25% | Captures non-linear interactions |
| Logistic Regression | 10% | Stable linear baseline |

**Consensus Levels:**
- `UNANIMOUS_FRAUD` — All 4 models agree: fraud
- `STRONG_FRAUD_SIGNAL` — 3 of 4 models agree
- `MIXED_SIGNAL` — 2 of 4 models agree
- `UNANIMOUS_LEGITIMATE` — All models agree: safe

---

## Training

### Bootstrap with Synthetic Data

```bash
curl -X POST "http://localhost:8010/v1/admin/ml/train?n_samples=50000" \
  -H "X-Sentinel-Key: your_key"
```

### Train Ensemble

```bash
curl -X POST "http://localhost:8010/v1/admin/ml/ensemble/train?n_samples=50000" \
  -H "X-Sentinel-Key: your_key"
```

### Synthetic Data Generator

Generates realistic labeled data across 6 fraud types:

| Fraud Type | Key Patterns |
|-----------|--------------|
| Account Takeover | Device/IP change, night hours, high amount |
| Card Fraud | Small test transactions, new device |
| Mule Transfer | High velocity, new recipient, round amounts |
| Insider Threat | Account under investigation, elevated status |
| Social Engineering | Dormant account reactivation, non-business hours |
| SIM Swap | IMEI change, IP change, cross-border |

Fraud prevalence is set to **3%** — matching real Nigerian banking fraud rates.

---

## Real-Time Retraining

The `realtime_trainer.py` module provides continuous model improvement:

1. **Labeled data sources**: Analyst resolutions, claim outcomes, 3DS failures
2. **Buffer threshold**: Retrains when 5,000 labeled samples accumulate
3. **Champion-Challenger**: New model only deployed if F1 improves ≥0.5%
4. **Concept Drift Detection**: Emergency retrain if F1 drops >10%

```bash
# Check retraining status
curl http://localhost:8010/v1/admin/ml/retrain/status \
  -H "X-Sentinel-Key: your_key"

# Force retrain
curl -X POST http://localhost:8010/v1/admin/ml/retrain \
  -H "X-Sentinel-Key: your_key"
```

---

## Graph Network Analysis

Detects 6 structural fraud patterns:

| Pattern | Detection | Risk Score |
|---------|-----------|------------|
| Fan-Out | 1 sender → 5+ receivers | Up to 50 |
| Fan-In | 5+ senders → 1 receiver | Up to 50 |
| Mule Chain | A→B→C forwarding ≥80% | Up to 75 |
| Fraud Ring | Circular flow (DFS) | Up to 90 |
| Smurfing | Amounts near ₦5M CBN threshold | Up to 80 |
| Rapid Layering | Multi-hop within 30 min | 60 |

```bash
# Analyze full graph
curl http://localhost:8010/v1/admin/graph/analyze \
  -H "X-Sentinel-Key: your_key"
```

---

## Scoring Thresholds

| Score | Risk Level | Action |
|-------|-----------|--------|
| 85-100 | CRITICAL | BLOCK |
| 70-84 | HIGH | ACCOUNT_FREEZE |
| 50-69 | HIGH | MANUAL_REVIEW |
| 30-49 | MEDIUM | MFA_REQUIRED |
| 15-29 | LOW | MONITOR |
| 0-14 | LOW | APPROVE |
