# SentinelNG ML Models Guide

Overview of machine learning components in SentinelNG for fraud detection.

---

## Overview

SentinelNG uses an ensemble of ML models combined with rule-based scoring for comprehensive fraud detection.

---

## Model Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                    Ensemble Scorer                               │
│                                                                  │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐        │
│  │ Rule-Based   │  │   ML Model   │  │  Graph Net   │        │
│  │   Scorer    │  │  (XGBoost)   │  │  (GNN)       │        │
│  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘        │
│         │                  │                  │                  │
│         └──────────────────┼──────────────────┘                  │
│                            ▼                                     │
│                   ┌─────────────────┐                           │
│                   │   Meta-Learner  │                           │
│                   │  (Weighted Avg) │                           │
│                   └────────┬────────┘                           │
│                            ▼                                     │
│                   ┌─────────────────┐                           │
│                   │  Final Risk     │                           │
│                   │     Score       │                           │
│                   └─────────────────┘                           │
└─────────────────────────────────────────────────────────────────┘
```

---

## Model Components

### 1. Rule-Based Scorer

Static rules based on fraud patterns.

**Rules:**
- Amount thresholds
- Velocity checks
- Blacklist matching
- Location risk
- Channel anomalies

### 2. XGBoost Classifier

Gradient boosted trees for transaction classification.

**Features:**
- Transaction amount
- Time of day
- Day of week
- Account age
- Transaction frequency
- Device changes
- Location changes

### 3. Graph Neural Network (GNN)

Detects fraud rings and mule networks.

**Graph Structure:**
```
Account A ──▶ Transaction ──▶ Account B
     │                                     │
     └─────────◀── Transaction ◀─────────┘
```

### 4. Anomaly Detection

Isolation Forest for outlier detection.

---

## Feature Engineering

### Real-Time Features

```python
class FeatureEngine:
    """Extracts features in real-time for ML scoring."""
    
    def extract_features(self, transaction, account_profile):
        features = {
            # Account features
            "account_age_days": self.get_account_age(transaction.sender_id),
            "total_transactions": account_profile.transaction_count,
            "avg_transaction_amount": account_profile.avg_amount,
            
            # Velocity features
            "txn_last_hour": self.get_txn_count_1h(transaction.sender_id),
            "txn_last_day": self.get_txn_count_24h(transaction.sender_id),
            
            # Amount features
            "amount_vs_avg": transaction.amount / account_profile.avg_amount,
            "amount_vs_daily_limit": transaction.amount / account_profile.daily_limit,
            
            # Device features
            "new_device": transaction.device_id != account_profile.last_device,
            "new_location": transaction.location != account_profile.last_location,
            
            # Time features
            "is_night": self.is_night(transaction.timestamp),
            "is_weekend": self.is_weekend(transaction.timestamp),
        }
        return features
```

---

## Model Training

### Training Pipeline

```python
# Training workflow (see ml_pipeline.py)
def train_models():
    # 1. Load historical transactions
    data = load_transactions(start_date="2023-01-01")
    
    # 2. Engineer features
    features = FeatureEngine().extract_all(data)
    
    # 3. Train models
    xgb_model = XGBClassifier().train(features, labels)
    gnn_model = GraphModel().train(graph_data)
    
    # 4. Evaluate
    metrics = evaluate_models(xgb_model, gnn_model)
    
    # 5. Deploy
    deploy_model(xgb_model, version="2.1.0")
```

### Performance Metrics

| Model | Precision | Recall | F1-Score |
|-------|-----------|--------|----------|
| Rule-Based | 0.85 | 0.70 | 0.77 |
| XGBoost | 0.92 | 0.88 | 0.90 |
| GNN | 0.95 | 0.82 | 0.88 |
| Ensemble | **0.94** | **0.91** | **0.92** |

---

## Real-Time Inference

### Scoring Flow

```python
def score_transaction(transaction):
    # Get features
    features = feature_engine.extract_features(transaction, profile)
    
    # Rule-based score
    rule_score = rule_scorer.calculate(transaction)
    
    # ML score (batch for efficiency)
    ml_score = ml_model.predict_proba(features)
    
    # Graph score
    graph_score = gnn_model.predict(transaction.sender_id, transaction.receiver_id)
    
    # Ensemble
    final_score = ensemble.combine(rule_score, ml_score, graph_score)
    
    return final_score
```

---

## Model Versioning

Models are versioned and tracked:

```
models/
├── v1.0.0/
│   ├── xgb_model.json
│   ├── gnn_model.pt
│   └── metadata.json
├── v2.0.0/
│   ├── xgb_model.json
│   ├── gnn_model.pt
│   └── metadata.json
└── production -> v2.0.0/
```

---

## Continuous Learning

### Online Learning

```python
# Update model with new labeled data
def update_model(new_transactions):
    # Get labels (confirmed fraud or not)
    labels = get_labels(new_transactions)
    
    # Incrementally train
    ml_model.partial_fit(new_transactions, labels)
    
    # Monitor drift
    if monitor.detect_drift():
        alert_team()
```

---

## Bias & Fairness

### Mitigation Strategies

1. **Feature Selection** - Avoid discriminatory features
2. **Re-sampling** - Balance fraud vs legitimate
3. **Fairness Constraints** - Equal false positive rates across demographics
4. **Regular Audits** - Quarterly bias reviews

---

## Model Deployment

### A/B Testing

```yaml
apiVersion: serving.kubeflow.org/v1beta1
kind: InferenceService
metadata:
  name: sentinel-ml
spec:
  predictor:
    model:
      modelFormat:
        name: xgboost
      storageUri: "s3://models/sentinel/v2.1.0"
  canaryTrafficPercent: 10
```

---

## Monitoring

### Key Metrics

- **Prediction Distribution** - Ensure no mode collapse
- **Feature Drift** - Monitor feature distribution changes
- **Latency** - P99 should be <20ms
- **Accuracy** - Track precision/recall over time

### Alerting

```prometheus
# Alert on model drift
model_feature_drift > 0.1

# Alert on accuracy drop
model_precision < 0.85
```

---

## Future Enhancements

### Planned Models

1. **Deep Learning** - LSTM for sequence modeling
2. **Transfer Learning** - Pre-trained on global fraud data
3. **Federated Learning** - Train across banks without sharing data
4. **Real-time ML** - Online learning with feedback loops
