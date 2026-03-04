# SentinelNG ML Models & Datasets Reference

Available fraud detection models, datasets, and integration options.

---

## Available Datasets

### Africa-Specific

| Dataset | Source | Size | Description | SentinelNG Integration |
|---------|--------|------|-------------|----------------------|
| **PaySim** | [Kaggle/UCI](https://www.kaggle.com/datasets/ealaxi/paysim1) | 6.3M transactions | Mobile money fraud simulation modeled after M-Pesa/Paga | ✅ `paysim_loader.py` |
| **BankSim** | University of Valencia | 594K transactions | Bank payment transaction simulation | ⬜ Can adapt PaySim loader |
| **Nigerian Fraud Data** | CBN (restricted) | Unknown | Central Bank of Nigeria internal data | ⬜ Requires eFASS partnership |

### Global Datasets

| Dataset | Source | Size | Use Case |
|---------|--------|------|----------|
| **IEEE-CIS Fraud Detection** | [Kaggle](https://www.kaggle.com/c/ieee-fraud-detection) | 590K transactions | Card-not-present fraud (Vesta Corp) |
| **Credit Card Fraud** | [Kaggle/ULB](https://www.kaggle.com/datasets/mlg-ulb/creditcardfraud) | 284K transactions | European bank PCA-transformed features |
| **Synthetic Financial (PaySim)** | [Kaggle](https://www.kaggle.com/datasets/ealaxi/paysim1) | 6.3M transactions | Best for African mobile money |
| **Bank Account Fraud (BAF)** | NeurIPS 2022 | 1M accounts | Account opening fraud |
| **Elliptic Bitcoin** | [Kaggle](https://www.kaggle.com/datasets/ellipticco/elliptic-data-set) | 200K transactions | Crypto/blockchain fraud |

---

## Pre-Trained Models

### Open Source

| Model/Framework | Type | Strength | SentinelNG Integration |
|----------------|------|----------|----------------------|
| **H2O AutoML** | AutoML (GBM, XGBoost, DRF, GLM, DL, Stacked) | Automatic model selection, best-in-class accuracy | ✅ `h2o_adapter.py` |
| **scikit-learn GradientBoosting** | GBC | Reliable, well-tested | ✅ `ml_pipeline.py` fallback |
| **XGBoost** | Gradient boosting | Kaggle competition winner | ✅ Primary in `ml_pipeline.py` |
| **LightGBM** | Gradient boosting | Faster than XGBoost, handles categoricals | ⬜ Can add as ensemble member |
| **PyOD** | Anomaly detection | Isolation Forest, LOF, ECOD | ⬜ Complementary approach |

### Enterprise (Licensed)

| Platform | Cost | Notes |
|----------|------|-------|
| Stripe Radar | Per-transaction fee | Closed API, not self-hosted |
| Feedzai | Enterprise license | Used by Citibank, Lloyds |
| SAS Fraud Management | Enterprise license | Legacy, widely deployed |
| FICO Falcon | Enterprise license | Industry standard |
| Mastercard Decision Intelligence | Partnership | Global card network data |

---

## SentinelNG Model Architecture

### Current Ensemble Stack

```
Transaction → Feature Engineering (35 features)
                     │
        ┌────────────┼────────────┐────────────┐
        ▼            ▼            ▼            ▼
   XGBoost/GBC  Random Forest  Neural Net  Logistic
     (40%)        (25%)         (25%)       (10%)
        │            │            │            │
        └────────────┴────────────┴────────────┘
                     │
              Soft Voting (Weighted Average)
                     │
            ┌────────┴────────┐
            ▼                 ▼
    LSTM Sequence Model   H2O AutoML
    (temporal patterns)   (auto-tuned)
                     │
              Final Hybrid Score
```

### Model Hierarchy

| Layer | Model | Role |
|-------|-------|------|
| **L1: Edge** | Go heuristics | Sub-10ms initial filtering |
| **L2: ML Scorer** | XGBoost ensemble | Primary scoring (35 features) |
| **L3: LSTM** | Sequence detector | Temporal pattern detection |
| **L4: Graph** | Network analyzer | Fraud ring / mule chain detection |
| **L5: H2O** | AutoML | Auto-tuned best model selection |
| **L6: LLM** | Gemini | Human-readable investigation narratives |

---

## Training Commands

### Train on PaySim Data
```bash
# Train all models on PaySim mobile money patterns
curl -X POST "http://localhost:8010/v1/admin/ml/paysim/train?n_samples=50000" \
  -H "X-Sentinel-Key: your_key"
```

### Train Ensemble
```bash
curl -X POST "http://localhost:8010/v1/admin/ml/ensemble/train?n_samples=50000" \
  -H "X-Sentinel-Key: your_key"
```

### Train H2O AutoML
```bash
curl -X POST "http://localhost:8010/v1/admin/ml/h2o/train" \
  -H "X-Sentinel-Key: your_key"
```

### Using Real PaySim CSV
```bash
# Download PaySim dataset
kaggle datasets download -d ealaxi/paysim1 -p /tmp/paysim/
unzip /tmp/paysim/paysim1.zip -d /tmp/paysim/

# Set path and train
export PAYSIM_CSV_PATH=/tmp/paysim/PS_20174392719_1491204439457_log.csv
curl -X POST "http://localhost:8010/v1/admin/ml/paysim/train?n_samples=100000"
```

---

## Recommended Approach

### Phase 1: Immediate (Now)
1. ✅ Train on PaySim synthetic data (built-in generator)
2. ✅ Use SentinelNG ensemble (XGBoost + RF + NN + Logistic)
3. ⬜ Install H2O: `pip install h2o` for AutoML

### Phase 2: Short-Term (1-3 months)
1. Download real PaySim CSV from Kaggle
2. Train H2O AutoML for automatic best-model selection
3. Download IEEE-CIS for card fraud patterns
4. Combine PaySim + IEEE-CIS for comprehensive training

### Phase 3: Long-Term (3-12 months)
1. Partner with banks for real transaction data
2. Use federation data across participating banks
3. Build feedback loop from analyst case resolutions
4. Fine-tune models on Nigerian-specific fraud patterns

---

## Integration Example

```python
# Train on PaySim + score with H2O
from app.paysim_loader import train_on_paysim
from app.h2o_adapter import h2o_adapter
from app.ml_pipeline import FEATURE_NAMES

# Step 1: Train on PaySim data
results = train_on_paysim(n_samples=50000)

# Step 2: Train H2O AutoML (if installed)
h2o_adapter.initialize()
h2o_results = h2o_adapter.train(X, y, FEATURE_NAMES, max_runtime_secs=300)

# Step 3: Score a transaction
probability = h2o_adapter.predict_proba(feature_vector, FEATURE_NAMES)
```
