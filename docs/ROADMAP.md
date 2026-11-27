# SentinelNG Roadmap

> **Historical document.** Written for an earlier version and kept for the record; it does not describe the current system. For what exists now see [MODULES.md](MODULES.md), [USE_CASES.md](USE_CASES.md) and the [CHANGELOG](CHANGELOG.md).

Strategic roadmap to push ML/AI capabilities from 87% → 95%.

---

## Current Score: 87/100

| Category | Current | Target |
|----------|---------|--------|
| Core Fraud Detection | 92% | 95% |
| ML/AI Sophistication | 78% | 95% |
| Multi-Bank Federation | 92% | 95% |
| Production Hardening | 78% | 90% |
| Authentication | 82% | 90% |
| Compliance | 85% | 95% |

---

## Phase 1: Data Pipeline & Feature Store (Month 1–3)

| Task | Priority | Status |
|------|----------|--------|
| Feature store with versioning | HIGH | ✅ `feature_store.py` |
| Bank data partnership agreements | HIGH | ⬜ Needs BD team |
| Federation data aggregation pipeline | HIGH | ✅ Kafka adapter built |
| Investigation feedback loop (labels) | HIGH | ✅ `realtime_trainer.py` |
| Data quality monitoring | MEDIUM | ⬜ |

**Deliverable**: Production feature store + first bank data partnership

---

## Phase 2: Advanced Models (Month 4–6)

| Task | Priority | Status |
|------|----------|--------|
| LSTM temporal sequence model | HIGH | ✅ `lstm_model.py` |
| Transformer attention model | HIGH | ⬜ Needs GPU |
| Graph Neural Network (GNN) | MEDIUM | ⬜ Needs GPU |
| Pre-train on IEEE-CIS dataset | MEDIUM | ⬜ Needs GPU |
| Transfer learning pipeline | MEDIUM | ⬜ |

**Deliverable**: LSTM in production, Transformer prototype on GPU

**Investment**: GPU infrastructure (NVIDIA T4/A10G ~$2K/month)

---

## Phase 3: Online Learning & Monitoring (Month 7–9)

| Task | Priority | Status |
|------|----------|--------|
| Online learning from Kafka stream | HIGH | ✅ `realtime_trainer.py` |
| Concept drift detection | HIGH | ✅ Built-in |
| Champion-challenger A/B testing | HIGH | ✅ `ab_testing.py` |
| Model performance dashboards | MEDIUM | ⬜ |
| Automated retraining triggers | MEDIUM | ✅ Buffer-based |

**Deliverable**: Automated model lifecycle management

---

## Phase 4: Biometrics & Advanced Detection (Month 10–12)

| Task | Priority | Status |
|------|----------|--------|
| Behavioral biometrics (keystroke) | HIGH | ✅ `biometric_adapter.py` |
| Voice biometric integration | MEDIUM | ✅ Hooks built |
| Advanced device fingerprint (canvas) | MEDIUM | ✅ `device_fingerprint_v2.py` |
| BVN biometric verification (live) | HIGH | ⬜ Needs NIBSS partnership |
| Graph Neural Network fraud rings | HIGH | ⬜ Needs GPU |

**Deliverable**: Full biometric suite + GNN fraud ring detection

---

## Key Investments Required

| Category | Cost Estimate | Timeline |
|----------|--------------|----------|
| **Bank data partnerships** | Legal/BD costs | Month 1–3 |
| **ML engineers** (2x) | ~$120K/year each | Month 1+ |
| **GPU compute** (2x T4) | ~$4K/month | Month 4+ |
| **NIBSS BVN integration** | Partnership fees | Month 10+ |
| **PCI-DSS certification** | ~$50K audit | Month 6+ |
| **ISO 27001** | ~$30K audit | Month 9+ |

---

## Score Projection

```
Month 0 (Today):    87/100  ← Current
Month 3:            89/100  ← Feature store + data pipeline
Month 6:            91/100  ← LSTM/Transformer + GPU
Month 9:            93/100  ← Online learning + A/B testing
Month 12:           95/100  ← Full biometrics + GNN + certifications
```

---

## What Code Can't Fix (The Last 5%)

| Gap | Requirement |
|-----|-------------|
| Global network effects | Decades of data from billions of cards |
| 24/7 SOC with human analysts | Headcount + operations budget |
| <5ms global latency | Private fiber / edge PoPs |
| Regulatory certifications | Audit processes, not code |
| Real-world proven at scale | Time + bank deployments |
