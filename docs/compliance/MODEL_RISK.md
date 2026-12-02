# Model risk documentation: draft

**Status: draft for the bank's model risk function.** It follows the usual structure of model risk management
guidance (the US SR 11-7 and the UK PRA SS1/23 are the common references; apply the bank's own policy and any
CBN requirement). SentinelNG's engineering team wrote it from the system as built (2.9.0). Items in brackets
are for the bank's validators.

## 1. Inventory

| Model | Type | Use | Owner |
|---|---|---|---|
| Decision rules (`decisioning.py`, `scorers.py`, tunable rules in `rules_engine.py`) | Expert rules with weighted reason codes | Every payment decision | [Head of Fraud] |
| Outcome-trained classifier (`model_registry.py`) | Gradient-boosted trees (XGBoost; scikit-learn fallback) | Blended into the score when `ml_enabled` is on (weight `ml_blend_weight`, 0.3) | [Model owner] |
| Typology inference (`typologies.py`) | Rule-based mapping of reasons to scam types | Labels in decisions and reports; no effect on the score | [Head of Fraud] |
| Login takeover and step-up (`access_risk.py`) | Expert rules | Step-up and deny decisions for sensitive actions | [Head of Fraud / Security] |
| Insider risk (`insider_risk.py`) | Expert rules, peer comparison | Leads for investigators only | [Internal Audit / Security] |

The legacy model files and their pipeline were removed in 2.10.1; only the champion promoted under
`/v1/admin/models` scores. Their approval records stay in the `model_record` table as model inventory.

## 2. Purpose and limits of use

- **Purpose.** Rank payments by fraud risk so the bank reviews, delays or stops the riskiest, at an alert volume
  its team can handle.
- **Not for** credit decisions, pricing, or any decision about a customer other than a payment or access
  decision.
- **Known limits:**
  - Detection of a new scam pattern depends on rules or labels that capture it.
  - Consortium signals depend on member banks sharing.
  - Session signals depend on the bank's apps sending them.

## 3. Data

- **Training labels:** confirmed fraud and genuine outcomes from the bank's own investigations, disputes and
  recalls (`GET /v1/admin/models/labels` shows the counts by source).
- **Unreviewed payments.** Optionally, payments older than `maturity_days` (30) that were never alerted or
  disputed count as genuine. This assumes undetected fraud is rare; [validators: estimate it].
- **Features:** points per reason code, amount in the reporting currency, hour and channel. The same function
  serves training and live scoring, so there is no training/serving skew.
- **Minimum data:** `MODEL_MIN_LABELS` (200) labelled payments and twice `MODEL_MIN_TEST_FRAUD` (5) confirmed
  frauds, or training refuses to run.

## 4. Methodology and evaluation

- **Out-of-time hold-out:** the newest 25% of labelled payments.
- **Metrics on the hold-out, against the rules alone:**
  - ROC AUC;
  - PR AUC;
  - fraud caught at the rules' alert volume.
- **Promotion gate:** a candidate is stored as `rejected` unless it beats the rules on PR AUC with enough
  hold-out fraud.
- **Before promotion:** shadow replay re-decides stored history with the candidate and compares decisions
  (`/v1/admin/ml/shadow-replay`).
- **Rules:** changes run in shadow first (shadow rule sets), with backtests on stored history
  (`insights.py`).
- **Head-to-head:** against the bank's incumbent system on the same payments and alert volume
  (`scripts/benchmark.py`, [../BENCHMARK.md](../BENCHMARK.md)).

## 5. Controls

| Control | Implementation |
|---|---|
| Four eyes | In production, the person who trained a model cannot promote it |
| Integrity | Models are signed (HMAC-SHA256, `MODEL_SIGNING_KEY`, outside the database); the loader refuses an unverified model |
| Versioning and rollback | Every version kept with metrics, data window and features; retire or re-promote |
| Audit | Promotions and rule changes are in the hash-chained audit log |
| Explainability | Every decision lists its reason codes and points, and the model's contribution as `ML_MODEL_SIGNAL` with the version |
| Degraded operation | Documented policy when dependencies fail (`degraded_mode.py`); decisions marked |

## 6. Monitoring

- **Feature drift (PSI):** against the training reference, `/v1/admin/drift`.
- **Operating metrics:** alert rate, precision on resolved cases, and false positives per fraud caught
  (insights and metrics endpoints).
- [Set thresholds that trigger revalidation, and a review frequency of at least yearly.]

## 7. Known weaknesses and open items

- **No measurement on real data yet.** No model has been trained or evaluated on a bank's real outcomes; the
  first pilot will produce that evidence.
- **Fairness.** Fairness across customer groups hasn't been assessed. Features exclude protected
  characteristics, but location, channel and amount can act as proxies. [Validators: test outcomes by
  region and segment.]
- **Delayed labels.** Fraud found months later is labelled late. The maturity window helps but doesn't remove
  the delay.
- **Rule thresholds** in the jurisdiction packs are starting values for compliance teams to confirm.

## 8. Validation sign-off

| Role | Name | Conclusion | Date |
|---|---|---|---|
| Independent validator | | | |
| Model owner | | | |
| Chief Risk Officer | | | |
