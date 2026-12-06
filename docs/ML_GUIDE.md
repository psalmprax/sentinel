# SentinelNG ML guide

SentinelNG decides with rules first and lets a model add to them only once the model has shown, on the
bank's own outcomes, that it catches more fraud than the rules at the same alert volume.

## What the model learns from

`app/model_registry.py` builds the training set from what the bank actually knows:

| Label | Source |
|---|---|
| Fraud (1) | Investigations an analyst confirmed; disputes approved or refunded; recalls for fraud |
| Legitimate (0) | Investigations an analyst dismissed; disputes denied; optionally, payments older than `maturity_days` (30) that were never alerted or disputed |

Unreviewed payments are an *inferred* label, not a confirmed one: fraud is often reported late or never. Each
row records its provenance. Inferred rows can be used for training (`include_unreviewed`), and are always kept
in the hold-out for the second check below.

`GET /v1/admin/models/labels` shows how many labelled outcomes there are, by source. Training refuses to run
with fewer than `MODEL_MIN_LABELS` (200) labelled payments or fewer than twice `MODEL_MIN_TEST_FRAUD` (30)
confirmed frauds.

**Promotion gate.** The newest 25% of matured payments are held out. A model becomes a candidate only if both:

1. **It beats the rules on confirmed outcomes:** at least `MODEL_MIN_TEST_FRAUD` confirmed fraud cases in the
   hold-out, and a PR AUC gain whose 95% bootstrap interval (`MODEL_BOOTSTRAP_ROUNDS`, 500) lies above zero.
2. **It is no worse on all matured payments** (unreviewed counted as legitimate): the interval's lower bound
   must not be below minus `MODEL_NONINFERIORITY_MARGIN` (0.1) times the rules' own PR AUC there, so the
   allowance shrinks as fraud gets rarer. Confirmed outcomes are mostly payments the rules alerted on plus
   disputed misses, so on them alone a model that ranks *against* the rules can look better; this check stops
   it, with common and with rare fraud (`test_a_model_ranking_against_the_rules_is_not_promoted`). It leans
   the other way: fraud nobody reported counts as legitimate there, so a model that finds it is penalised.

The bootstrap resamples receiving accounts, not single payments: fraud comes in rings and campaigns, and
resampling rows would make the interval too narrow. Each resample re-weights rankings sorted once, so 500
rounds over 200,000 held-out payments take about 5 seconds. Both intervals, the reason and the alert-volume metrics
over all held-out payments are stored with the model (`metrics.gate`, `metrics.all_matured`). Promotion reads
the recorded gate, whatever the model's status says later; overriding it (`force=true`) is recorded as forced.

**Known limits.** Retraining until a model passes is not counted against it (each attempt is a fresh test
at 95%). The hold-out is one time window; a model can pass on a quiet quarter.

**Features** are the decision's own reason codes (points per signal), plus amount (in the reporting
currency), hour and channel. Serving computes them the same way from the live reasons, so there is no
training/serving skew. Adding a new detection automatically gives the model a new feature.

## Training and evaluation

```http
POST /v1/admin/models/train?days=180
```

- **Algorithm:** gradient-boosted trees: XGBoost, or scikit-learn's histogram gradient boosting when XGBoost
  isn't installed. Class imbalance is weighted.
- **Evaluation is out-of-time:** the newest 25% of labelled payments are held out, as they would be in
  production.
- **The candidate is compared with the rules** on that hold-out by:
  - ROC AUC;
  - PR AUC;
  - fraud caught at the rules' alert volume.
- A candidate that doesn't beat the rules on PR AUC, or whose hold-out has too few frauds to tell, is stored
  as `rejected`.

## Promotion and serving

```http
POST /v1/admin/ml/shadow-replay           # replay stored history with the candidate; compare decisions
POST /v1/admin/models/{version}/promote   # in production, by someone other than the person who trained it
POST /v1/admin/models/{version}/retire
```

- **Signing.** Every model is signed (HMAC with `MODEL_SIGNING_KEY`, outside the database) and the loader
  refuses a model whose signature doesn't verify (`app/artifact_signing.py`).
- **Shared storage.** The model bytes live in the database, so every replica serves the same model.
- **Blending.** The champion's fraud probability is blended into the score when the `ml_enabled` rule is on,
  with weight `ml_blend_weight` (0.3). The decision then carries an `ML_MODEL_SIGNAL` reason with the model
  version.
- **Drift.** Monitoring compares live feature distributions with the training reference
  (`app/drift_monitor.py`, `/v1/admin/drift`).

## Before a bank has outcomes

A new deployment has no labels, so it runs on rules alone. Labels accumulate as analysts resolve
investigations and disputes. A pilot can load history and outcomes up front (`/v1/pilot`, see
[pilot/RUNBOOK.md](pilot/RUNBOOK.md)), and `scripts/benchmark.py` measures detection against the bank's
incumbent system on that history ([BENCHMARK.md](BENCHMARK.md)).

Public datasets help develop and test the pipeline, but they say little about a given bank's fraud. See
[ML_MODELS.md](ML_MODELS.md).

## Network analysis

Graph patterns run per bank over stored payments:
- fan-in and fan-out;
- mule chains;
- rings;
- smurfing;
- rapid layering;
- communities found by label propagation.

They run per request (`GET /v1/admin/graph/analyze`), and the investigator uses the same per-bank graph.
