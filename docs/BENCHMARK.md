# Benchmarking detection, and comparing with an incumbent system

"Better than system X" only means something on the **same payments**, at the **same alert
volume**, judged against **confirmed outcomes**. `scripts/benchmark.py` measures exactly that. No
claim about a named vendor (Oracle, or anyone else) is valid until it has been run on a bank's
own data with that vendor's alerts alongside.

## What it measures

| Measure | Meaning |
|---|---|
| Fraud caught (recall) | Share of confirmed fraud the engine alerted on (review, step-up or freeze) |
| Precision | Share of alerts that were fraud |
| False positives per fraud caught | Genuine customers interrupted for every fraud stopped: the usual cost measure |
| Fraud value caught | Share of stolen *money* in alerted payments |
| ROC AUC | How well the score ranks fraud above genuine payments, independent of thresholds |
| Recall at 0.5 / 1 / 2 / 5 % alert rate | Fraud caught if you could only review that share of payments |
| **Recall at the incumbent's alert volume** | The fair head-to-head: Sentinel's top-k payments by score, where k is the number the incumbent alerted on |
| Right when they disagree | On every payment where one system alerted and the other didn't, how often Sentinel matched the confirmed outcome |
| By fraud type | Recall and whether the right typology was named, per `fraud_type` |
| Latency | p50 / p95 / p99 per decision, including storage |

## Running it on a bank's history

```bash
python scripts/benchmark.py --input history.csv --out reports/ --jurisdiction uk
```

The CSV has one row per payment, oldest first, with any of the `/v1/score` fields
(`transaction_id, sender_id, receiver_id, amount, currency, channel, timestamp, description,
sender_name, receiver_name, receiver_country, payee_name_verdict, sender_balance, initiation, …`)
plus:

| Column | Required | Meaning |
|---|---|---|
| `label` | yes | 1 = confirmed fraud or scam (including customer-reported scams and upheld disputes), 0 = genuine |
| `incumbent_alert` | for a comparison | 1 if the current system alerted, held or blocked the payment |
| `incumbent_score` | optional | the current system's score, for its AUC |
| `fraud_type` | optional | the typology code (see SCAM_TYPOLOGIES.md), for per-type results |
| `warmup` | recommended | 1 = replay to build customer history but leave out of the results |

The replay runs on a throwaway database, measures every look-back window from each payment's
own timestamp (`SENTINEL_BENCHMARK_MODE`, refused in production), and never touches live data.

### A fair comparison: the protocol

1. **Data.** 9–12 months of payments: the first 3 as `warmup`, then 6–9 for evaluation. Labels
   must include scams the customer reported later, not only what the incumbent caught (otherwise
   the incumbent is graded on its own alerts).
2. **No tuning on the evaluation months.** Tune rules on a separate validation period, freeze
   them, then run the evaluation once.
3. **Same alert volume.** Compare `sentinel_at_incumbent_alert_volume` with the incumbent's
   recall. An engine that alerts on everything catches everything.
4. **Send what production will send.** Payee names, payee-check results, balances and session
   signals all carry detection. Leave out what the bank won't actually have.
5. **Report uncertainty.** With a few hundred fraud cases, a difference of a few points is noise:
   bootstrap the evaluation rows before claiming a win.

A claim such as "beats the incumbent 95% of the time" should be stated as one of these measures
on that protocol, for example *right on 95% of the payments where the two systems disagree*, or
*catches more fraud at the same alert volume in 95% of bootstrap samples*.

## Public datasets (independent of Sentinel)

```bash
# IBM AMLworld (Kaggle: "IBM Transactions for Anti Money Laundering"), e.g. HI-Small_Trans.csv
python scripts/benchmark.py --amlworld HI-Small_Trans.csv --limit 500000 --out reports/aml
# SAML-D (Kaggle: SAML-D)
python scripts/benchmark.py --samld SAML-D.csv --limit 500000 --out reports/samld
```

Both label laundering per transaction (about 0.1%). The first 20% of the period builds history and
isn't measured (`--warmup-fraction`). They run as an international deployment, in USD for AMLworld
and GBP for SAML-D, with approximate 2022 exchange rates. They measure the anti-money-laundering
side (mules, layering, structuring), not push-payment scams. Replay runs at about 15 ms per
payment, so use `--limit` or a time slice: the full HI-Small set is 5m rows. These files can't be
downloaded from this build environment, so the numbers are yours to produce. Please add them here.

## Synthetic scenarios

```bash
python scripts/benchmark.py --synthetic 10000 --out reports/
```

This generates normal traffic (three months of warm-up history, regular and new payees, large
genuine payments) plus seven scam scenarios, and a rules-only stand-in for a legacy engine
(large amount, burst velocity, "urgent" in the reference). **It checks that each detector works
end to end. It says nothing about real-world rates, and the stand-in is not any vendor's
product.** The scenarios were written by the same team as the detectors.

Result on 10,000 payments (443 fraud), 2.7 after the research round (before it in brackets):

| | Sentinel | Rules-only stand-in |
|---|---|---|
| Alert rate | 6.3% (6.2%) | 3.0% |
| Fraud caught | 69.1% (65.2%) | 6.8% |
| Precision | 48.3% (46.8%) | 10.1% |
| False positives per fraud caught | 1.07 (1.13) | 8.93 |
| Fraud value caught | 93.3% (92.5%) | 37.8% |
| ROC AUC | 0.928 (0.927) | n/a |
| Fraud caught at the stand-in's alert volume | 33.0% | 6.8% |
| Right when the two disagree | 79.5% (78.5%) | |

| Scenario | Caught | Typology named |
|---|---|---|
| Invoice redirection | 100% | 100% |
| "Sent by mistake" reversal | 100% | 100% |
| Safe-account scam | 100% | 100% |
| Money mule cash-out | 100% | 100% |
| Advance fee | 100% | 100% |
| Investment scam (escalating payments) | 54% (45%) | 71% |
| Purchase scam with no tell-tale signal | 2% | 0% |

What it shows, honestly:

* Scams with a **structural** signature (changed bank details, sending on money just received,
  draining the account to a mismatched payee, collection accounts) are caught when the data
  carries the signal.
* **Investment and romance scams** are caught from the third, clearly larger payment, or earlier
  when the reference uses scam wording. The first payments usually look ordinary. Session
  signals (an active call, screen sharing) and consortium reports are what catch them sooner.
* **A purchase scam with nothing unusual about it** is close to undetectable from the payment
  alone. Consortium and receiving-bank (mule) signals are the main defence.
* Most false positives are large genuine payments under the default high-value threshold;
  `ESTABLISHED_PAYEE` lowers them for long-standing payees, and the threshold is the first rule
  to tune per bank.
