# Pilot runbook: SentinelNG beside your current fraud system

A 90-day shadow pilot answers one question with your own data: **at the same number of alerts, does
SentinelNG catch more fraud, and more of the money, than the system you run today?** Nothing changes for
your customers. SentinelNG scores the same payments, and your current system keeps making the decisions.

## Week 0: set up (about 5 working days)

1. **Deploy** in your environment or a dedicated tenancy (`infra/k8s`, or `docker-compose.yml` for a first
   look). Data stays in your network. Choose the jurisdiction pack for your market (`SENTINEL_JURISDICTION`:
   `ng`, `gh`, `ke`, `za`, `uemoa`, `eu`, `uk`, `us`, `in`, `br`, or `intl` with its environment settings).
   The pack sets the reporting currency, regulatory format, payment rails and starting thresholds. Set
   `BANK_COUNTRY` (ISO-2) so local phone numbers are read correctly; it defaults to the pack's first country.
2. **Connect the core banking system** for customer profiles and contact details: copy
   `docs/core-banking/mapping.template.json`, fill in your middleware's paths and field names, set
   `CORE_BANKING_URL` and `CORE_BANKING_MAPPING`, then check with
   `GET /v1/admin/integrations/core-banking/mapping` and `POST /v1/admin/integrations/core-banking/test`.
3. **Make the pilot silent.** `GET /v1/admin/pilot/readiness` lists every setting that would still reach
   customers or other banks (SMS, e-mail, freezes, debit restrictions such as Post-No-Debit in Nigeria,
   consortium sharing). Switch each one
   off until the call returns `"ready_for_shadow": true`. Your channels must not show SentinelNG's warnings or
   act on its holds during the pilot.
4. **Load 90 days of history** with `POST /v1/admin/pilot/history` (CSV; pass `mapping` if your column
   names differ). Each row needs a currency: a `currency` column, or `default_currency` for the whole file.
   Rows in other currencies are converted to the reporting currency at the current published rate
   (`PUT /v1/admin/fx/rates` first); rows with no rate are skipped and listed. Customer profiles, known
   payees and mule checks then work from the first live payment. History is stored, never scored.
5. **Load sanctions lists** (`POST /v1/admin/sanctions/lists/{source}`), as you screen in production.

**Historical comparison without sharing identities.** Export the last 90 days (plus warm-up) as described in
[DATA_SPEC.md](DATA_SPEC.md). Anonymise the file at the bank with `scripts/pilot_anonymise.py`, then run
`scripts/benchmark.py` on it for the head-to-head report. On the synthetic benchmark, detection on the
anonymised file matched the original exactly.

## Weeks 1 to 12: shadow traffic

- Send every payment to `POST /v1/score` as well as to your current system, asynchronously, so a SentinelNG
  delay can never slow a payment. Include `session_id` (the payment rail's end-to-end reference, see the
  table below) and `receiver_bank_code`, which recall and consortium checks need.
- Send each new account opening to `POST /v1/identity/onboard` with its `account_id`, `id_type` and
  `id_number` (`GET /v1/identity/id-types` lists the national IDs accepted and what is checked for each).

| Rail | Send as `session_id` | `receiver_bank_code` |
|---|---|---|
| NIP (Nigeria) | NIP session ID (30 digits) | CBN bank code |
| GhIPSS GIP / mobile money interoperability (Ghana) | GIP transaction reference | GhIPSS bank or MNO code |
| M-Pesa, PesaLink (Kenya) | M-Pesa receipt or PesaLink reference | bank or paybill code |
| PayShap, RTC (South Africa) | end-to-end ID | branch / BIC code |
| PI-SPI (UEMOA) | PI-SPI transaction reference | BCEAO bank code |
| Pix (Brazil) | `endToEndId` (E…) | ISPB |
| UPI, IMPS (India) | UPI transaction ID / RRN | IFSC prefix |
| Faster Payments (UK) | FPS ID | sort code |
| SEPA Instant (EU) | `EndToEndId` / `TxId` | BIC |
| FedNow, RTP (US) | end-to-end ID / IMAD | routing number |

  Recall between member banks matches on this reference first; without it, it falls back to account,
  amount (±1%) and time (±2 hours), which is slower to confirm.
- **Every week:** export your current system's decisions (`transaction_id, alerted, score, latency_ms`) to
  `POST /v1/admin/pilot/incumbent`, and the outcomes confirmed that week (`transaction_id, outcome,
  loss_amount, recovered_amount, confirmed_at`) to `POST /v1/admin/pilot/outcomes`.
- **Analysts:** review a sample of SentinelNG-only alerts and close each case with an outcome. The outcome is
  required, and every one becomes a training label. `GET /v1/admin/models/labels` shows label debt (alerts
  waiting for a conclusion).

## Weeks 4, 8 and 12: compare

`GET /v1/admin/pilot/comparison?days=90&format=md&bank=Your%20Bank` gives the report:

- **Same alert volume.** SentinelNG's highest-scored payments, as many as your system alerted on, so neither
  side wins by alerting more.
- **Fraud caught,** by count and by value, with 95% intervals, and precision and false alerts per fraud caught.
- **What each caught that the other missed.** The McNemar p-value says whether the difference is more than
  chance (under 0.05 is the usual bar). Expect it to need a few dozen confirmed frauds.
- **Latency** of both systems.

Payments with no reported outcome count as legitimate after 30 days (`maturity_days`); younger ones are left
out, because fraud is often reported weeks later. Week-4 numbers are therefore early: judge on week 12.

## What "success" should mean

Agree on it before week 1 and write it down. A typical agreement:

| Measure | Target |
|---|---|
| Fraud value caught at the same alert volume (reporting currency) | at least 20% more than the current system |
| False alerts per fraud caught | no worse than the current system |
| Decision latency, p95 | under 300 ms |
| Statistical test | McNemar p < 0.05 on frauds caught by only one system |

## After the pilot

Switching to live decisions is a rule change, not a migration: turn the settings from step 3 back on, start
with customer warnings and holds on the highest scores, and keep the incumbent running in parallel for a
month. Warnings exist in English, Pidgin, Yoruba, Hausa, Igbo, French, Portuguese, Spanish, Swahili, Arabic
and Hindi; all but English are drafts, and production uses one only after a native speaker on your team
marks it reviewed (`warnings/<language>.json`). Joining the consortium (`CONSORTIUM_*`) adds other members' confirmed mule reports and inter-bank
recall.
