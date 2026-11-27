# Pilot data specification

What a bank exports for a pilot comparison, how to anonymise it before it leaves the bank, and the one
command that produces the comparison report.

## The file

One CSV, one row per payment, covering at least 90 days. Add the 60–90 days before as warm-up rows, so
customers start with history. Column names are the `/v1/score` fields; send every one you have.

| Column | Required | Notes |
|---|---|---|
| `transaction_id` | yes | Unique |
| `sender_id`, `receiver_id` | yes | The same account must carry the same ID wherever it appears, as payer or payee |
| `amount`, `currency` | yes | ISO 4217 currency |
| `channel` | yes | `MOBILE`, `WEB`, `USSD`, `POS`, `ATM`, `SWIFT`, `BANK_TRANSFER` ... |
| `timestamp` | yes | ISO 8601 with time zone |
| `direction` | if inflows are included | `outflow` (our customer pays) or `inflow` (our customer is paid) |
| `label` | yes | `1` confirmed fraud, `0` genuine. Unresolved payments older than 30 days count as genuine |
| `incumbent_alert` | for a head-to-head | `1` if your current system alerted (review, step-up or block), else `0` |
| `incumbent_score` | optional | Your system's score, for a ranking comparison |
| `fraud_type` | optional | Your own fraud category, for recall per type |
| `warmup` | for warm-up rows | `1`: replayed to build history, left out of the metrics |
| `description` | recommended | Narration: scam wording is one of the strongest signals |
| `device_fingerprint`, `ip_address`, `session_id` | recommended | New-device and session checks |
| `sender_name`, `receiver_name` | recommended | Payee-name checks, invoice redirection |
| `receiver_country`, `sender_country` | recommended | Cross-border checks |
| `payee_name_verdict` | if you run name checks | `MATCH`, `CLOSE_MATCH`, `NO_MATCH` |
| `sender_balance`, `terminal_id`, `mcc`, `location`, `branch_id` | optional | |

## Anonymise at the bank

```bash
python3 scripts/pilot_anonymise.py --input history.csv --output history_anon.csv --key-file pilot.key
```

The script uses only the Python standard library, so it runs anywhere without installing SentinelNG.
- **Identifiers** become keyed pseudonyms: accounts, devices, terminals, sessions, phones, transaction IDs and
  names. The same value always gets the same pseudonym.
- **IP addresses** keep their network grouping.
- **Narrations** keep their words, with digits, e-mails and URLs masked.
- **The key** (`pilot.key`) stays at the bank. It maps the report's pseudonyms back to real accounts, and
  without it they can't be reversed.

**Measured on the synthetic benchmark (7,350 payments):** detection on the anonymised file was identical to
the original, with the same recall, the same precision and the same result per fraud type. Two checks read the
name itself and so can't run on an anonymised file: a payee calling itself a bank or a support desk, and
sanctions screening. `--drop-names` and `--drop-narration` remove those columns entirely if your data
protection officer requires it. Dropping names lost invoice-redirection detection (100% to 82%) in the same
test.

## The comparison

```bash
python scripts/benchmark.py --input history_anon.csv --out pilot-report/
```

`pilot-report/report.md` and `report.json` give, for SentinelNG and for your current system on the same
payments:
- fraud caught;
- precision;
- false positives per fraud caught;
- share of fraud value caught;
- recall at fixed alert rates.

The fair head-to-head is SentinelNG's recall when it raises exactly as many alerts as your system did.
Disagreements are listed both ways. The replay runs on a throwaway database. How to read the results:
[../BENCHMARK.md](../BENCHMARK.md).
