# SentinelNG: stop scams before the money leaves, and get it back when it does

**For:** heads of fraud and payments at Nigerian banks, microfinance banks and fintechs.

## The problem

Authorised push-payment scams beat card-era fraud systems. The customer approves the payment themselves,
coached by someone on the phone, and the money passes through mule accounts at other banks within minutes.
Generic global models see little Nigerian NIP traffic, few Nigerian scam scripts and none of your
neighbours' mule accounts.

## What SentinelNG does differently

- **Built for NIP-speed scams.** It scores every payment in milliseconds, and it reads the signs of a coached
  payment: scam wording in references, payee-name mismatch, remote-access apps, SIM swaps and receiving
  accounts that behave like mules.
- **Guards the receiving side too.** It spots mule farms at account opening (one device or phone behind many
  identities) and new accounts suddenly collecting from strangers. It can restrict debits so the money stays
  recoverable.
- **Shares intelligence across banks, not data.** Member banks share confirmed mule accounts as keyed hashes,
  with disputes and retraction built in, so a mistaken report stops hurting an innocent customer everywhere.
- **Gets money back.** When a payment is confirmed as a scam, SentinelNG traces it and asks each member bank it
  reached to hold what is left. It reports your recovery rate, not just alerts.
- **Speaks to customers in their language.** Scam-specific warnings in English, Pidgin, Yoruba, Hausa and Igbo,
  in the app, by SMS and over USSD. A/B tests show which wording actually stops scams. (Translations are
  reviewed by your own native speakers before use.)
- **Fits your bank.** You can self-host it with your data staying in-country, connect it to your own core
  banking interface through a mapping file, and get SDKs in nine languages. Every decision comes with
  plain-language reasons, and goAML and FinCEN filings are supported.

## The offer: a 90-day shadow pilot

Nothing changes for your customers. SentinelNG scores the same payments as your current system, and at week
12 you receive a side-by-side report on your own traffic: **fraud caught and fraud value caught at the same
alert volume**, false alerts, latency, and what each system caught that the other missed, with a statistical
test. Success criteria are agreed and written down before day one.

**What we need from you:** API access to payment events, a read-only path to customer profiles, weekly
exports of your current system's decisions and confirmed outcomes, and a few hours a week from two fraud
analysts.

**What you keep:** the comparison report, whatever the result.
