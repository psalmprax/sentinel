# SentinelNG: stop scams before the money leaves, and get it back when it does

**For:** heads of fraud and payments at banks, microfinance banks, mobile-money operators and fintechs,
starting with fast-payment markets in Africa.

## The problem

Authorised push-payment scams beat card-era fraud systems. The customer approves the payment themselves,
coached by someone on the phone, and the money passes through mule accounts at other banks or wallets within
minutes, over instant rails such as NIP, GhIPSS, M-Pesa, PayShap, PI-SPI, Pix or UPI. Generic global models
see little of this traffic, few local scam scripts and none of your neighbours' mule accounts.

## What SentinelNG does differently

- **Built for instant-payment scams.** It scores every payment in milliseconds, and it reads the signs of a
  coached payment: scam wording in references, payee-name mismatch, remote-access apps, SIM swaps and
  receiving accounts that behave like mules.
- **Guards the receiving side too.** It spots mule farms at account opening (one device or phone behind many
  identities, using your country's national ID: BVN or NIN, Ghana Card, Kenyan ID, South African ID, CPF and
  others) and new accounts suddenly collecting from strangers. It can restrict debits (Post-No-Debit in
  Nigeria) so the money stays recoverable.
- **Shares intelligence across banks, not data.** Member banks share confirmed mule accounts, devices and
  phone numbers as keyed hashes, with phone numbers in international form so a report from a bank in another
  country still matches. Disputes and retraction are built in, so a mistaken report stops hurting an innocent
  customer everywhere.
- **Gets money back.** When a payment is confirmed as a scam, SentinelNG traces it and asks each member bank it
  reached to hold what is left. It reports your recovery rate, not just alerts.
- **Speaks to customers in their language.** Scam-specific warnings in English, Pidgin, Yoruba, Hausa, Igbo,
  French, Portuguese, Spanish, Swahili, Arabic and Hindi, in the app, by SMS and over USSD, sized for each
  script's SMS limit. A/B tests show which wording actually stops scams. (Translations are drafts until your
  own native speakers review them.)
- **Fits your bank and your regulator.** Jurisdiction packs for Nigeria, Ghana, Kenya, South Africa, the
  UEMOA states, the EU, UK, US, India and Brazil set the currency, rails, thresholds and filing format (goAML,
  FinCEN SAR, STR worksheets). You can self-host it with your data staying in-country, connect it to your
  own core banking interface through a mapping file, and get SDKs in nine languages. Every decision comes
  with plain-language reasons.

## The offer: a 90-day shadow pilot

Nothing changes for your customers. SentinelNG scores the same payments as your current system, and at week
12 you receive a side-by-side report on your own traffic: **fraud caught and fraud value caught at the same
alert volume**, false alerts, latency, and what each system caught that the other missed, with a statistical
test. Success criteria are agreed and written down before day one.

**What we need from you:** API access to payment events, a read-only path to customer profiles, weekly
exports of your current system's decisions and confirmed outcomes, and a few hours a week from two fraud
analysts.

**What you keep:** the comparison report, whatever the result.

## Regional notes

- **Nigeria:** NIBSS BVN checks and NIP session IDs; CBN instant-payment limits are in the `ng` pack.
- **Ghana:** Ghana Card identities; CTRs from GH¢50,000 to the FIC via goAML.
- **Kenya:** M-Pesa and PesaLink references; goAML filings to the Financial Reporting Centre.
- **South Africa:** 13-digit SA IDs checked by Luhn; PayShap references; cash threshold reports above
  R49,999.99 via goAML.
- **UEMOA:** one pack for the eight states and the XOF; PI-SPI references; warnings in French.
- Thresholds in every pack are starting values for your compliance team to confirm.
