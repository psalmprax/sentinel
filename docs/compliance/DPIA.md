# Data privacy impact assessment: draft

**Status: draft for the bank's Data Protection Officer.** SentinelNG's engineering team prepared it from the
system as built (2.9.0). The bank, as data controller, completes the bracketed items, decides the lawful
bases, signs it off and files it.

**Why one is needed.** Fraud scoring evaluates and scores customers, which is profiling. Nigeria Data
Protection Act 2023 (NDPA) section 28 requires a DPIA for high-risk processing. The NDPC's General Application
and Implementation Directive 2025 (GAID), Article 28, makes one mandatory for scoring and profiling and
requires filing it with the Commission; Schedule 4 of the GAID is the template. In the EU and UK, GDPR
Article 35 applies the same way. Structure this draft to the GAID template when filing.

## 1. The processing

| | |
|---|---|
| Purpose | Detect and prevent payment fraud, scams and money laundering; meet AML/CFT reporting obligations; protect customers through warnings and step-up checks |
| Controller | [Bank name], with SentinelNG run in the bank's environment |
| Processor | [Hosting provider, if any]; SentinelNG's vendor, only if it operates the system |
| Data subjects | Customers (payers, payees); counterparties at other banks; the bank's staff (insider risk, if used) |
| Scale | [Payments per day; customers; staff covered] |

## 2. Personal data processed

| Category | Fields | Source | Module |
|---|---|---|---|
| Payment data | Account IDs, amount, currency, time, channel, narration, payee name, bank codes, countries | Core banking / payment switch | `/v1/score` |
| Device and session | Device ID, IP address, session signals (call in progress, remote-access apps, typing rhythm, pasted fields), never keystroke or screen content | Bank's apps via the session SDK | `session_intel.py` |
| Identity at opening | National ID (hashed with `ONBOARDING_HASH_KEY`), phone, e-mail domain, device | Account opening | `onboarding_intel.py` |
| KYC details for filings | Name, date of birth, address, ID numbers | Bank's KYC system | `customer_profiles.py` (sealed with AES-256-GCM) |
| Identifier links | Hashed phone, e-mail and IP (`ENTITY_LINK_PEPPER`) | Derived | `entity_resolution.py` |
| Staff activity | Staff ID, lookups, changes, overrides, exports, timestamps, linked accounts | Core-banking audit log | `insider_risk.py` |
| Outcomes | Case and dispute resolutions | Analysts | `case_management.py`, `claims.py` |

**Special categories** (NDPA section 30): none are collected by design. Narrations and free-text notes could
contain them. [State how analysts are instructed about free text.]

## 3. Lawful basis (the bank decides)

| Processing | Candidate basis (NDPA section 25 / GDPR Art. 6) |
|---|---|
| AML/CFT monitoring and reports (STR, CTR) | Legal obligation (Money Laundering (Prevention and Prohibition) Act 2022; CBN regulations) |
| Fraud and scam prevention on payments | Legal obligation where CBN requires it (instant-payment controls); otherwise legitimate interest, with a legitimate-interest assessment |
| Session signals, device binding | Legitimate interest or contract; [assess whether consent is required for in-app signals] |
| Insider risk on staff | Legitimate interest, with staff informed in the employee privacy notice; [consult HR and staff representatives] |
| Sharing with consortium banks | Legal obligation or legitimate interest; [confirm under CBN rules on fraud information sharing] |

## 4. Automated decisions

- **Decisions.** SentinelNG recommends approve, review, step-up or freeze. A frozen payment or account is
  reviewed by an analyst within the SLA (`investigation_sla_minutes`, default 30).
- **Explanations.** Every decision carries reason codes, so an analyst can explain it. Customers can contest
  through the dispute process (`claims.py`).
- **Insider findings** are leads for an investigator, never automatic action.
- [Describe the bank's human review of automated freezes and how customers are told.]

## 5. Recipients and transfers

- **Inside the bank:** fraud operations, compliance (MLRO), internal audit.
- **Other banks:** consortium indicators are keyed hashes (`consortium.py`), and private set intersection
  never reveals non-matching identifiers (`federation_psi.py`). Recalls share the account and amount needed to
  hold funds.
- **Regulators and FIUs:** goAML reports, filed by the MLRO.
- **Vendors, only when configured:** identity verification, liveness, SIM-swap and chain-analysis providers,
  and an LLM provider for investigation narratives (`SENTINEL_LLM_PROVIDER`; the model is sent reason codes
  and counts, never account numbers or names: `tests/test_investigator_privacy.py`).
- **Cross-border transfer** (NDPA sections 41–43, GAID Schedule 5): only through vendors hosted abroad. [List
  them and their transfer basis.]

## 6. Retention

| Data | Default | Setting |
|---|---|---|
| Scoring records | 5 years | `DATA_RETENTION_DAYS` (1,825) |
| Session signals | 90 days | `SESSION_SIGNAL_RETENTION_DAYS` |
| Login and session-check history | 180 days (covers the device and network memory) | `ACCESS_EVENT_RETENTION_DAYS` |
| Staff activity | 2 years | `STAFF_ACTIVITY_RETENTION_DAYS` (730) |

[Confirm the periods against the MLPPA's record-keeping requirement and CBN rules.]

## 7. Data subject rights

- **Access and export:** `/v1/admin/compliance/subject/{account}`.
- **Erasure:** limited where retention is a legal obligation (AML records).
- **Objection to profiling:** handled by the bank's privacy team.
- [Describe response times and the channel.]

## 8. Risks and measures

| Risk | Measures in the system | Residual |
|---|---|---|
| A genuine customer wrongly blocked | Reason codes; review queue with SLA; dispute process; review thresholds tuned on outcomes; shadow mode for new rules | [Medium: monitor false-positive rate] |
| One bank's data seen by another in a shared deployment | Tenant scoping on every customer table; platform-only admin areas; isolation tests (`test_tenant_isolation_v28.py`, `test_v29_rebuilt_areas.py`) | Low |
| Breach of stored data | TLS between services; KYC profiles encrypted; identifiers hashed with keys outside the database; credentials kept out of logs and URLs | [Depends on hosting controls] |
| Re-identification from hashes | Keyed HMAC with secrets outside the database; 32+ character keys enforced in production | Low |
| Staff surveillance beyond what is needed | Insider risk is opt-in (the bank must send events); admin-only access; evidence-based findings; no automatic action | [Medium: needs staff notice and HR process] |
| Model bias or drift | Outcome-trained models compared with the rules out-of-time; drift monitoring; four-eyes promotion (see [MODEL_RISK.md](MODEL_RISK.md)) | [Assess with fairness review] |
| Excessive retention | Retention job for scoring, session, login and staff data, with legal holds on fraud cases | Low |

## 9. Sign-off

| Role | Name | Decision | Date |
|---|---|---|---|
| Data Protection Officer | | | |
| Chief Risk Officer | | | |
| Head of Fraud | | | |

Filed with the NDPC on [date], reference [ ].
