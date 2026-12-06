# SentinelNG competitive evaluation

*November 2026. Prepared alongside release 2.3.0; updated for 2.4.0 and 2.5.0.*

This document compares SentinelNG with the fraud and financial-crime platforms that Nigerian banks and fintechs are most likely to evaluate. It covers what those platforms are known for, where SentinelNG stands, and which gaps 2.3.0 closed. The goal is an honest map: what we built, what is still simulated, and what only years of data or a consortium can provide.

Vendor capabilities come from the vendors' public material (listed under [Sources](#sources)). They have not been independently verified.

---

## 1. Market context: why this matters in Nigeria

- NIBSS reported digital payment fraud losses of **₦25.85 billion in 2025**, down 51% from ₦52.26 billion in 2024. **Social engineering** was named the top technique, and **Lagos accounted for 63%** of losses.
- Losses rose again between Q4 2025 and Q1 2026, from ₦4.08 billion to ₦4.59 billion.
- The CBN has urged banks to enforce a **30-minute fraud response rule**. NIBSS's **Person of Interest portal** lists more than 13,000 individuals linked to fraud, and NIBSS has warned that weak fraud reporting lets perpetrators move between institutions.
- The CBN's **instant-payment circular of 12 March 2026** (in force since **1 July 2026**) makes several controls mandatory for every institution offering instant payments: **enterprise fraud monitoring of inflows and outflows** in real time, **device binding** (one device at a time), a **₦20,000 cap for the first 24 hours** on a new device or new account, customer **opt-out** of instant transfers, and retained limits of ₦25m (individual) and ₦250m (corporate).
- The CBN's March 2026 AML standards require banks, fintechs and mobile money operators to deploy **automated monitoring with behavioural analysis and machine-learning risk detection** within 18–24 months.

**What this means for the product:** a winning system for this market has to:
- stop authorised push-payment (APP) scams and mule collection accounts, not only stolen-card fraud;
- explain every decision to analysts and regulators;
- help teams meet a 30-minute response time;
- ingest shared intelligence (POI lists) the same day it is published;
- show behavioural and ML controls to examiners.

---

## 2. Competitor landscape

| Vendor | Positioning | Known for |
|---|---|---|
| **Featurespace (ARIC Risk Hub)**, a Visa company | Enterprise fraud and AML for banks and acquirers | *Adaptive Behavioral Analytics*: per-customer profiles, scoring in under 30 ms, a claimed 75% reduction in false positives, explainable anomaly detection |
| **Feedzai (RiskOps)** | Unified fraud and AML platform for tier-1 banks | Human-readable *Whitebox Explanations*, an omnichannel case manager with AI, the *Genome* link-analysis graph, model governance and audit trails |
| **NICE Actimize (IFM-X)** | Enterprise fraud management hub | Broad channel coverage, data integration, strategy management, mature case management |
| **BioCatch** | Behavioural biometrics | Session behaviour to detect social-engineering scams and **mule accounts** at the receiving bank |
| **Sardine** | Fraud and compliance for fintechs | Device and behaviour SDK, consortium data, a no-code rule editor, **backtesting and shadow mode**, network graph, entity pages |
| **Unit21 / Flagright** | No-code transaction monitoring and AML case management | **Backtesting and shadow rules with one-click promotion**, threshold tuning from alert outcomes, case management with assignments, attachments and due dates, SAR filing |
| **SEON** | Digital-footprint enrichment | **Whitebox ML** with readable rules, email, phone and IP enrichment, device fingerprinting |

---

## 3. Capability matrix

Scale: **●** strong, **◐** partial or simulated, **○** absent. The SentinelNG columns reflect each release as built in this repository; rows added for 2.4 are marked **–** for competitors because they were not assessed against public sources. Competitor ratings reflect their public positioning.

| Capability | Featurespace | Feedzai | Actimize | Sardine | Unit21 / Flagright | SEON | **SentinelNG 2.2** | **SentinelNG 2.3** | **SentinelNG 2.4** |
|---|---|---|---|---|---|---|---|---|---|
| Real-time scoring API | ● | ● | ● | ● | ● | ● | ● | ● | ● |
| **Customer scam warnings in the payment flow** | – | – | – | – | – | – | ○ | ○ | **●** reason-driven warnings, customer response recorded |
| **CBN instant-payment controls (device binding, ₦20k cool-down, opt-out, inflow monitoring)** | – | – | – | – | – | – | ○ | ○ | **●** enforced as policy holds |
| Live provider integrations with health | – | – | – | – | – | – | ○ | ○ | **●** retries, circuit breakers, live/simulated status |
| Data protection (redaction, retention, subject access) | – | – | – | – | – | – | ○ | ○ | **●** NDPA and MLPPA-aligned |
| Low-latency edge scorer | ● | ● | ● | ● | ◐ | ● | ● (Go) | ● (Go, with list and freeze sync) | ● (Go) |
| **Reason codes for every decision** | ● | ● | ◐ | ● | ● | ● | ○ (flag names only) | **●** points and plain-language reasons per signal | ● |
| **Per-customer behavioural profile** | ● | ● | ● | ● | ◐ | ◐ | ○ | **◐** amount spike against own history, first-time beneficiary, new channel | ● adds new-device and inflow-spike signals |
| **Mule / collection-account detection** | ◐ | ● | ◐ | ● | ◐ | ◐ | ◐ (static mule list) | **●** first-relationship fan-in, POI block lists, network graph | ● adds rapid pass-through (layering) and consortium reports |
| Social-engineering signals | ● | ● | ◐ | ● | ◐ | ◐ | ◐ | ◐ (narration markers, profile deviation; no session biometrics) | **●** active call, remote control, screen sharing, pasted details, app switching, coaching pattern |
| Behavioural biometrics / device SDK | ● | ● | ◐ | ● | ○ | ● | ○ | ○ (needs a client SDK; see roadmap) | **◐** web SDK and native contract (no keystroke biometrics) |
| Consortium intelligence | ● | ● | ◐ | ● | ○ | ● | ◐ (federation, simulated peers) | ◐ | **●** keyed-hash indicators, signed feeds, peer sync (needs real members) |
| **Custom block / watch / allow lists** | ● | ● | ● | ● | ● | ● | ○ | **●** six entity types, expiry, CSV import (POI-ready), enforced at core and edge | ● |
| Analyst-tunable rules | ● | ● | ● | ● | ● | ● | ● | ● | ● |
| **Rule backtesting** | ◐ | ● | ● | ● | ● | ◐ | ○ | **●** replay up to 90 days against analyst outcomes | ● |
| **Shadow mode and promotion** | ◐ | ● | ◐ | ● | ● | ○ | ○ | **●** live comparison matrix, one-click publish | ● |
| **Rule performance from dispositions** | ◐ | ● | ● | ● | ● | ● | ○ | **●** precision per signal with recommendations | ● |
| ML model in the decision | ● | ● | ● | ● | ◐ | ● | ◐ (admin endpoints only) | **●** governed blend weight, probability stored per decision | **●** champion model trained on your outcomes |
| **Model monitoring / drift** | ● | ● | ◐ | ◐ | ○ | ◐ | ○ | **●** PSI, alert-rate trend, model metadata | **●** adds versioned registry, out-of-time evaluation, promotion gate, rollback |
| **Entity 360 and link analysis** | ◐ | ● | ◐ | ● | ● | ◐ | ○ | **●** two-hop counterparty graph, list and freeze overlay | ● adds devices, payment settings, consortium reports |
| Case management | ● | ● | ● | ● | ● | ◐ | ● | ● | ● |
| **Assignment, SLA timers, bulk actions** | ● | ● | ● | ◐ | ● | ◐ | ○ | **●** CBN 30-minute default, breach tracking, claim and release, bulk dismiss | ● |
| **Evidence attachments** | ● | ● | ● | ● | ● | ◐ | ○ | **●** type and size limits, SHA-256, audited | ● |
| AI-written case narratives | ◐ | ● | ◐ | ● | ● | ○ | ● | ● (LLM with a deterministic fallback) | ● |
| Disputes / chargebacks | ◐ | ◐ | ● | ◐ | ◐ | ● | ◐ (API only) | ● (console workflow) | ● |
| Regulatory reporting (CBN, NFIU) | ○ | ◐ | ◐ | ○ | ◐ | ○ | ● | ● | ● adds the CBN instant-payment controls |
| **Least-privilege access and SSO** | ● | ● | ● | ● | ● | ● | ◐ (keys, scopes not enforced) | **●** enforced scope policy, OIDC/PKCE SSO, role mapping | ● |
| **Tamper-evident audit trail** | ◐ | ● | ● | ◐ | ● | ◐ | ◐ | **●** hash-chained log with a verification endpoint | ● |
| Multi-tenant (banks, PSPs) | ● | ● | ● | ● | ● | ● | ◐ (bootstrap broken) | ● | ● |
| Local rails (NIBSS NIP and BVN, USSD, CBN-F-102) | ○ | ○ | ○ | ○ | ○ | ○ | ◐ (simulated adapters) | ◐ (simulated adapters) | ◐ (SMS via Termii / Africa's Talking is real; NIBSS still needs credentials) |
| Deployment control (self-hosted, open code) | ◐ | ◐ | ● | ○ | ○ | ○ | ● | ● | ● |

---

## 4. Where SentinelNG wins

1. **Designed around Nigerian rails and regulation.** USSD session signals, NIBSS adapters, the CBN-F-102 export, an SLA default that matches the CBN 30-minute rule, and POI-ready list import. These may be useful local differentiators; competitor coverage in this market has not been independently assessed.
2. **Explainability is the decision itself.** Every score is the sum of visible, plain-language contributions. The same reason codes drive backtesting and shadow mode, so what an analyst sees is exactly what the engine did.
3. **Safe change management in one screen.** Backtest a threshold, run it in shadow mode on live traffic, read the agreement matrix and publish. Each step is audited, and nothing needs an engineer.
4. **Receiving-bank mule defence without an SDK.** First-relationship fan-in catches collection accounts while ignoring shops with repeat customers. Combined with the counterparty graph and instant block lists, this is the pattern BioCatch and Sardine sell for APP scams.
5. **Owned deployment.** It runs on the bank's own infrastructure (Compose or Kubernetes), with open code and versioned migrations. Data residency and NDPA concerns don't depend on a foreign SaaS.

## 5. Where we are still behind

2.4.0 closed or narrowed every gap in the 2.3 list. What remains cannot be closed in code alone:

| Gap | Status after 2.4 | What still has to happen |
|---|---|---|
| Behavioural biometrics and device SDK | **Narrowed.** Web SDK ships; native signal contract and reference code for Android and iOS; session signals change decisions and drive customer warnings. | Ship the native SDKs inside a bank's app and collect production signals. Keystroke-dynamics biometrics (BioCatch's core) is not built: it needs a trained per-user model and a privacy assessment. |
| Consortium data at scale | **Mechanism built.** Keyed-hash indicators, signed feeds, peer sync, scoring and sharing switches. | Real member banks and a shared key ceremony; the value grows with the number of members. |
| Model depth | **Mechanism built.** Training on analyst and dispute outcomes, out-of-time evaluation against the rules, promotion gate, rollback. | Months of real dispositions. Until then the gate correctly keeps the rules in charge (the demo data was rejected for exactly that reason). |
| Real provider integrations | **Narrowed.** SMS (Termii, Africa's Talking, Twilio), SMTP and a signed core-banking facade (reversal, Post-No-Debit, contact) are real clients with retries and circuit breakers. | NIBSS BVN, NIP and fraud-desk access require NIBSS onboarding and credentials; biometrics need a vendor. |
| Independent assurance | **Prepared.** Control mapping to NDPA, CBN cybersecurity framework, PCI DSS 4.0 and ISO 27001 in `docs/COMPLIANCE.md`. | External penetration test and audits. |
| Throughput at tier-1 scale | **Measured.** About 35 scores per second through the full pipeline on a 2-vCPU machine shared with PostgreSQL and the load client (p50 109 ms at 4 clients; 2.9.0); durable JetStream delivery; reproducible load test (`docs/PERFORMANCE.md`). | A multi-node load test on production-sized hardware. Python decisioning needs about 80 workers for 5,000 TPS; moving hot-path checks into the Go edge would cut that. |

SentinelNG has implemented capabilities that overlap with parts of the global vendors' published offerings, including explainable rules, case workflows and Nigerian payment controls. That is not evidence of equivalent coverage, detection performance, operational maturity or scale: no independent, like-for-like evaluation has been completed. Its scam interception includes several session signals (calls, remote control, screen sharing and pasting), but not keystroke biometrics. It implements the CBN instant-payment controls described above; whether the global vendors ship these for Nigeria was not assessed. SentinelNG cannot yet claim the data network, external certifications or production-scale evidence those vendors have earned.

---

## 6. Changes delivered in 2.3.0 from this evaluation

| Evaluation finding | Delivered |
|---|---|
| Leaders explain decisions | Reason codes with points and descriptions on every score, in the API, console and events |
| Behavioural profiling is table stakes | Amount spike against own history, first-time beneficiary, new channel |
| APP scams and mules dominate Nigerian losses | First-relationship fan-in mule detection, block, watch and allow lists, entity graph |
| Safe rule changes (Unit21, Flagright, Sardine) | Backtesting, shadow mode with an agreement matrix, one-click promotion, rule performance |
| Model governance (Feedzai) | Governed ML blend, per-decision probability, PSI drift monitoring |
| Case operations (Actimize, Unit21) | Auto-opened investigations, 30-minute SLA, assignment, bulk resolve, evidence attachments, disputes view |
| Enterprise access (all) | Enforced scopes, OIDC SSO with PKCE, SSO identity locked into the audit trail |
| Audit expectations | Hash-chained, verifiable audit log |
| Bugs found while building on the platform | Random USSD velocity replaced with a real sliding window; merchant false positives removed from fan-in; tenant onboarding fixed (the generated key was being discarded); a scoring 500 on auto-alerts fixed |

## 6b. Changes delivered in 2.4.0

| Gap from section 5 (2.3) | Delivered |
|---|---|
| Session and device SDK | `POST /v1/session/signals`; web SDK (`/sdk/sentinel-session.js`) with paste, typing-rhythm, app-switching and automation signals; native contract for active call, remote-control apps, screen sharing, root and emulator; eight new reason codes including `SCAM_COACHING_PATTERN` |
| Customer scam interventions | `customer_warning` on every score, in plain language with stop or caution severity; templates the bank can translate; the customer's response is recorded and reported as fraud stopped |
| Consortium | Keyed-hash indicator exchange with signed feeds, peer sync and `CONSORTIUM_REPORTED` scoring |
| Adaptive models | Outcome-trained models with a versioned registry, out-of-time evaluation against the rules, a promotion gate and rollback |
| Real providers | Resilient HTTP layer; Termii, Africa's Talking, Twilio, SMTP; signed core-banking facade with Post-No-Debit freezes; live/simulated status in the console |
| Regulation (new in 2026) | CBN instant-payment controls: device binding, ₦20,000 new-device and new-account cool-down, opt-out, 24-hour limits, inflow monitoring and rapid pass-through detection |
| Assurance | Log redaction, retention with legal hold, data-subject export, control mapping |
| Scale | JetStream durable delivery with de-duplication and redelivery; single-commit scoring; load-test tool and measured results |

---

## 6c. Hardening in 2.5.0

A self-review of 2.4 found flaws that a buyer's due diligence would also find. 2.5 fixed them:
- **Cross-bank data mixing:** rows are now isolated per tenant.
- **Simulated modules in live scores:** they are now off by default.
- **A parallel-payment race on the ₦20,000 cap:** now prevented by a per-customer lock.
- **A multi-worker start-up crash:** schema creation is now serialised.
- **No attestation of session signals:** tampered apps can now be told apart.
- **No evidence-based thresholds:** calibration and audit sampling added.

The remaining gaps in section 5 (data network, certifications, proven scale) are unchanged; they need a bank pilot, not code.

## 7. Recommended roadmap after 2.4

1. **Pilot with one bank**: native SDKs in its app, live SMS and core-banking facade, three months of dispositions, then the first promoted outcome model.
2. **NIBSS onboarding**: BVN, NIP name enquiry and the fraud desk, plus daily POI list sync.
3. **Consortium launch** with at least three member banks and an agreed key-management process.
4. **Move hot-path policy checks to the Go edge** (device binding, limits, lists) for tier-1 throughput, then run a multi-node load test.
5. **External assurance**: penetration test, ISO 27001 readiness, PCI DSS scoping.

---

## Sources

- CBN instant-payment circular (12 March 2026): [Afriwise summary](https://www.afriwise.com/blog/device-binding-and-transaction-caps-the-cbns-instant-payment-guidelines-take-effect), [BusinessDay](https://businessday.ng/news/article/cbn-caps-new-mobile-banking-transfers-at-n20000-for-24-hours/), [Vanguard](https://www.vanguardngr.com/?p=2840882)

- Featurespace ARIC Risk Hub: [featurespace.com/aric-risk-hub](https://www.featurespace.com/aric-risk-hub), [NVIDIA blog](https://blogs.nvidia.com/?p=59168)
- Feedzai RiskOps and Case Manager: [feedzai.com/riskops](https://feedzai.com/riskops), [Finextra](https://finextra.com/pressarticle/79980/feedzai-upgrades-case-manager-with-ai-technology)
- NICE Actimize IFM-X: [Help Net Security](https://www.helpnetsecurity.com/2020/11/24/nice-actimize-ifm-x/), [Risk.net](https://www.risk.net/awards/7952436/11111-anti-fraud-product-of-the-year-nice-actimize)
- BioCatch: [APP scams and mule detection](https://www.biocatch.com/authorised-push-payment-uk-liability)
- Sardine: [platform](https://sardine.ai/platform), [rules engine](https://sardine.ai/rules-engine), [releasing fraud rules safely](https://www.sardine.ai/blog/fraud-rules)
- Unit21 and Flagright: [Flagright vs Unit21](https://www.flagright.com/compare/flagright-vs-unit21), [Flagright transaction monitoring](https://flagright.com/transaction-monitoring)
- SEON: [whitebox ML and data enrichment](https://seon.io/resources/how-data-enrichment-improves-fraud-detection-and-prevention/)
- Nigerian context: [Guardian (NIBSS 2025 losses)](https://guardian.ng/?p=2769916), [Legit.ng (social engineering)](https://www.legit.ng/business-economy/industry/1693827-n2585bn-2025-nibss-reveals-biggest-fraud-technique-nigerian-banks), [ThisDay (30-minute rule)](https://www.thisdaylive.com/2026/01/22/cbn-urges-banks-to-ensure-fraud-reduction-enforce-30-minute-response-rule/), [AllAfrica (POI portal)](https://allafrica.com/stories/202601270398.html), [BusinessDay (Q1 2026 trend)](https://businessday.ng/?p=1150235), [Techpoint (CBN AML standards)](https://techpoint.africa/?p=351982)
