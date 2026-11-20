# SentinelNG competitive evaluation

*November 2026. Prepared alongside release 2.3.0.*

This document compares SentinelNG with the fraud and financial-crime platforms that Nigerian banks and fintechs are most likely to evaluate. It covers what those platforms are known for, where SentinelNG stands, and which gaps 2.3.0 closed. The goal is an honest map: what we built, what is still simulated, and what only years of data or a consortium can provide.

Vendor capabilities come from the vendors' public material (listed under [Sources](#sources)). They have not been independently verified.

---

## 1. Market context: why this matters in Nigeria

- NIBSS reported digital payment fraud losses of **₦25.85 billion in 2025**, down 51% from ₦52.26 billion in 2024. **Social engineering** was named the top technique, and **Lagos accounted for 63%** of losses.
- Losses rose again between Q4 2025 and Q1 2026, from ₦4.08 billion to ₦4.59 billion.
- The CBN has urged banks to enforce a **30-minute fraud response rule**. NIBSS's **Person of Interest portal** lists more than 13,000 individuals linked to fraud, and NIBSS has warned that weak fraud reporting lets perpetrators move between institutions.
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

Scale: **●** strong, **◐** partial or simulated, **○** absent. The SentinelNG column reflects 2.3.0 as built in this repository. Competitor ratings reflect their public positioning.

| Capability | Featurespace | Feedzai | Actimize | Sardine | Unit21 / Flagright | SEON | **SentinelNG 2.2** | **SentinelNG 2.3** |
|---|---|---|---|---|---|---|---|---|
| Real-time scoring API | ● | ● | ● | ● | ● | ● | ● | ● |
| Low-latency edge scorer | ● | ● | ● | ● | ◐ | ● | ● (Go) | ● (Go, with list and freeze sync) |
| **Reason codes for every decision** | ● | ● | ◐ | ● | ● | ● | ○ (flag names only) | **●** points and plain-language reasons per signal |
| **Per-customer behavioural profile** | ● | ● | ● | ● | ◐ | ◐ | ○ | **◐** amount spike against own history, first-time beneficiary, new channel |
| **Mule / collection-account detection** | ◐ | ● | ◐ | ● | ◐ | ◐ | ◐ (static mule list) | **●** first-relationship fan-in, POI block lists, network graph |
| Social-engineering signals | ● | ● | ◐ | ● | ◐ | ◐ | ◐ | ◐ (narration markers, profile deviation; no session biometrics) |
| Behavioural biometrics / device SDK | ● | ● | ◐ | ● | ○ | ● | ○ | ○ (needs a client SDK; see roadmap) |
| Consortium intelligence | ● | ● | ◐ | ● | ○ | ● | ◐ (federation, simulated peers) | ◐ |
| **Custom block / watch / allow lists** | ● | ● | ● | ● | ● | ● | ○ | **●** six entity types, expiry, CSV import (POI-ready), enforced at core and edge |
| Analyst-tunable rules | ● | ● | ● | ● | ● | ● | ● | ● |
| **Rule backtesting** | ◐ | ● | ● | ● | ● | ◐ | ○ | **●** replay up to 90 days against analyst outcomes |
| **Shadow mode and promotion** | ◐ | ● | ◐ | ● | ● | ○ | ○ | **●** live comparison matrix, one-click publish |
| **Rule performance from dispositions** | ◐ | ● | ● | ● | ● | ● | ○ | **●** precision per signal with recommendations |
| ML model in the decision | ● | ● | ● | ● | ◐ | ● | ◐ (admin endpoints only) | **●** governed blend weight, probability stored per decision |
| **Model monitoring / drift** | ● | ● | ◐ | ◐ | ○ | ◐ | ○ | **●** PSI, alert-rate trend, model metadata |
| **Entity 360 and link analysis** | ◐ | ● | ◐ | ● | ● | ◐ | ○ | **●** two-hop counterparty graph, list and freeze overlay |
| Case management | ● | ● | ● | ● | ● | ◐ | ● | ● |
| **Assignment, SLA timers, bulk actions** | ● | ● | ● | ◐ | ● | ◐ | ○ | **●** CBN 30-minute default, breach tracking, claim and release, bulk dismiss |
| **Evidence attachments** | ● | ● | ● | ● | ● | ◐ | ○ | **●** type and size limits, SHA-256, audited |
| AI-written case narratives | ◐ | ● | ◐ | ● | ● | ○ | ● | ● (LLM with a deterministic fallback) |
| Disputes / chargebacks | ◐ | ◐ | ● | ◐ | ◐ | ● | ◐ (API only) | ● (console workflow) |
| Regulatory reporting (CBN, NFIU) | ○ | ◐ | ◐ | ○ | ◐ | ○ | ● | ● |
| **Least-privilege access and SSO** | ● | ● | ● | ● | ● | ● | ◐ (keys, scopes not enforced) | **●** enforced scope policy, OIDC/PKCE SSO, role mapping |
| **Tamper-evident audit trail** | ◐ | ● | ● | ◐ | ● | ◐ | ◐ | **●** hash-chained log with a verification endpoint |
| Multi-tenant (banks, PSPs) | ● | ● | ● | ● | ● | ● | ◐ (bootstrap broken) | ● |
| Local rails (NIBSS NIP and BVN, USSD, CBN-F-102) | ○ | ○ | ○ | ○ | ○ | ○ | ◐ (simulated adapters) | ◐ (simulated adapters) |
| Deployment control (self-hosted, open code) | ◐ | ◐ | ● | ○ | ○ | ○ | ● | ● |

---

## 4. Where SentinelNG wins

1. **Built for Nigerian rails and regulation.** USSD session signals, NIBSS adapters, the CBN-F-102 export, an SLA default that matches the CBN 30-minute rule, and POI-ready list import. None of the global vendors ship these out of the box.
2. **Explainability is the decision itself.** Every score is the sum of visible, plain-language contributions. The same reason codes drive backtesting and shadow mode, so what an analyst sees is exactly what the engine did.
3. **Safe change management in one screen.** Backtest a threshold, run it in shadow mode on live traffic, read the agreement matrix and publish. Each step is audited, and nothing needs an engineer.
4. **Receiving-bank mule defence without an SDK.** First-relationship fan-in catches collection accounts while ignoring shops with repeat customers. Combined with the counterparty graph and instant block lists, this is the pattern BioCatch and Sardine sell for APP scams.
5. **Owned deployment.** It runs on the bank's own infrastructure (Compose or Kubernetes), with open code and versioned migrations. Data residency and NDPA concerns don't depend on a foreign SaaS.

## 5. Where we are still behind

| Gap | Why it matters | What it would take |
|---|---|---|
| Behavioural biometrics and a device SDK | Scam detection mid-session (typing cadence, remote-access tools, call-in-progress) is how leaders catch APP fraud *before* the payment | A mobile and web SDK sending session telemetry to a new `/v1/sessions` endpoint, plus a session risk model |
| Consortium data at scale | Featurespace, Sardine and SEON see billions of events | Live NIBSS POI and federation feeds; the mesh is currently simulated |
| Model depth | Adaptive per-customer models trained on real labels | Months of production dispositions; the shipped XGBoost is trained on synthetic data (its 100% validation scores reflect that) |
| Real provider integrations | NIBSS, core banking reversal, SMS and biometrics are stubs | Credentials and certification with each provider |
| Independent assurance | Regulators and banks expect pen tests, SOC 2 or ISO 27001, PCI DSS attestation | External audit; the controls exist but are not certified |
| Throughput at tier-1 scale | Tens of thousands of TPS | Kafka or NATS JetStream ingestion, partitioned Postgres, load-test evidence |

Being "best in the world" overall would require the data network and certifications that only operating at scale can bring. What SentinelNG can credibly claim after 2.3 is the **most complete, explainable, Nigeria-native fraud operations platform you can run yourself**: on the operations features in the matrix it matches the global leaders, and it has local depth they lack.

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

---

## 7. Recommended roadmap after 2.3

1. **Session and device SDK** (Android, iOS, web) with remote-access-tool, active-call and paste-into-amount signals. This is the single biggest step toward APP-scam leadership.
2. **Live NIBSS POI and NIP integrations**, plus daily automated list sync.
3. **Per-customer adaptive models** trained on analyst dispositions, with a champion/challenger rollout through the existing A/B harness.
4. **Customer-facing scam interventions**: dynamic in-app warnings driven by reason codes (the "confirmation of payee" pattern).
5. **Scale and assurance**: JetStream ingestion, a 5,000 TPS load-test report, external penetration test, PCI DSS and ISO 27001 readiness.

---

## Sources

- Featurespace ARIC Risk Hub: [featurespace.com/aric-risk-hub](https://www.featurespace.com/aric-risk-hub), [NVIDIA blog](https://blogs.nvidia.com/?p=59168)
- Feedzai RiskOps and Case Manager: [feedzai.com/riskops](https://feedzai.com/riskops), [Finextra](https://finextra.com/pressarticle/79980/feedzai-upgrades-case-manager-with-ai-technology)
- NICE Actimize IFM-X: [Help Net Security](https://www.helpnetsecurity.com/2020/11/24/nice-actimize-ifm-x/), [Risk.net](https://www.risk.net/awards/7952436/11111-anti-fraud-product-of-the-year-nice-actimize)
- BioCatch: [APP scams and mule detection](https://www.biocatch.com/authorised-push-payment-uk-liability)
- Sardine: [platform](https://sardine.ai/platform), [rules engine](https://sardine.ai/rules-engine), [releasing fraud rules safely](https://www.sardine.ai/blog/fraud-rules)
- Unit21 and Flagright: [Flagright vs Unit21](https://www.flagright.com/compare/flagright-vs-unit21), [Flagright transaction monitoring](https://flagright.com/transaction-monitoring)
- SEON: [whitebox ML and data enrichment](https://seon.io/resources/how-data-enrichment-improves-fraud-detection-and-prevention/)
- Nigerian context: [Guardian (NIBSS 2025 losses)](https://guardian.ng/?p=2769916), [Legit.ng (social engineering)](https://www.legit.ng/business-economy/industry/1693827-n2585bn-2025-nibss-reveals-biggest-fraud-technique-nigerian-banks), [ThisDay (30-minute rule)](https://www.thisdaylive.com/2026/01/22/cbn-urges-banks-to-ensure-fraud-reduction-enforce-30-minute-response-rule/), [AllAfrica (POI portal)](https://allafrica.com/stories/202601270398.html), [BusinessDay (Q1 2026 trend)](https://businessday.ng/?p=1150235), [Techpoint (CBN AML standards)](https://techpoint.africa/?p=351982)
