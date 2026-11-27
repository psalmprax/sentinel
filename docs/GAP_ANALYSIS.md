# 🔍 SentinelNG: Use Case Gap Analysis (v2.0)

> **Historical document.** Written for an earlier version and kept for the record; it does not describe the current system. For what exists now see [MODULES.md](MODULES.md), [USE_CASES.md](USE_CASES.md) and the [CHANGELOG](CHANGELOG.md).

This document provides a revised evaluation of the SentinelNG ecosystem following the implementation of **Identity Security**, **Merchant Profiling**, and **Regulatory Automation** layers.

---

## 1. Executive SummarySentinelNG has a broad staging implementation, but coverage claims are provider- and data-dependent and must not be treated as production certification.
 The recent integration of NIBSS adapters and the Identity Scoring engine has effectively neutralized the "Onboarding Gap" and "Regulatory Reporting Lag".

The remaining **8%** represents highly sophisticated, emerging fraud vectors that require hardware-level partnerships or years of historical data.

---

## 2. Updated Covered Use Cases (Current Strengths)

| Use Case | Status | Implementation Mechanism |
| :--- | :---: | :--- |
| **Identity / Onboarding Fraud** | ⚠️ Provider-dependent | `identity_scorer.py`; NIBSS verification requires configured live credentials. |
| **Merchant / Acquirer Risk** | ⚠️ Staging | Go-layer `MerchantProfile` velocity and spike detection requires partner validation. |
| **Regulatory "Kill-Switch"** | ⚠️ Provider-dependent | Reporting fails closed until a live NIBSS endpoint is configured and accepted. |
| **Mule Identification** | ⚠️ Staging | Federation query fabric is present; partner connectivity and acceptance evidence are required. |
| **Insider Threat (Staff)**| ⚠️ Staging | Deterministic rules require configured staff baseline and observed access data. |
| **Device Compromise** | ⚠️ Staging | Hardware binding rules require device-provider and partner acceptance tests. |
| **Social Engineering** | ⚠️ Provider-dependent | Narrative analysis requires a configured, tested LLM provider. |

---

## 3. The "Last 8%" (Strategic Gaps)

### 🔴 High Priority Gaps
*   **Biometric Liveness (Deepfake Defense)**: We verify BVNs and Fingerprints, but we lack **Liveness Detection** to prevent pre-recorded audio/video deepfakes during high-value MFA.
    -   *Requirement*: Integration with a specialized Liveness SDK (e.g., BioSec or NIBSS Live-Match).
*   **Account Takeover (ATO) Specifics**: While we detect new devices, we lack a specialized **Credential Stuffing** model that monitors failed login surges across the institution's entire IP space.

### 🟡 Medium Priority Gaps
*   **First-Party / Friendly Fraud**: Detecting users who intentionally default or claim chargebacks on legitimate purchases to game the system.
    -   *Requirement*: A "Refund/Chargeback Propensity" model trained on historical dispute data.
*   **Subscription / Mandate Abuse**: Detecting fraud in recurring "No-OTP" payments (Direct Debits).
    -   *Requirement*: Mandate velocity scoring for recurring payment gateways.

### 🔵 Long-Term / Infrastructure Gaps
*   **Global Historical Context**: We have Africa-specific data (PaySim), but lack the decades of global card-present data held by entities like Mastercard.
*   **Cross-Sector Intelligence**: Fraud often starts in Telcos (SIM swap). Sentinel currently lacks a **Telco-Bank Data Bridge**.

---

## 4. Mitigation Roadmap (2026)

1.  **Identity v3.0**: Add "Liveness Verification" hooks to the frontend Mobile SDK and verify against NIBSS.
2.  **ATO Defender**: Implement an institutional-level IP reputation cache in Redis to block automated bot-attacks.
3.  **Friendly Fraud Scorer**: Build a specialized model for `claims.py` to flag repeat claimants of "missing" goods.
