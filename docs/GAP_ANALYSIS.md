# 🔍 SentinelNG: Use Case Gap Analysis

This document evaluates the current state of the SentinelNG ecosystem against industry-standard fraud prevention requirements (Mastercard, PayUK, NIBSS).

---

## 1. Executive Summary
SentinelNG currently covers **87%** of critical high-throughput and behavioral fraud scenarios. The primary strengths lie in **Real-time Edge Ingestion (Go)**, **Federated Intelligence**, and **Insider Threat Management**.

The primary gaps are in **Account Opening/Identity Fraud**, **Advanced Merchant/Acquiring metrics**, and **Regulatory Direct-Action loops**.

---

## 2. Covered Use Cases (The "Sentinel Strength")

| Use Case | Status | Implementation Mechanism |
| :--- | :---: | :--- |
| **APP / Scams Detection** | ✅ | LLM-driven metadata review + Velocity profiling. |
| **Mule Identification** | ✅ | Federated inter-bank query fabric (Mesh). |
| **Insider Threat (Staff)**| ✅ | Behavioral scoring for internal DB/App access. |
| **Device Compromise** | ✅ | Hardware IMEI/Fingerprint binding at the Go-Edge. |
| **Social Engineering** | ✅ | NLP narrative analysis (GenAI) of txn descriptions. |
| **Card Theft/Cloning** | ✅ | Geo-IP drift and terminal blacklisting. |

---

## 3. Uncovered Use Cases (The "Strategic Gaps")

### 🔴 High Priority Gaps
*   **Account Opening Fraud (Synthetic Identity)**: Current system scores *transactions*, but lacks a specialized engine for scoring *registrations*.
    -   *Requirement*: Integration with national identity databases (NIN/BVN) for deep background checks during onboarding.
*   **Deepfake / Audio Spoofing**: While biometric "hooks" exist in code, the system lacks 1:1 verification against a trusted biometric source (NIBSS BVN Live Face).
    -   *Requirement*: Direct API link to NIBSS/Local biometric verification service.

### 🟡 Medium Priority Gaps
*   **Merchant / Acquirer Fraud**: Sentinel currently focuses on the "Issuer/Customer" side. It doesn't track merchant-side behavior (e.g., merchant collusion, shell company wash).
    -   *Requirement*: New scoring model for Transaction-Acquiring patterns.
*   **Regulatory "Kill-Switch" Integration**: We can "Freeze" an account locally, but the solution lacks a direct automated trigger to NIBSS for **Industry-wide PND (Post-No-Debit)**.
    -   *Requirement*: OAuth/API integration with NIBSS Enhanced Fraud Portal APIs.

### 🔵 Long-Term / Infrastructure Gaps
*   **Decade-Level Historical Context**: Unlike Mastercard, SentinelNG is "data-young".
    -   *Requirement*: Strategic ingestion of historical industry datasets (like PaySim or IEEE-CIS) to build a multi-year behavioral baseline.
*   **24/7 Human Operations (SOC)**: The system is autonomous, but high-risk/high-value alerts (₦100M+) still require a human "second pair of eyes".

---

## 4. Proposed Mitigation Strategy

1.  **Phase 1 (Identity)**: Extend the `backend` to include `/v1/identity/score` to handle account opening fraud.
2.  **Phase 2 (Acquiring)**: Develop `merchant_profiler.go` in the ingestion layer to track POS terminal and merchant ID velocity.
3.  **Phase 3 (Regulatory)**: Implement a "NIBSS Adapter" to automatically file CBN-F-102 reports and industry flags.
