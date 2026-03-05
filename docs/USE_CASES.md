# 🛡️ SentinelNG: Use Cases, Threats & Categorizations

This document provides a comprehensive catalog of the fraud use cases, threat types, and risk categorizations handled by the SentinelNG ecosystem.

---

## 1. Transaction Monitoring (Digital & Mobile)
*Core real-time defense against digital payment fraud.*

| Threat Type | Category | Detection Logic | Sentinel Response |
| :--- | :--- | :--- | :--- |
| **High Value Anomaly** | Financial | Txn > ₦1,000,000 | Critical Risk + Multi-Stage Scoring |
| **Social Engineering** | Behavioral | Metadata: "Urgently", "Business" markers | LLM Investigation for NLP intent analysis |
| **APP Fraud** | Behavioral | Excessive withdrawal vs deposit velocity | Real-time Monitor + Fraud Alert |
| **Mule Account Link** | Network | Receiver ID match in Unified Mule Mesh | Immediate Block + Federated Alert |
| **Self-Transfer Drift** | Behavioral | Web channel self-transfers > ₦15,000 | Flag for manual review |

---

## 2. Channel-Specific Risks (ATM & POS)
*Edge heuristics for physical point-of-sale and automated teller machines.*

| Threat Type | Category | Detection Logic | Sentinel Response |
| :--- | :--- | :--- | :--- |
| **ATM Velocity Burst** | Physical | Multiple ATM txns > ₦2,000 in short window | Temporary Edge Freeze |
| **Inter-City POS Anomaly** | Geographic | POS txn in different city from profile history | MFA Challenge |
| **Blacklisted Terminal** | Infrastructure | Terminal ID prefix `TERM_BLACK_` | Immediate Transaction Rejection |
| **Card Not Present Drift** | Card Risk | Metadata indicators of manual entry on POS | Enhanced Behavioral Scoring |

---

## 3. Insider Threat Management
*The "Revolutionary" pillar: Protecting the institution from within.*

| Threat Type | Category | Detection Logic | Sentinel Response |
| :--- | :--- | :--- | :--- |
| **Unusual Database Dump** | Data Security | Massive record export by non-DBA staff | Immediate Staff Account Suspension |
| **Privileged Access Anomaly** | Identity | Access at unusual hours (Night-shift admin) | Auditor Alert + Session Kill |
| **Behavioral Drift (Staff)** | HR/Risk | Score > 75 based on activity patterns | HR Investigation Trigger |

---

## 4. Infrastructure & Identity Integrity
*Defense against spoofing, clones, and infrastructure attacks.*

| Threat Type | Category | Detection Logic | Sentinel Response |
| :--- | :--- | :--- | :--- |
| **Hardware IMEI Mismatch** | Identity | New device IMEI for established profile | Device Binding Validation |
| **Device Fingerprint Drift** | Identity | Massive browser/OS changes | Step-up Authentication |
| **Geo-IP Location Drift** | Infrastructure | IP mismatch + High-risk region (Lagos Offshore) | Blacklist Proxy Entry |
| **High-Risk Jurisdiction** | Geopolitical | Russia, North Korea, Iran, etc. | Automatic 100% Risk Score |

---

## 5. Next-Gen Auth (The OTP Killer)
*Revolutionary differentiators in user verification.*

*   **OTP Bypass / Device Binding**: Instead of vulnerable SMS OTPs, Sentinel uses cryptographic device binding via the Mobile SDK.
*   **Biometric Passkeys**: Direct integration with hardware biometrics for high-value transactions.
*   **Zero-Trust Session Tracking**: Continuous re-validation of identity throughout the session, not just at login.

---

## 6. Federated Intelligence Mesh
*Cross-institutional threat intelligence.*

Sentinel doesn't just look at internal data. It queries the **Federated Intelligence Mesh**:
1.  **Peer Node Query**: Check if a receiver ID has been flagged at Zenith, FirstBank, or other mesh nodes.
2.  **Mule Cluster Identification**: Identifying groups of accounts moving money in synchronized patterns across institutions.
3.  **Threat Level Propagation**: Critical threats detected at one node are instantly shared across the mesh (Federation).
