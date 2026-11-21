# Compliance controls

This maps SentinelNG's built-in controls to the requirements a Nigerian bank is examined against. It supports a bank's own assessment and is **not a certification**. Penetration testing, ISO 27001 certification and PCI DSS assessment need an independent auditor and cover the bank's whole environment, not one application.

## CBN instant-payment circular (12 March 2026, in force 1 July 2026)

| Requirement | SentinelNG control |
|---|---|
| Enterprise fraud monitoring of inflows **and** outflows, restricting suspicious transactions in real time | `/v1/score` with `direction: "outflow"` or `"inflow"`. Inflow checks: credits to frozen accounts, inflow spike against the account's history, mule fan-in, consortium-reported senders. Outflow check: rapid pass-through of money just received (`RAPID_PASS_THROUGH`). |
| One device at a time | `DeviceBinding`: first use or `POST /v1/channel/devices/bind` makes a device the bound one; others are marked replaced |
| ₦20,000 limit for 24 hours on a new device (outflows) and for new accounts (inflows and outflows); banks may set lower | Policy holds `NEW_DEVICE_LIMIT` and `NEW_ACCOUNT_LIMIT`; rules `new_device_limit_amount` and `new_device_cooldown_hours` |
| Customer opt-out of instant transfers, with MFA | `PUT /v1/channel/customers/{id}/payment-settings` (the bank performs MFA); hold `INSTANT_TRANSFERS_DISABLED`; in-branch channels unaffected |
| Limits of ₦25m (individual) and ₦250m (corporate), adjustable after enhanced due diligence | `instant_limit_individual`, `instant_limit_corporate`, per-customer `daily_limit`; hold `INSTANT_LIMIT_EXCEEDED`. SentinelNG applies these as 24-hour limits; confirm the bank's own reading of the circular. |
| Liveness and BVN/NIN validation at onboarding | Out of scope (onboarding systems). The BVN adapter and biometric adapter are available once credentials exist. |

Policy holds are separate from risk scores. The decision is held (`MANUAL_REVIEW`), `policy_blocks` explains why, and the hold is recorded as `POLICY:<code>`.

## Other CBN requirements

| Requirement | Control |
|---|---|
| 30-minute fraud response | Investigations open automatically with an SLA (`investigation_sla_minutes`); breaches are tracked and reported |
| Risk-Based Cybersecurity Framework (2024): access control, logging, monitoring, third-party resilience | Enforced scopes, SSO with MFA from the bank's IdP, hash-chained audit log, integration health and circuit breakers, OpenTelemetry tracing |
| Regulatory returns | CBN-F-102 export, NIBSS auto-report of critical cases |
| Evidence for law enforcement and courts | Case evidence bundle with a SHA-256 manifest whose hash is recorded in the audit log |
| Complaint and dispute handling | Resolution deadline per dispute (`dispute_resolution_days`) and overdue reporting |

## Nigeria Data Protection Act 2023

| Obligation | Control |
|---|---|
| Lawful basis and purpose limitation | The subject export lists purposes: fraud prevention, regulatory reporting, AML record keeping |
| Data minimisation | Session SDK sends signal values only, never keystrokes or screen content; consortium exchanges keyed hashes only |
| Storage limitation | Retention job: scoring records 1,825 days, session signals 90 days; legal hold for confirmed fraud and open cases. Preview and run under **System**; audited. |
| Right of access and portability | `GET /v1/admin/compliance/subject/{account}`: a full JSON export. Admin only; every export is audited. Console: **Entity profile → Export data**. |
| Segregation between institutions in a shared deployment | Row-level tenant isolation enforced centrally (`app/tenancy.py`), tested across reads, scores, lists, cases, files, keys and audit |
| Security of processing | Log redaction of card numbers, BVN/NIN, phones and emails (`LOG_REDACTION`, on by default); TLS between services; secrets from the environment |
| Breach notification within 72 hours | Supported by the audit log and its integrity check; the notification process belongs to the bank |

## Money Laundering (Prevention and Prohibition) Act 2022

Transaction records are kept at least five years: retention defaults to 1,825 days, and confirmed-fraud records are held beyond that. The audit log is never purged by the retention job.

## PCI DSS v4.0 (relevant requirements)

| Requirement | Control |
|---|---|
| 3.3 / 3.4: do not store sensitive authentication data; render PAN unreadable | SentinelNG does not need PAN. Log redaction masks any Luhn-valid card number that reaches a log line (first 6 and last 4 kept). |
| 7 / 8: restrict access by need to know; identify users | Least-privilege scopes, SSO identities in audit entries, managed API keys with rotation |
| 10: log and monitor all access | Hash-chained audit log with verification, request audit middleware, tracing |
| 6.4 / 11: secure development and testing | Automated test suite, dependency pinning; external penetration test still required |

## ISO/IEC 27001:2022 Annex A (examples)

| Control | SentinelNG |
|---|---|
| 5.15 Access control, 5.18 Access rights | Scope policy, IdP role mapping |
| 8.15 Logging, 8.16 Monitoring | Audit chain, integration health, model drift monitoring |
| 8.10 Information deletion | Retention job with legal hold |
| 8.11 Data masking | Log redaction, hashed consortium indicators |
| 8.24 Use of cryptography | HMAC-signed feeds and core-banking requests, mTLS option, SHA-256 evidence hashes |
| 5.23 Cloud services, 5.19 Supplier relationships | Self-hosted deployment; provider status and circuit breakers |

## Gaps the bank must close

- External penetration test and remediation.
- ISO 27001 and PCI DSS scoping with an assessor.
- Key management for `CONSORTIUM_KEY` and signing secrets (HSM or vault).
- A data protection impact assessment for session signals before production rollout.
