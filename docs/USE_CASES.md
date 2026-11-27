# Use cases: threats and what SentinelNG does about them

Each row names the reason code a decision carries, so you can find it in a score response, a report or
the code. Points, thresholds and on/off switches are rules (`GET /v1/admin/rules`) a bank tunes, not
fixed values. The full scam catalogue, with typologies and indicators, is [SCAM_TYPOLOGIES.md](SCAM_TYPOLOGIES.md).

## Authorised push-payment scams (the customer is paying)

| Threat | What is checked | Reason codes |
|---|---|---|
| Coached payment: customer on the phone with a "bank official" | Session SDK signals during the payment combined with a new or unusual payee | `ACTIVE_CALL_DURING_PAYMENT`, `SCAM_COACHING_PATTERN` |
| Remote-control or screen-share takeover of the session | Remote-access apps, screen capture | `REMOTE_ACCESS_TOOL`, `SCREEN_BEING_SHARED` |
| Payee details read out or pasted from a chat | Typing rhythm on the account field, pasted fields | `DICTATED_PAYEE_DETAILS`, `PASTED_PAYMENT_DETAILS` |
| Scam story in the narration | Approved scam phrases (mined per language) | `SCAM_NARRATIVE`, `SOCIAL_ENGINEERING_MARKER` |
| Payee name doesn't match the account | The scheme's name check (NIP name inquiry, CoP, VoP) | `PAYEE_NAME_MISMATCH` |
| Impersonation in the payee name | "Bank", "support desk", authority names | `IMPERSONATING_PAYEE_NAME` |
| Draining the account | Amount relative to balance and to the customer's history | `ACCOUNT_DRAIN`, `AMOUNT_SPIKE_VS_PROFILE` |

When scam signals are present the response carries a `customer_warning` for the app to show before release,
and the customer's choice is recorded (`/v1/session/warning-response`).

## Mule accounts (receiving the money)

| Threat | What is checked | Reason codes |
|---|---|---|
| Collection account | Many first-time payers into one account | `MULE_FAN_IN_PATTERN`, `INBOUND_FAN_IN` |
| New account collecting | A recently opened account receiving from new payers | `NEW_ACCOUNT_COLLECTING` |
| Sold or hired dormant account | No activity for months, then money moves | `DORMANT_ACCOUNT` |
| Reported by another bank | Consortium indicators (hashed), shared alerts | `CONSORTIUM_REPORTED` |
| Mule farm at account opening | The same ID, device or phone behind several openings | `/v1/identity/onboard` findings |
| Laundering motifs | Fan-out, layering chains, rings (stored graph, per bank) | `FAN_OUT_BURST`, `/v1/admin/graph/analyze` |

Traced fraud money can be held where it sits (`RECOVERY_HOLD_ACTIVE`) and recalled from other banks.

## Account takeover and step-up

| Threat | What is checked | Where |
|---|---|---|
| Login from a new device or network | Devices and networks the account used before | `POST /v1/auth/session-check`: `NEW_DEVICE_LOGIN`, `NEW_NETWORK` |
| Credential stuffing | Failed logins in 15 minutes | `FAILED_LOGIN_VELOCITY`, `CREDENTIAL_STUFFING_VELOCITY` |
| SIM swap before a takeover | The operator's SIM-swap API, when configured | `RECENT_SIM_SWAP` |
| Step-up the fraudster can intercept | No SMS OTP after a SIM swap or during a call or remote control; no device factor on a new device | `POST /v1/authorize` |

## Cards and terminals

| Threat | What is checked | Reason codes |
|---|---|---|
| Card testing | Share of the terminal's recent payments below the local small-amount threshold | `POSSIBLE_CARD_TESTING` |
| Cloned terminal | Terminal used away from its registered location | `TERMINAL_LOCATION_MISMATCH` |
| Bust-out merchant | A terminal registered this week taking a reportable volume within an hour | `MERCHANT_BUST_OUT_PATTERN` |
| High-risk category on a new terminal | Quasi-cash, gambling, money transfer, crypto MCCs | `HIGH_RISK_MCC_NEW_TERMINAL` |
| Block-listed terminal | Analyst block list | `BLACKLISTED_TERMINAL` |

## Cross-border and crypto

| Threat | What is checked | Reason codes |
|---|---|---|
| Counterparty in a FATF-listed country | Call for action, increased monitoring (lists updated by the operator) | `CALL_FOR_ACTION_JURISDICTION`, `INCREASED_MONITORING_JURISDICTION` |
| Nested correspondent exposure | Intermediary or correspondent BIC registered in a call-for-action country | `CORRESPONDENT_IN_CALL_FOR_ACTION_JURISDICTION` |
| Long correspondent chains | Three or more intermediaries | `POTENTIAL_AML_LAYERING_PATTERN` |
| Untraceable wire | UETR missing or malformed where the message type requires one | `UETR_MISSING`, `UETR_MALFORMED` |
| Sanctioned or high-risk wallet | Chain-analysis provider, when configured | `SANCTIONED_WALLET_MATCH`, `CHAIN_INTEL_HIGH_RISK_WALLET` |
| Sanctioned party | UN, EU, UK, OFAC and local lists | `SANCTIONS_HIT` |

## Insider risk

Staff audit events from core banking (`POST /v1/staff-activity`) produce leads for investigators; nothing
acts against an employee automatically.

| Pattern | Finding |
|---|---|
| Accounts looked up, then defrauded within 14 days | `TOUCHED_THEN_DEFRAUDED` |
| Contact details changed before a takeover | `CHANGED_THEN_DEFRAUDED` |
| Lookups or overrides far above peers | `LOOKUP_VOLUME_ANOMALY`, `OVERRIDE_ANOMALY` |
| Bulk exports | `BULK_EXPORT` |
| Activity on the staff member's own linked accounts | `SELF_DEALING` |
| Off-hours activity | `OFF_HOURS_ACCESS` |

## When a dependency is down

| Dependency | Policy (production) |
|---|---|
| Redis | Larger payments are held for review while shared counters are unavailable: `DEGRADED_SHARED_STATE` |
| NATS | Decisions unchanged; alerts wait in the outbox |
| Core, seen from the Go edge | The edge decides with its rules and queues the payment for the core: `DECIDED_AT_EDGE_FIRST` |

Drills rehearse these without an outage (`POST /v1/admin/degraded/drills`).
