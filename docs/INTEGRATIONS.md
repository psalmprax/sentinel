# Integrations

Every outbound system is either **live**, when its configuration is present, or **simulated**. Simulated actions are logged and return `"simulated": true`; they never pretend to have reached the outside world. The console's **System** page shows each integration's mode, its last success or error, its call count and its circuit state.

All live HTTP calls share one client (`app/integrations.py`). It provides:
- timeouts;
- retries with exponential back-off, on network errors, 5xx and 429 only;
- a circuit breaker per provider: after 5 consecutive failures, calls fail fast for 60 seconds;
- idempotency keys on state-changing calls;
- optional mutual TLS and HMAC request signing.

## Core banking

SentinelNG talks to a small REST facade the bank puts in front of its core (Finacle, T24, Flexcube…). That keeps core-specific code inside the bank.

| Variable | Purpose |
|---|---|
| `CORE_BANKING_URL` | Base URL of the facade. Unset means simulated. |
| `CORE_BANKING_SIGNING_SECRET` | HMAC secret for request signing |
| `CORE_BANKING_CLIENT_CERT`, `CORE_BANKING_CLIENT_KEY` | Client certificate for mutual TLS |
| `CORE_BANKING_CA_BUNDLE` | CA bundle for the facade's certificate |

| Call | Request | Response | Used when |
|---|---|---|---|
| `POST /reversals` | `{transaction_id, reason}`; header `Idempotency-Key: reverse-<txn>` | `{reference, message?}` | An analyst resolves a case as fraud |
| `POST /accounts/{id}/restrictions` | `{type: "PND", reason}` | `{reference}` | An account is frozen by an analyst or by auto-freeze (Post-No-Debit) |
| `DELETE /accounts/{id}/restrictions/PND` | – | `{reference}` | An account is unfrozen |
| `GET /customers/{id}/contact` | – | `{phone, email}` | A customer fraud alert is sent |

**Signature.** Signed requests carry `X-Sentinel-Timestamp` and `X-Sentinel-Signature: sha256=<hex>`. The hex value is `HMAC_SHA256(secret, timestamp + "\n" + METHOD + "\n" + path + "\n" + body)`. Reject requests whose timestamp is more than 5 minutes old.

**Failure behaviour.** A core outage never blocks a SentinelNG freeze or case decision. The result records `"status": "failed"` and the error, and the audit entry includes it.

## Customer SMS and email

| `SMS_PROVIDER` | Variables | Notes |
|---|---|---|
| `termii` | `TERMII_API_KEY`, `TERMII_SENDER_ID`, `TERMII_CHANNEL` (`dnd` by default), `TERMII_BASE_URL` | Nigerian routes. `dnd` reaches numbers on the Do-Not-Disturb register for transactional messages. |
| `africastalking` | `AT_USERNAME`, `AT_API_KEY`, `AT_SENDER_ID`, `AT_BASE_URL` | Use `https://api.sandbox.africastalking.com` while testing. |
| `twilio` | `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_FROM` | |
| unset | – | Simulated |

Email uses SMTP: `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM` and `SMTP_STARTTLS`.

Numbers are normalised to E.164 (`0803…` becomes `+234803…`). Alerts go only to contact details returned by core banking; SentinelNG never guesses a number. The rules `notification_sms_enabled` and `notification_email_enabled` switch the channels. Admins can send a test SMS from **System**.

## NIBSS

The BVN, NIP and fraud-desk adapters use live endpoints when `NIBSS_BVN_API_KEY`, `NIBSS_NIP_API_KEY` or `NIBSS_FRAUD_API_KEY` is set. Access requires NIBSS onboarding. Until then they are simulated and shown as such.

## Consortium

Banks share fraud indicators as `HMAC_SHA256(CONSORTIUM_KEY, "<type>:<normalised value>")`. No account numbers, names or amounts are exchanged.

| Variable | Purpose |
|---|---|
| `CONSORTIUM_MEMBER_ID` | This bank's member code |
| `CONSORTIUM_KEY` | Hashing key shared by all members. Agree and rotate it through a key ceremony. |
| `CONSORTIUM_SIGNING_SECRET` | Secret this bank signs its feed with. Give it to peers. |
| `CONSORTIUM_PEERS` | JSON list: `[{"id": "058", "url": "https://…/v1/consortium/feed", "secret": "<peer's signing secret>", "api_key": "<read key the peer issued you>"}]` |
| `CONSORTIUM_SYNC_SECONDS` | Pull interval (default 300) |

**What is shared.** With `consortium_sharing_enabled` on, the feed contains:
- receiving accounts of cases analysts reversed as fraud (category `mule`);
- block-listed accounts, devices and phones (`mule`, `fraud_device` and `fraud_phone`).

**How the feed is served and checked.**
- `GET /v1/consortium/feed?since=` returns the feed, signed in `X-Consortium-Signature`.
- Feeds are verified against the peer's secret before anything is stored, and a bank's own feed is refused.
- A hub can push feeds to `POST /v1/admin/consortium/ingest`.

**How reports are used.** With `consortium_enabled` on, a party reported by other members raises `CONSORTIUM_REPORTED`: +20, plus 10 per extra reporting bank, up to 40. Payments to that party get the `REPORTED_RECEIVER` warning.

**Privacy note.** Members can test any identifier they already hold against the indicators. That is the purpose of the exchange, so treat `CONSORTIUM_KEY` as sensitive as the data itself.

## Durable events (NATS JetStream)

With `NATS_JETSTREAM=true` (the Compose default), every `sentinel.*` event is stored in the `SENTINEL` stream for 7 days.
- **De-duplication.** Publishes carry `Nats-Msg-Id`, so a retried publish within 2 minutes is stored once.
- **Delivery to the worker.** The worker consumes through durable consumers with explicit acknowledgement. A failed handler is redelivered after 5 seconds, up to 5 times, and a restarted worker resumes where it stopped.
- **Fallback.** If the stream is unavailable, events fall back to plain NATS (at most once).
