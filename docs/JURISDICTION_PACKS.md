# Jurisdiction Packs — Market Adaptation Guide

SentinelNG separates **market-neutral fraud machinery** from **country-specific financial-rails integrations**. This document is the playbook for launching a new market without touching the engine.

---

## 1. Architecture

```
┌──────────────────────────────────────────────────────┐
│  Jurisdiction-neutral core (shared by every market)  │
│  scoring · ML/ensemble/LSTM · graph mule detection   │
│  geo intelligence · case management · federation     │
│  KYC watchlists · audit · dashboards                 │
└──────────────────────┬───────────────────────────────┘
                       │  app/jurisdictions/base.py
                       │  (neutral contracts)
        ┌──────────────┼──────────────┬───────────────┐
        ▼              ▼              ▼               ▼
   identity       fraud intel    name inquiry   regulatory
   verifier       provider       provider       reporter
        ▲              ▲              ▲               ▲
        └──────────────┴──────┬───────┴───────────────┘
                              │
                 app/jurisdictions/<country>.py
                 "jurisdiction pack" per market
                              │
              SENTINEL_JURISDICTION=ng | ke | gb | ...
```

### The pack contract (`app/jurisdictions/base.py`)

A `JurisdictionPack` bundles up to four capabilities; each may be `None` when the market has no equivalent:

| Capability | Neutral contract | Nigeria implementation |
|---|---|---|
| Identity verification | `IdentityVerifier.verify_identity()` → `IdentityVerificationResult` | BVN via NIBSS |
| Fraud intelligence | `FraudIntelProvider.fraud_lookup()` / `.report_suspicious_activity()` → `FraudIntelResult` | NIBSS fraud DB |
| Name inquiry (VoP) | `NameInquiryProvider.confirm_name()` → `NameInquiryResult` | NIP name inquiry |
| Regulatory reporting | `RegulatoryReporter.export_regulatory_csv()` | CBN-F-102 CSV |

**Fail-closed rule:** any endpoint whose capability is missing returns `501 NOT_SUPPORTED_IN_JURISDICTION`; providers that are configured but unreachable return `503`. Neither ever fabricates success (per `anti_hullicination.md`).

---

## 2. Neutral API surface

New integrations should target these endpoints instead of `/v1/nibss/*`:

| Endpoint | Purpose | Legacy alias (Nigeria-only) |
|---|---|---|
| `GET  /v1/jurisdiction` | Capability discovery for clients | — |
| `POST /v1/identity/verify` | Customer ID verification | `POST /v1/nibss/bvn/verify` |
| `POST /v1/intel/fraud/lookup` | Shared fraud-db check | `POST /v1/nibss/fraud/lookup` |
| `POST /v1/intel/fraud/report` | Suspicious-activity filing | `POST /v1/nibss/report` |
| `GET  /v1/payments/name-inquiry/{acct}` | Beneficiary name confirmation | `GET /v1/nibss/nip/name-inquiry/{acct}` |
| `GET  /v1/admin/regulatory/export` | Regulator-format return | `GET /v1/admin/reports/cbn` |

The regulatory kill-switch inside `POST /v1/score` (auto-report at risk ≥ 90) also routes through the active pack.

---

## 3. Adding a market — step by step

### Step 1: Create the pack module

```python
# app/jurisdictions/kenya.py
from .base import FraudIntelResult, IdentityVerificationResult, JurisdictionPack

class KenyanIdentity:
    async def verify_identity(self, id_number, biometrics=None):
        # Call IPRS / local eKYC provider over HTTP; fail closed when unconfigured.
        ...

class KamuNetFraudIntel:
    async def fraud_lookup(self, account, include_history=False): ...
    async def report_suspicious_activity(self, transaction_id, amount, parties, reason): ...

def build_pack() -> JurisdictionPack:
    return JurisdictionPack(
        code="ke", name="Kenya", default_currency="KES",
        identity=KenyanIdentity(),
        fraud_intel=KamuNetFraudIntel(),
        name_inquiry=None,      # no national VoP yet → explicit gap
        regulatory=None,
    )
```

### Step 2: Register it

```python
# app/jurisdictions/__init__.py
_REGISTRY = {
    "ng": ("Nigeria", _nigeria),
    ...
    "ke": ("Kenya", _kenya),   # def _kenya(): from . import kenya; return kenya.build_pack()
}
```

A pack also carries its market's starting rule values in its own currency (`rule_defaults`), the
sanctions lists its banks must screen (`sanctions_lists`), the large-transaction threshold, the
domestic country codes and the data region. Many markets need no new code at all: the `intl`
pack plus the generic provider adapters below cover them by configuration.

### Step 3: Configure and verify

```bash
SENTINEL_JURISDICTION=ke
curl -H "X-Sentinel-Key: $KEY" https://host/v1/jurisdiction
```

### Step 4: Prove it (release-gate evidence)

Per `anti_hullicination.md`, a pack is **implemented** only with passing integration tests against the real provider:

- [ ] Happy-path test per capability against the provider's staging environment
- [ ] Unconfigured-credentials test asserting fail-closed (`503`/unavailable result)
- [ ] Latency measurement within the sub-100ms scoring budget (name inquiry must be cached or parallelized, not inline-blocking `/v1/score`)
- [ ] Regulatory export byte-for-byte accepted by a sample filing (or regulator sandbox)
- [ ] Bank/partner acceptance sign-off on action semantics (freeze/MFA/review)

---

## 3a. Shipped packs (2.7)

| Code | Market | Currency | Sanctions lists | Payee check | Regulatory return |
|---|---|---|---|---|---|
| `ng` | Nigeria | NGN | UN, Nigeria list (CUSTOM), OFAC | NIP name inquiry (NIBSS) | CBN-F-102 CSV; goAML for the NFIU |
| `eu` | European Union (SEPA) | EUR | EU, UN | Verification of Payee (IBAN checked) | goAML ZIP |
| `uk` | United Kingdom | GBP | UK Sanctions List, UN | Confirmation of Payee | UK SAR worksheet |
| `us` | United States | USD | OFAC, UN | Account-ownership check | FinCEN SAR worksheet |
| `in` | India | INR | UN, UAPA list (CUSTOM) | Generic name check | STR worksheet (FIU-IND FINnet) |
| `br` | Brazil | BRL | UN, CUSTOM | DICT name check | STR worksheet (COAF SISCOAF); Pix night limit on |
| `ke` | Kenya | KES | UN, CUSTOM | Generic name check | goAML (FRC) |
| `intl` | Any other market | `SENTINEL_REPORTING_CURRENCY` | `SENTINEL_SANCTIONS_LISTS` (default UN) | Generic name check | goAML ZIP |

Every pack can also export goAML (`GET /v1/admin/regulatory/export?format=goaml`).

### Generic provider contract

`app/jurisdictions/generic.py` speaks one small JSON contract per capability, so connecting a
national provider (a VoP/CoP service, an eID or KYC vendor) is configuration plus, at most, a
thin mapping on the provider's or the bank's gateway side:

| Capability | Endpoint variable | Request | Response |
|---|---|---|---|
| Payee-name check | `{PREFIX}_NAME_CHECK_URL` | `{"account", "bank_code", "name"}` | `{"result": "MATCH"\|"CLOSE_MATCH"\|"NO_MATCH"\|"NOT_POSSIBLE", "account_name"}` |
| Identity | `{PREFIX}_IDENTITY_URL` | `{"id_number", "biometrics"}` | `{"verified", "match_score", "attributes"}` |

Prefixes: `EU_VOP`, `EU_ID`, `UK_COP`, `UK_ID`, `US_ACCOUNT_CHECK`, `US_ID`, `INTL_NAME_CHECK`, `INTL_ID`.
Each takes `{PREFIX}_API_KEY` (bearer), `{PREFIX}_TIMEOUT_SECONDS` and `{PREFIX}_MTLS_*`, and goes
through the resilient client (retries, circuit breaker). A provider that can't answer is
`available: false` (503 on the API), never a guessed verdict.

### Currency

All rules work in the pack's reporting currency. Payments in other currencies are converted with
the rates published to `PUT /v1/admin/fx/rates` (shared by every replica; `FX_RATES_PATH` seeds
them) and the converted amount is stored as `base_amount`. A currency with no rate is never
guessed: the payment goes to review (`FX_RATE_UNAVAILABLE`).

## 4. Market notes (as of Aug 2026)

Demand context — regulators worldwide now mandate exactly the capabilities this platform ships:

### United Kingdom 🇬🇧 (`uk`, shipped in 2.7)
- **Driver:** PSR mandatory APP-fraud reimbursement (since Oct 2024): sending PSPs reimburse within 5 business days; **receiving PSPs pay 50%** (£85k cap). Receiving-side inbound-payment scoring is now a direct P&L item.
- **Pack mapping:** name inquiry → Confirmation of Payee (CoP); fraud intel → 72h suspicious-payment delay workflow + Cifas/JMLIT feeds; regulatory → NCA SARs (SAR Portal), FCA reporting.
- **Watch out:** hyper-competitive incumbent space (Featurespace, Feedzai, Sardine). Enter only with a named pilot bank.
- **Engine fit:** graph mule detection maps directly to receiving-bank liability reduction.

### Brazil 🇧🇷 (`br`)
- **Driver:** Pix MED 2.0 (Feb 2026, enforcement May 2026): fund tracing across **5 mule layers**, simultaneous chain-blocking, 11-day dispute window. ~91% of R$6.5B stolen was unrecoverable pre-MED-2.0 due to mule dispersal.
- **Pack mapping:** identity → eCPF/eCNPJ + biometric providers; name inquiry → Pix key lookup (DICT); fraud intel → MED chain-block event ingestion; regulatory → BACEN reporting.
- **Engine fit:** strongest match — multi-hop mule-chain tracing is SentinelNG's headline graph feature. Two of three fraudulent Pix receivers are business accounts → merchant analytics applies.

### Kenya / East Africa 🇰🇪 (`ke`)
- **Driver:** Mobile-money fraud growth (M-PESA), RAMAL/KBA-style KYC; PaySim training data already models East-African patterns.
- **Pack mapping:** identity → IPRS + KRA PIN; name inquiry → PSP send-money name check; regulatory → CBK returns, FATF-aligned SAR format.
- **Advantage:** least incumbent competition; USSD adapter experience transfers directly.

### United States 🇺🇸 (`us`, shipped in 2.7)
- **Driver:** FedNow/RTP irrevocable credit-push fraud; Nacha 2026 credit-push enhancements (fund-freeze obligations); FSWG dispute principles (May 2026).
- **Pack mapping:** identity → SSA/ID verification vendors; fraud intel → Early Warning Services-style exchanges; regulatory → FinCEN SAR. 2.7 ships a SAR *worksheet* (CSV with the E-Filing fields and FinCEN categories); generating the BSA XML batch itself is still to do.
- **Watch out:** Reg E vs UCC 4A coverage gaps mean product positioning should emphasize authorized-push (APP scam) detection.

### European Union 🇪🇺 (`eu`, shipped in 2.7)
- **Driver:** EU Instant Payments Regulation (Oct 2025 deadlines): Verification-of-Payee mandatory, <10s settlement, fraud-data sharing under PSD3/PSR drafting.
- **Pack mapping:** name inquiry → SEPA VoP scheme (this is *the* mandated feature); regulatory → national FIU SAR formats vary by member state → likely one pack per country reusing a shared base.

### Cross-border (federation-first)
BIS CPMI (2026) identifies cross-border mule tracking as the industry's structural gap. SentinelNG's NATS federation layer is a direct answer; prioritize inter-pack message compatibility (shared alert/query schema) so packs can federate across borders later.

---

## 5. Environment variables

| Variable | Purpose | Default |
|---|---|---|
| `SENTINEL_JURISDICTION` | Active pack code: `ng`, `eu`, `uk`, `us`, `intl` | `ng` |
| `SENTINEL_REPORTING_CURRENCY` | Overrides the pack's reporting currency (required for `intl`) | pack's |
| `SENTINEL_HOME_COUNTRIES` | `intl`: domestic ISO-2 codes, comma-separated | — |
| `SENTINEL_AMOUNT_SCALE` | `intl`: local currency units per USD, to size the starting thresholds | `1` |
| `SENTINEL_SANCTIONS_LISTS` | `intl`: required lists (UN, OFAC, EU, UK, CUSTOM) | `UN` |
| `FX_RATES_PATH` / `FX_MAX_AGE_HOURS` | Seed file for exchange rates / age after which rates are flagged stale | — / `48` |
| `SCORING_HIGH_VALUE_THRESHOLD` | Overrides the pack's starting high-value threshold | pack's |
| `SCORING_SUBSTANTIAL_THRESHOLD` | Overrides the pack's starting substantial-amount threshold | pack's |
| `SIM_SWAP_API_URL` / `SIM_SWAP_API_TOKEN` | Operator SIM-swap check (CAMARA) | — |
| `KYC_FAIL_CLOSED_RUNTIME` | Hard mode: raise (fail the transaction) when sanctions screening cannot run, instead of soft-flagging. Startup always validates the file parses regardless. | `false` |

Plus all existing `NIBSS_*` / provider credentials, which remain scoped to the Nigeria pack.

**KYC availability semantics:** production startup requires a parseable, non-empty watchlist file; soft runtime mode returns flagged-unavailable results with throttled self-heal reload (60s) so a repaired file is picked up without restart; hard mode refuses unscreened transactions outright.

---

## 6. Remaining Nigeria couplings (known, documented, acceptable)

These were deliberately **not** abstracted to avoid churn; each is small and listed here so future pack authors know what to expect:

1. **Legacy `/v1/nibss/*` routes** — kept as Nigeria-branded aliases for backward compatibility. Frozen; new features go through neutral routes only.
2. **`identity_scorer.py`** — onboard-scoring calls `bvn_verifier` directly. A new market injects its own verifier here (constructor already accepts one; only the default singleton is NG-specific).
3. ~~Currency defaults~~ — resolved in 2.7: the default is the pack's reporting currency and foreign amounts are converted.
4. ~~Scorer default thresholds~~ — resolved in 2.7: packs carry their own starting values.
5. **`geo_intelligence.py` city table** — Nigerian reference coords used for free-text location strings only; IP resolution already uses MaxMind (`GEOIP_DB_PATH`) and is global.
6. **`ussd_adapter.py` examples/patterns** — `*737#`-style strings are documentation flavor; detection logic (IMSI delta, LAC velocity, session storm) is market-neutral.
7. **`mpc_federation.py` demo nodes** — hardcoded Nigerian bank list is development-demo only (production raises `Federation node lookup is not implemented`). Real node registry is a prerequisite for any production federation, regardless of market.
8. **CBN/SAR XML generators** — `cbn_reporter.py`, `sar_generator.py` formats are regulator-specific by definition; they live behind `RegulatoryReporter` in the ng pack and equivalents get written per market.

---

## 7. Design rules for pack authors

1. **No business logic in packs.** Packs translate rails ↔ neutral contract. Risk decisions stay in the core.
2. **Fail closed, always.** Unconfigured provider ⇒ explicit unavailable result/error string, never a synthetic pass (see `nibss_adapter.py` for the house pattern).
3. **Cache provider reads** via `app.redis_cache.cache` where latency matters (wallet screening caches 1h; IMSI lookups 5m).
4. **Never block the scoring hot path** on a remote call that isn't budgeted; measure before wiring into `calculate_risk`.
5. **Every capability ships with its negative tests** — the capability-gap suite in `tests/test_jurisdictions.py` must pass for your pack with an empty `JurisdictionPack`.
