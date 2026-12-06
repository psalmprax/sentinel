# SentinelNG Security

Security architecture, authentication, and compliance overview.

---

## Security at a Glance (For Executives)

### The Challenge

Banks need to balance two opposing needs:
- **Openness** - Customers want fast, easy transactions
- **Security** - Banks need to prevent fraud and protect data

### How We Solve It

SentinelNG uses a "defense in depth" approach - multiple layers of security so that if one layer is breached, others still protect the system.

```
┌─────────────────────────────────────────────────────────────┐
│                    SECURITY LAYERS                          │
├─────────────────────────────────────────────────────────────┤
│  Layer 1: API Keys     - Who are you?                      │
│  Layer 2: JWT Tokens   - Are you authorized?                │
│  Layer 3: Rate Limits  - Are you trying to overwhelm us?   │
│  Layer 4: Tenant Walls  - You can only see YOUR data        │
│  Layer 5: Encryption   - Even if accessed, data is useless│
└─────────────────────────────────────────────────────────────┘
```

### Security Features Summary

| Feature | Protection Against | Customer Benefit |
|---------|-------------------|-----------------|
| API Key Auth | Unauthorized access | Only approved systems can connect |
| JWT Tokens | Token forgery | Federated banks verified securely |
| Rate Limiting | Request floods from one client | One client can't exhaust the API for others |
| Tenant Isolation | Data leaks between banks | Every query is limited to the caller's bank (covered by the test suite and the walkthrough; see FEATURE_MAP.yaml) |
| Encryption | Data theft in transit and at rest | TLS between services; sensitive fields encrypted or hashed |

### Compliance

SentinelNG is **not certified** against PCI DSS, and no regulator has assessed it. It is built to support a
bank's own compliance (CBN guidance, NDPR/NDPA, GDPR, PCI DSS scope reduction), but certification and
regulatory sign-off need independent assessment of a real deployment. What is implemented, what each control
maps to, and what still needs an assessor: [COMPLIANCE.md](COMPLIANCE.md) and [PCI_DSS.md](PCI_DSS.md).

---

## Authentication Methods

### 1. API Key Authentication
Default authentication for all REST endpoints.

```http
X-Sentinel-Key: sk_your_api_key_here
```

- Keys are validated via `security.py` middleware
- Failed auth returns `403 Forbidden` with a logged error ID
- Keys should be rotated every 90 days

### 2. JWT Authentication
Token-based auth for federated bank access.

```bash
# Generate token
curl -X POST "http://localhost:8010/v1/admin/gateway/token?bank_code=zenith&role=analyst&tier=STANDARD"

# Use token
curl -H "Authorization: Bearer eyJ..." http://localhost:8010/v1/score
```

- HMAC-SHA256 signed
- Configurable TTL (default: 24 hours)
- Contains: `bank_id`, `bank_code`, `role`, `tier`

### 3. Multi-Tenant Bank Keys
Per-bank API keys with tenant isolation via `TenantContext`.

```http
X-Sentinel-Key: sk_bank_specific_key
X-Bank-Code: zenith
```

---

## Rate Limiting

| Tier | Limit | Use Case |
|------|-------|----------|
| FREE | 100 req/min | Testing |
| STANDARD | 1,000 req/min | Single bank |
| PREMIUM | 10,000 req/min | High-volume bank |
| UNLIMITED | No limit | Internal services |

Sliding window algorithm for accuracy (not fixed windows).

---

## Data Protection

### Sensitive Data Handling
- **Card PANs**: Never stored — only SHA-256 hashes
- **BVN Numbers**: Encrypted at rest, used only for verification calls
- **API Keys**: Hashed before storage
- **Passwords**: Not applicable (API-key only system)

### Data Isolation
- Multi-tenant requests are scoped by `bank_id`
- Federation data (shared alerts) is stored separately from bank-specific data
- Kubernetes NetworkPolicies isolate bank namespaces

---

## Input Sanitization

All transaction inputs are sanitized in both Go and Python layers:

```go
// Go: handlers.go
input.SenderID = sanitize(input.SenderID)
input.ReceiverID = sanitize(input.ReceiverID)
input.Location = sanitize(input.Location)
```

Characters stripped: `<`, `>`, `"`, `'`, `;`, `--`, `/*`

---

## CORS Configuration

```python
# main.py
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ALLOWED_ORIGINS.split(","),
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["X-Sentinel-Key", "Content-Type"],
)
```

Production: restrict `CORS_ALLOWED_ORIGINS` to your bank's domain only.

---

## Audit Logging

All API requests are logged with:
- Timestamp
- Client IP
- Request method and path
- Response status
- Processing duration

```python
# LoggingMiddleware in main.py
logger.info(f"[AUDIT] {request.client.host} {request.method} {request.url.path} → {response.status_code} ({duration:.2f}ms)")
```

---

## Insider Threat Mitigation

SentinelNG includes a specialized `SentinelInsider` analytics engine to monitor staff activity:

| Detection Scenario | Indicator | Risk Weight |
|-------------------|-----------|-------------|
| **Bulk Export** | Abnormal data discharge from administrative panels | HIGH (+40) |
| **Cross-branch Access** | Accessing customer records outside assigned branch registry | MEDIUM (+30) |
| **Off-hours Access** | System interaction during late-night hours (11 PM - 5 AM) | LOW (+25) |

Combined anomalies (e.g., Bulk export at 2 AM from a restricted branch) will trigger immediate `ACCOUNT_FREEZE` and high-priority analyst cases.

---

## Compliance

| Standard | Status | Notes |
|----------|--------|-------|
| CBN AML Reporting | ✅ Implemented | CBN-F-102 CSV export |
| KYC/PEP Screening | ✅ Implemented | PEP, sanctions, fraud watchlists |
| Data Encryption | ✅ TLS in transit | At-rest via PostgreSQL encryption |
| PCI-DSS | ⬜ Certification pending | Architecture supports requirements |
| ISO 27001 | ⬜ Certification pending | Requires organizational audit |

---

## Security testing: what is done and what is not

**Automated, on every push to `master`, `main` and `stage` (CI):**
- `pip-audit` on the default install;
- `bandit` (medium severity and above) on `sentinel-ng-core/app`. Each accepted finding is marked `# nosec` in the code with its reason: development defaults under `/tmp` that production refuses, the container's 0.0.0.0 bind, and the model `pickle` load, which in production accepts only reviewer-approved SHA-256 digests;
- **API fuzzing** (Schemathesis, `tests/fuzz`): 15 generated requests per operation, about 190 operations, with a valid key. Any 5xx fails the build, except a 503 that names an unconfigured provider;
- **route-wide security tests** (`tests/test_route_security.py`), which enumerate every route rather than a chosen few:
  - only a reviewed list answers without credentials;
  - every size, count and time-window parameter has an upper bound;
  - a score-only key cannot use any admin write;
  - a bank's admin key cannot change any platform-wide setting;
  - no read route returns another bank's data, even when given that bank's IDs;
- `govulncheck` on the Go service (reachable code only);
- `npm audit --audit-level=high` on the console and the JavaScript SDK;
- a container image scan (Trivy).

The optional CrewAI agents have their own `requirements-agents.txt`, which the CI pipeline is set up to audit for known vulnerabilities (CI has not run since its billing stopped; `pip-audit` found none locally on 2026-12-06). They are kept out of the default install because their dependency tree carried unfixed vulnerabilities.

**Hardening in 2.7.1:**
- **XML parsing.** Sanctions lists are parsed with `defusedxml`; DTDs and entities are refused.
- **Storage.** Production refuses `/tmp`-style storage for evidence and models, and creates those directories with mode 0700.
- **Liveness.** Challenges are shared across replicas, bound to an account, single-use and attempt-limited.
- **Crypto screening.** Wallet addresses are validated before reaching the chain-analysis URL.
- **No tipping off.** The AI investigation narrative is no longer sent to the customer.
- **Data sent to the LLM.** The investigator tools give an external LLM only minimal, non-personal transaction fields, marked as data rather than instructions.

**Found and fixed by the 2.7.2 testing:**
- **Privilege escalation between banks.** A bank's own admin key could register new banks, activate them, and suspend other banks (`/v1/tenant/banks`). Those routes checked the `admin` permission but not whether the key belonged to a bank. They now require a platform credential.
- **Memory exhaustion.** The training endpoints accepted any `n_samples`. One request with a huge value made the API allocate until the process was killed. Ten more size parameters were unbounded, among them the funds-tracing hop count, whose cost grows exponentially. All are bounded now, and the route-wide test keeps it so.
- **Server errors from bad input.** These returned 500 and now return 4xx:
  - IDs and offsets beyond the database's integer range, on SQLite and PostgreSQL;
  - a JSON list as the currency;
  - a negative amount into the ML scoring endpoints;
  - an impossible 3DS purchase date.

**Not done: an independent penetration test.** Automated scanning and code review do not replace one. Before handling live payments, commission one from an accredited firm (CREST or equivalent, as your regulator requires), covering:
- the API;
- the console, including the single sign-on flow;
- the Go edge;
- the deployment manifests;
- tenant isolation.

## Security Recommendations for Production

1. **Rotate API keys** every 90 days
2. **Enable TLS** on all NATS connections
3. **Use Kubernetes Secrets** for all credentials (never env file in production)
4. **Enable PostgreSQL SSL** with `sslmode=verify-full`
5. **Set `ENV=production`** to disable debug endpoints
6. **Restrict CORS** to your bank's domains only
7. **Enable 3DS and biometrics** for high-risk transactions
8. **Monitor audit logs** for anomalous admin access patterns
