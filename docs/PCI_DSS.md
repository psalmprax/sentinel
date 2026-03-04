# PCI-DSS Compliance Guide

SentinelNG's architecture alignment with PCI-DSS v4.0 requirements.

> [!IMPORTANT]
> PCI-DSS certification requires a formal Qualified Security Assessor (QSA) audit.
> This document maps SentinelNG's architecture to PCI-DSS requirements to
> facilitate the certification process.

---

## Compliance Status Overview

| PCI-DSS Requirement | Status | Implementation |
|---------------------|--------|----------------|
| **Req 1**: Network Security Controls | ✅ Implemented | K8s NetworkPolicies, namespace isolation |
| **Req 2**: Secure Configurations | ✅ Implemented | Env-based config, no default passwords |
| **Req 3**: Protect Stored Account Data | ✅ Implemented | SHA-256 hashing, no PAN storage |
| **Req 4**: Encrypt Transmission | ⚠️ Partial | TLS configurable, not enforced by default |
| **Req 5**: Malware Protection | ⬜ N/A | Cloud/container-based deployment |
| **Req 6**: Secure Development | ✅ Implemented | Input sanitization, dependency scanning |
| **Req 7**: Restrict Access | ✅ Implemented | API key auth, JWT, role-based access |
| **Req 8**: Identify Users | ✅ Implemented | API keys, JWT with bank_id/role |
| **Req 9**: Physical Access | ⬜ N/A | Cloud deployment |
| **Req 10**: Log & Monitor | ✅ Implemented | Audit middleware, request logging |
| **Req 11**: Test Security | ⚠️ Partial | Rate limiting, but no formal pen testing |
| **Req 12**: Security Policy | ⬜ Required | Organizational policy document needed |

---

## Requirement 1: Network Security Controls

### What PCI-DSS Requires
Firewalls and network segmentation to protect cardholder data.

### SentinelNG Implementation
- **Kubernetes NetworkPolicies** isolate bank namespaces
- **NATS TLS** for encrypted inter-service communication
- **Ingress controller** with rate limiting and WAF rules
- **Service mesh** ready (Istio/Linkerd compatible)

### Files
- `infra/k8s/federation.yaml` — NetworkPolicy definitions
- `infra/k8s/ingress.yaml` — Ingress rules

### Gap
- ⬜ Formal network segmentation documentation
- ⬜ Annual penetration testing results

---

## Requirement 3: Protect Stored Account Data

### What PCI-DSS Requires
Primary Account Numbers (PANs) must be rendered unreadable.

### SentinelNG Implementation
- **PANs are NEVER stored** — only SHA-256 hashes
- **BVN numbers** used only for verification, not stored raw
- **API keys** hashed before database storage
- **Device IDs** hashed with SHA-256

### Files
- `app/security.py` — API key validation
- `app/biometric_adapter.py` — BVN hash handling
- `app/device_fingerprint_v2.py` — Device hash generation

### Evidence
```python
# API keys are hashed (security.py)
key_hash = hashlib.sha256(api_key.encode()).hexdigest()

# Device IDs are hashed (device_fingerprint_v2.py)
composite = hashlib.sha256(raw.encode()).hexdigest()
```

---

## Requirement 7: Restrict Access

### What PCI-DSS Requires
Limit access to system components and cardholder data by business need-to-know.

### SentinelNG Implementation
- **API Key authentication** on all endpoints
- **JWT tokens** with role-based claims (analyst, admin)
- **Rate limiting** per client tier (Free/Standard/Premium/Unlimited)
- **Multi-tenant isolation** (bank_id scoping)

### Files
- `app/security.py` — Auth middleware
- `app/api_gateway.py` — JWT + rate limiting
- `app/tenant_service.py` — Tenant context isolation

---

## Requirement 8: Identify Users

### Authentication Methods

| Method | Use Case | Implementation |
|--------|----------|----------------|
| API Key | External API access | `X-Sentinel-Key` header |
| JWT | Federation/internal | HMAC-SHA256, 24h TTL |
| Biometric | High-risk transactions | Face ID, Fingerprint, BVN |
| 3D Secure | Card-not-present | EMVCo 3DS 2.0 |

---

## Requirement 10: Log and Monitor

### Audit Logging

Every API request is logged with:
```
[AUDIT] {client_ip} {method} {path} → {status} ({duration}ms)
```

### Report Generation
- `app/audit_export.py` — CSV audit reports
- `app/cbn_reporter.py` — CBN-F-102 regulatory CSV
- Executive summary endpoint: `GET /v1/admin/audit/summary`

---

## Requirement 11: Test Security

### Current Controls
- **Rate limiting**: slowapi + custom sliding window
- **Input sanitization**: SQL injection, XSS prevention
- **CORS**: Configurable allowed origins

### Required for Certification
- ⬜ Annual penetration testing by QSA
- ⬜ Quarterly ASV (Approved Scanning Vendor) scans
- ⬜ Internal vulnerability scanning

---

## Self-Assessment Checklist

### Pre-Audit Actions Required

- [ ] Enforce TLS on all connections (set `NATS_TLS=true`)
- [ ] Enable PostgreSQL SSL (`sslmode=verify-full`)
- [ ] Create formal Information Security Policy document
- [ ] Conduct penetration test with licensed QSA
- [ ] Schedule quarterly ASV vulnerability scans
- [ ] Document incident response procedures
- [ ] Establish change control process documentation
- [ ] Train all team members on security awareness
- [ ] Set up log retention (minimum 1 year)
- [ ] Configure alerts for anomalous admin access patterns

### Estimated Certification Timeline

| Phase | Duration | Cost Estimate |
|-------|----------|---------------|
| Gap analysis | 2 weeks | $5K |
| Remediation | 4-8 weeks | Engineering time |
| QSA assessment | 4 weeks | $30-50K |
| Total | 3-4 months | ~$50K+ |

---

## SAQ (Self-Assessment Questionnaire) Type

SentinelNG processes but **does not store** cardholder data, making it eligible for:
- **SAQ D** (Service Provider) — most likely applicable
- **SAQ A** — if only API integration (no card data handling)

Consult your QSA for the correct SAQ type based on your deployment model.
