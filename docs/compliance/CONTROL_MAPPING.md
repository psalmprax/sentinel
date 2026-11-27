# Control mapping for SOC 2 and ISO/IEC 27001:2022: draft

**Status: draft for the auditor.** It maps what SentinelNG provides to the SOC 2 Trust Services Criteria and
ISO/IEC 27001:2022 Annex A, and names the controls the operator must run. It isn't an attestation: an audit
covers the bank's or operator's whole environment and people, of which the software is one part. "Evidence"
points to where an auditor can see the control.

## SOC 2 Trust Services Criteria

| Criteria | SentinelNG control | Evidence | Operator must |
|---|---|---|---|
| CC6.1 logical access | API keys with scopes (score, read, write, admin), expiry, rotation, revocation; OAuth2 client credentials; OIDC for the console | `security.py`, `api_key_manager.py`, `tests/test_route_security.py` | Issue keys per integration; disable the master key after bootstrap |
| CC6.1 segregation between banks | Tenant scoping on every customer table; platform-only admin areas | `tenancy.py`, `tests/test_tenant_isolation_v28.py` | Give each bank its own keys |
| CC6.3 least privilege | Admin-only areas (keys, insider risk, staff profiles, subject access, regulatory export) | `security.required_scope` | Review admin keys quarterly |
| CC6.6 transmission | TLS to NATS and Redis with CA checks; PostgreSQL `verify-full` required in production | `config.py`, `tls_env.py`, `infra/k8s` | Manage certificates and rotation |
| CC6.7 data at rest | KYC profiles AES-256-GCM; identifiers keyed-hashed; model signing key outside the database | `customer_profiles.py`, `config.hashing_key` | Encrypted volumes; key custody |
| CC7.1 vulnerability management | Dependency audit, Trivy scans, bandit, fuzzing in CI | `.github/workflows/ci.yml` | Patch within SLA; scan running images |
| CC7.2 monitoring | Prometheus metrics, readiness with dependency states, degraded-mode status, audit log | `/metrics`, `/v1/ready`, `/v1/admin/degraded` | Alerting and on-call |
| CC7.3–7.5 incidents | Runbook, degraded-mode policy and drills | `docs/OPS_RUNBOOK.md` | Incident process, post-incident reviews |
| CC8.1 change management | CI on every change; migrations checked against models; manifests validated; four-eyes model promotion; rule shadow mode | CI, `alembic check`, `validate_manifests.py` | Branch protection, approvals |
| A1.2 availability | Replicas, PodDisruptionBudgets, JetStream durability, edge fallback, outbox | `infra/k8s/availability.yaml`, kubernetes-smoke CI job | Capacity, multi-zone |
| A1.3 recovery | Backups with checksums; restore drill in CI; DR manifests | `infra/backup/`, python-postgres CI job | Off-site copies; drill schedule |
| C1.1 confidentiality | Credential redaction in logs, no keys in URLs, LLM gets only codes and counts | `compliance.py`, `tests/test_investigator_privacy.py` | Log access control |
| C1.2 disposal | Retention job for scoring, session, login and staff data, with legal holds | `compliance.run_retention` | Schedule it; keep its output |
| PI1 processing integrity | Idempotent scoring, reason codes on every decision, hash-chained audit log | `/v1/score`, `audit` | Reconcile with core banking |
| P (privacy) | DPIA draft, subject access export, retention | [DPIA.md](DPIA.md) | Privacy notices, DPO |

## ISO/IEC 27001:2022 Annex A (technological and selected organisational controls)

| Control | SentinelNG | Operator |
|---|---|---|
| 5.15 Access control, 8.2 Privileged access, 8.5 Secure authentication | Scoped keys, admin-only areas, OIDC console sign-in | Joiner/mover/leaver process |
| 5.23 Cloud services | Runs in the bank's environment | Supplier assessment of the hosting provider |
| 5.28 Collection of evidence | Hash-chained audit log; case evidence export | Chain of custody |
| 5.34 Privacy and protection of PII | Hashing, encryption, retention, subject access | DPIA, notices |
| 8.7 Protection against malware | Read-only root filesystems, non-root containers, dropped capabilities | Host hardening |
| 8.8 Technical vulnerabilities | CI scanning, pinned dependencies | Patch management |
| 8.9 Configuration management | Production refuses unsafe settings at start-up | Configuration baselines |
| 8.12 Data leakage prevention | Credential redaction; minimal data to LLM | DLP tooling |
| 8.13 Backup | Backup and restore drill | Off-site, encrypted backups |
| 8.15 Logging, 8.16 Monitoring | Audit log, metrics, degraded-mode status | SIEM, retention |
| 8.20–8.22 Network security and segregation | NetworkPolicies, TLS between services, tenant isolation | Firewalls, segmentation |
| 8.24 Cryptography | AES-256-GCM, HMAC-SHA256, TLS 1.2+ | Key management |
| 8.25–8.29 Secure development and testing | CI with tests, fuzzing, security tests, review | SDLC policy |
| 8.32 Change management | CI gates, migrations checked, model four-eyes | CAB process |
| 8.34 Protection during audit testing | Degraded-mode drills and shadow modes test without affecting decisions | Test windows |

## Gaps the operator must close before an audit

- Formal policies: access control, incident response, business continuity, supplier management.
- People controls: background checks, training, a disciplinary process.
- Physical and hosting controls.
- An independent penetration test of the deployed system.
- Evidence collection over the audit period (SOC 2 Type II usually covers 6–12 months).
- PCI DSS, if card data is in scope: [../PCI_DSS.md](../PCI_DSS.md) is a self-assessment and does not replace
  an assessment by a QSA.
