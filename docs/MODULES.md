# Module inventory

`sentinel-ng-core/app` has grown to about 100 modules, and not all of them are equally real. This page records the status of each one, so nobody mistakes a demonstration for a control.

**Status key**

| Status | Meaning |
|---|---|
| **Core** | In the live decision or case path. Reviewed and covered by the 2.3–2.6 test suites. |
| **Platform** | Infrastructure every request relies on. Reviewed and tested. |
| **Integration** | Talks to an outside system. Live when configured, simulated otherwise; the **System** page shows which. |
| **Experimental** | Uses fixed, random or synthetic inputs. Switched off unless `SENTINEL_EXPERIMENTAL=true`: its endpoints return 404 and it adds nothing to scores. |
| **Not wired** | Not imported by any live path. Kept for reference; candidates for removal. |

## Core

| Module | Role |
|---|---|
| `decisioning.py` | The decision pipeline: hard stops, base rules, velocity, profile, fan-in, pass-through, consortium, screening, session signals, ML, policy, shadow |
| `scorers.py` | Base rules: amount bands, narration markers, configured mule accounts and locations, USSD (with experimental contributors gated) |
| `rules_engine.py` | Runtime rules, validation, caching, shadow overrides |
| `lists.py`, `lists_routes.py` | Block, watch and allow lists (tenant-aware) |
| `session_intel.py` | Session signals, attestation verdicts, customer warnings |
| `payment_controls.py` | CBN instant-payment controls: device binding, cool-down, opt-out, limits |
| `consortium.py` | Shared fraud indicators between banks |
| `model_registry.py`, `model_routes.py` | Models trained on outcomes; evaluation, promotion, rollback |
| `insights.py` | Backtesting, shadow mode, rule performance, calibration, entity 360, model health |
| `admin.py`, `analytics.py` | Investigation queue, SLA, assignment, overview figures |
| `sla.py` | SLA breach escalation |
| `case_management.py`, `case_routes.py` | Cases, notes, attachments, evidence export |
| `claims.py` | Disputes and resolution deadlines |
| `ussd_adapter.py` | USSD session velocity (shared via Redis) and SIM-swap markers |
| `kyc_screening.py` | Watch-list screening (lists are simulated until a screening provider is connected) |
| `investigator.py` | Case narratives (LLM with a deterministic fallback) |
| `compliance.py` | Log redaction, retention, data-subject export |
| `geo_intelligence.py`, `merchant_analytics.py` | Observed geography (impossible travel, device territory) and terminal history in the base rules; the fixed regional risk table only scores when experimental modules are on |
| `entity_resolution.py`, `graph_store.py`, `funds_tracer.py` | Identifier clusters, the persisted transaction graph (analysed per bank) and follow-the-money tracing |
| `payment_hold.py` | Holds for payments decided `MANUAL_REVIEW`: one-winner decisions, expiry sweeper, `sentinel.hold.decided` events |
| `explainer.py` | Line-by-line score explanations from the base rules' trace |
| `behavioral_biometrics.py` | Per-account typing and navigation baselines |
| `drift_monitor.py`, `shadow_replay.py` | Feature drift (PSI, per process) and replay of stored decisions against an outcome-trained candidate |
| `model_governance.py` | Lineage (SHA-256) and approval workflow for model files on disk; outcome-trained models stay in `model_registry.py` |
| `bulk_scoring.py` | Asynchronous batch scoring with the live pipeline (read-only); results stored with the job |

## Platform

`main.py`, `config.py` (production start-up checks), `jurisdictions/` and `jurisdiction_routes.py` (country packs), `tls_client.py` (mTLS material), `oauth2.py` (client-credentials tokens), `database.py`, `migrations.py` (plus Alembic), `security.py`, `tenancy.py`, `ip_allowlist.py`, `tenant_service.py`, `multi_tenant.py`, `shared_state.py`, `audit.py`, `audit_routes.py`, `api_key_manager.py`, `api_key_routes.py`, `tenant_api.py`, `broker.py`, `worker.py`, `websockets.py`, `metrics.py`, `metrics_routes.py`, `telemetry.py`, `experimental.py`, `bootstrap.py`, `models.py`.

## Integration

| Module | Live when |
|---|---|
| `integrations.py` | Core banking (`CORE_BANKING_URL`), SMS (`SMS_PROVIDER`), SMTP, Play Integrity |
| `notifications.py`, `core_banking_adapter.py` | Thin wrappers over `integrations.py` |
| `nibss_adapter.py` | NIBSS keys are set (requires NIBSS onboarding); endpoints answer 503 rather than a made-up result when it isn't |
| `federation_psi.py` | ECDH private-set-intersection lookups (X25519) with configured peer banks, signed requests (`FEDERATION_PEERS`) |
| `kafka_adapter.py` | Every decision is published to Kafka with an idempotent producer (`KAFKA_ENABLED`, `KAFKA_BROKERS`); CI tests it against a real broker |
| `webhooks.py` | Signed (`t=,v1=`) event deliveries to the bank's endpoints, retried with backoff; managed under `/v1/admin/webhooks` |
| `threeds_rba.py` | Risk decision for an issuer ACS: AReq in, `transStatus` out (`POST /v1/3ds/authentication-risk`) |
| `liveness_service.py`, `resemble_detect.py` | Face liveness (AWS Rekognition, `LIVENESS_PROVIDER`) and voice/video deepfake detection (Resemble Detect, `RESEMBLE_API_KEY`); fail closed to manual review |
| `onboarding_intel.py` | Mule-farm signs at account opening; opening risk feeds inbound scoring |
| `national_ids.py` | National identity numbers by country: format, check digits, embedded dates; Aadhaar refused raw |
| `phones.py` | Phone numbers in E.164, read in the bank's home country |
| `sms_text.py` | SMS and USSD limits by encoding (GSM-7, UCS-2); folding Latin text to GSM-7 |
| `recall.py` | Inter-bank recall over the consortium: hold traced money at member banks, report recovery |
| `warning_lab.py` | Warning wording experiments; scam phrases from victims' reports, approved into the lexicon |
| `pilot.py` | Shadow-pilot kit: history import, incumbent comparison at equal alert volume |
| `customer_profiles.py`, `fincen_preflight.py`, `goaml.py` | KYC details for filings, sealed with AES-256-GCM (`CUSTOMER_DATA_KEYS`); FinCEN business-rule checks; goAML reports with per-FIU lookups |
| `cbn_reporter.py`, `sar_generator.py`, `regulatory_reporter.py` | Produce report files; filing is done by the bank |

## Rebuilt for production in 2.9 (formerly experimental)

| Module | Role |
|---|---|
| `cross_border_adapter.py`, `high_risk_jurisdictions.py` | Wire scoring: FATF lists (dated, overridable), correspondent exposure, UETR rules; also in `/v1/score` |
| `crypto_monitor.py` | VASP and wallet risk; chain analysis when a provider is configured |
| `merchant_risk_scorer.py`, `amount_scale.py` | Bust-out from stored hourly volume; high-risk MCCs on new terminals; thresholds scaled to the local currency |
| `access_risk.py` | Login takeover (`/v1/auth/session-check`) and risk-based authentication (`/v1/authorize`) |
| `insider_risk.py` | Staff-activity leads from the bank's audit events (`/v1/staff-activity`, `/v1/insider-score`, `/v1/insider-leads`), and the cases they open |
| `media_verification.py` | Vendor verdicts on liveness and deepfake checks, recorded per account and session so scoring can use them |
| `ops_metrics.py` | Gauges for the alert rules: dependencies, drills, event backlog, FATF list age, decisions by level |
| `secret_files.py` | `NAME_FILE` for secret settings (Vault Agent, Secrets Store CSI, Kubernetes secrets) |
| `sar_generator.py` | The investigation's goAML report, with completeness and schema checks |
| `degraded_mode.py` | Dependency probes, the degraded-mode policy and drills (replaces chaos injection) |
| `graph_network.py`, `graph_store.py`, `graph_agent_tool.py` | Graph analytics built per bank from stored edges; used by the investigator tools |

## Experimental (off by default)

| Module | Why it is experimental |
|---|---|
| `voice_biometrics.py`, `deepfake_video_detector.py` (contributions to `/v1/score`) | Score client-supplied signals; the vendor-backed `/v1/voice` and `/v1/identity` checks are production features |
| `council_of_investigators.py`, `red_team_agent.py`, `mpc_federation.py`, `mcp_server.py`, `agent_guard.py` | Agent and MPC demonstrations |
| `federation_service.py` | Simulated peer mesh; the consortium (`consortium.py`) is the real exchange |
| `model_registry.py`, `model_routes.py` | The only model that scores: trained on the bank's confirmed outcomes, promoted under `/v1/admin/models` |
| `ml_pipeline.py`, `ensemble_scorer.py`, `feature_engineering.py`, `model_governance.py` | No longer used for scoring (2.10): the drift reference location, the feature registry and the model-file approval records still use them |

## Removed in 2.9

`ato_scorer.py` and `chaos_mesh_defender.py` (rebuilt as `access_risk.py` and `degraded_mode.py`), `ml_scorer.py`,
`lstm_model.py`, `realtime_trainer.py`, `paysim_loader.py`, `h2o_adapter.py` and their synthetic-data training endpoints
(the governed registry is `/v1/admin/models`), and `mobile_sdk.py` (device binding and the session SDK replace it).

## Removed in 2.8

`alert_routing.py`, `backup_restore.py` (use `infra/backup/`), `device_fingerprint_v2.py`, `graphql_schema.py`,
`tenant_rate_limiter.py` (limits live in `shared_state.py`), `federation_peer.py` and `api_gateway.py` were never
connected to the running service; they are deleted. `audit_export.py` and `chargeback.py` back admin endpoints.
