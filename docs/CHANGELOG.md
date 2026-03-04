# SentinelNG Changelog

All notable changes to the SentinelNG fraud detection platform.

---

## [2.0.0] - 2026-03-05

### Changed — Port Remapping (Avoids conflicts with NSP, Viral Forge, AfroAgric)
- Python Core API: `8000` → `8010`
- Go Ingestion API: `8081` → `8011`
- PostgreSQL: `5432` → `5433`
- NATS: `4222` → `4223`, HTTP `8222` → `8223`

### Added — Self-Improving Feedback Loop
- Case resolutions (`REVERSE`/`DISMISS`) now feed labels back into ML retraining buffer
- Models improve automatically from analyst decisions

### Added — Remaining Use Case Closures (92→95 Push)
- `audit_export.py` — CSV audit reports (fraud summary, case trail, model performance, federation activity) + executive summary
- `chargeback.py` — Full chargeback lifecycle: Mastercard (4837/4853/4863/4871), Visa (10.4/13.1/13.3), Verve (V01/V02/V03) with representment and arbitration
- `mobile_sdk.py` — Device registration, session management (24h TTL, max 5), HMAC transaction signing, push notification hooks
- `device_fingerprint_v2.py` — Canvas, AudioContext, WebGL, font enumeration, spoofing detection + JS SDK
- `ab_testing.py` — Canary model deployments with auto-rollback on latency/error/F1 degradation, z-test significance
- `infra/k8s/disaster-recovery.yaml` — Multi-region DR: PostgreSQL streaming replica, NATS standby, failover CronJob, daily backup

### Added — Voice/Fingerprint/Face Biometric Endpoints
- `POST /biometrics/voice/verify` — IVR/phone banking voice auth
- `POST /biometrics/fingerprint/verify` — Fingerprint verification
- `POST /biometrics/face/verify` — Face ID verification

### Documentation
- `docs/PCI_DSS.md` — PCI-DSS v4.0 compliance mapping for all 12 requirements
- `docs/ROADMAP.md` — 12-month strategic plan (87→95)
- `docs/ML_MODELS.md` — Available datasets, models, and integration reference
- Updated `API_REFERENCE.md` with 50+ endpoints
- Updated `README.md` with score 95/100

---

## [1.9.0] - 2026-03-05

### Added — PaySim Data Loader & H2O AutoML (90→92 Push)
- `paysim_loader.py` — African mobile money data loader (PaySim: 6.3M transactions, M-Pesa/Paga style)
- `h2o_adapter.py` — H2O AutoML integration (GBM, XGBoost, DRF, GLM, Deep Learning, Stacked Ensembles)
- `docs/ML_MODELS.md` — Complete reference for available fraud detection datasets and models

### Admin API Endpoints
- `POST /ml/paysim/train` — Train on PaySim mobile money data
- `POST /ml/h2o/train` — Train H2O AutoML
- `GET /ml/h2o/leaderboard` — View model leaderboard
- `GET /ml/h2o/importance` — Feature importance from best model

---

## [1.8.0] - 2026-03-05

### Added — LSTM, Feature Store & Advanced Fingerprinting (87→90 Push)
- `lstm_model.py` — Pure-Python LSTM sequence detector (7 patterns: velocity anomaly, amount escalation, night clustering, channel hopping, new recipient burst, round amount sequence, dormancy break)
- `feature_store.py` — Versioned feature store with 21 pre-registered features, TTL eviction, batch export for training
- `device_fingerprint_v2.py` — Advanced fingerprinting (canvas, audio, WebGL, fonts, screen, timezone)
- `ab_testing.py` — A/B testing harness for canary model deployments with auto-rollback
- `docs/ROADMAP.md` — Strategic 12-month plan with phased milestones

### Admin API Endpoints
- `POST /ml/lstm/score` — LSTM sequence scoring
- `GET /features/registry` — Feature definitions
- `GET /features/stats` — Feature store metrics
- `GET /features/{type}/{id}` — Entity features
- `POST /ab/create` — Create A/B experiment
- `GET /ab/{id}` — Experiment status
- `POST /ab/{id}/conclude` — Conclude experiment with z-test

---

## [1.7.0] - 2026-03-04

### Added — Graph Network Analysis & Ensemble Models (82→87 Push)
- `graph_network.py` — Fraud ring detection with 6 pattern types (fan-out, fan-in, mule chains, fraud rings via DFS, smurfing, rapid layering)
- `ensemble_scorer.py` — 4-model ensemble (XGBoost + Random Forest + Neural Net + Logistic) with soft voting and consensus detection
- `realtime_trainer.py` — Continuous model retraining with champion-challenger validation and concept drift detection
- `api_gateway.py` — JWT authentication (HMAC-SHA256), sliding window rate limiting, edge caching, correlation IDs

### Admin API Endpoints
- `POST /v1/admin/ml/ensemble/train` — Train ensemble
- `POST /v1/admin/ml/ensemble/score` — Score with per-model breakdown
- `GET /v1/admin/graph/analyze` — Full network analysis
- `GET /v1/admin/graph/account/{id}` — Account network position
- `POST /v1/admin/graph/ingest` — Feed transactions into graph
- `POST /v1/admin/ml/retrain` — Manual retrain trigger
- `GET /v1/admin/ml/retrain/status` — Retraining service status
- `GET /v1/admin/gateway/metrics` — Gateway performance
- `POST /v1/admin/gateway/token` — JWT token generation

---

## [1.6.0] - 2026-03-04

### Added — ML Pipeline & Dynamic Scoring (65→82 Push)
- `feature_engineering.py` — 35 ML features across 6 categories (transaction, temporal, behavioral, geographic, device, network)
- `ml_pipeline.py` — XGBoost/sklearn training pipeline with synthetic data generator (6 fraud types, 3% fraud ratio)
- `ml_scorer.py` — Hybrid scoring: 70% ML probability + 20% context boosts + 10% rule flags
- `kafka_adapter.py` — Apache Kafka adapter for durable event streaming (4 topics)
- `threeds_adapter.py` — EMVCo 3D Secure 2.0 integration (frictionless/challenge/reject)
- `biometric_adapter.py` — Fingerprint, Face ID, voice, NIBSS BVN, behavioral biometrics

### Admin API Endpoints
- `POST /v1/admin/ml/train` — Train single ML model
- `POST /v1/admin/ml/score` — Score with ML engine
- `GET /v1/admin/ml/status` — Model metadata

---

## [1.5.0] - 2026-03-04

### Added — Territorial Device Mapping & Geo Intelligence
- `geo_intelligence.py` — Impossible travel detection (haversine), device territory profiling, Nigerian state-level fraud heatmap, IP-to-geolocation resolver, cross-border flagging
- Enhanced Go `handlers.go` with state-level risk multipliers, international city detection, and geo-IP drift detection

### Added — Multi-Tenant Federation
- `multi_tenant.py` — Bank, BankAPIKey, InterBankAlert, InterBankCaseReferral, FederationNode models
- `tenant_service.py` — Tenant context middleware with bank isolation
- `federation_service.py` — Inter-bank alert sharing, cross-bank queries, case referrals
- `tenant_api.py` — Federation REST endpoints
- `infra/k8s/federation.yaml` — Kubernetes manifests for multi-bank deployment

---

## [1.4.0] - 2026-03-04

### Added — Remaining Use Cases
- `kyc_screening.py` — PEP/sanctions/fraud watchlist screening
- `merchant_analytics.py` — POS terminal clone/skimming detection with MerchantProfile
- `claims.py` — Full fraud claim lifecycle (SUBMITTED → INVESTIGATING → REFUNDED/DENIED)
- `/v1/claims` REST endpoints registered in main.py

### Added — Rule Configuration & CBN Reporting
- `SystemRule` model for dynamic threshold configuration
- `GET/PUT /v1/admin/rules` — Rule management endpoints
- `cbn_reporter.py` — CBN-F-102 anti-money laundering CSV export
- Admin dashboard tabs for Rules and CBN reporting

---

## [1.3.0] - 2026-03-04

### Added — Admin Dashboard & Case Management
- `admin.html` — Full-featured analyst dashboard with glassmorphism UI
- `admin.py` — Case listing and resolution (REVERSE/DISMISS) endpoints
- `core_banking_adapter.py` — Transaction reversal integration
- `admin.js` — Dynamic case loading, resolution, and tab switching

### Added — Real-Time Alerts & Notifications
- `websockets.py` — WebSocket push alerts for real-time fraud notifications
- `notifications.py` — SMS (Twilio) and email (SendGrid) fraud alert delivery

---

## [1.2.0] - 2026-03-04

### Added — Security & Infrastructure
- `security.py` — API key authentication and insider threat detection
- Rate limiting via slowapi
- Audit logging middleware
- CORS configuration

---

## [1.1.0] - 2026-03-04

### Added — Core Platform
- `main.py` — FastAPI application with health/ready endpoints
- `scorers.py` — Rule-based risk scoring (social engineering, mule account, high amount)
- `investigator.py` — Google Gemini LLM-powered investigation narratives
- `worker.py` — Async NATS worker for background investigation processing
- `broker.py` — NATS event streaming client

### Go Ingestion Service
- `main.go` — Fiber HTTP server with API key auth
- `handlers.go` — Transaction scoring with device fingerprinting and behavioral profiling
- `models.go` — GORM models (Transaction, AccountProfile, DeviceProfile)
- `database.go` — PostgreSQL/SQLite GORM setup
- `broker.go` — NATS event publisher

### Frontend
- `index.html` — Main dashboard with Evolution vs Revolution comparison
- `style.css` — Glassmorphism design system

### Infrastructure
- `docker-compose.yml` — Full stack (frontend, backend, Go, NATS, PostgreSQL)
- `Jenkinsfile` — CI/CD pipeline
- Kubernetes manifests (backend, Go service, NATS, ingress, HPA)
