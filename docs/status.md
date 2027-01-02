# What is built and what is not

As of 26 December 2026. **Done** means its definition of done was seen working, here or in the GitHub checks. **In progress** means
it is built, but part of the proof needs something outside the code: an AWS account, a customer's identity provider or a lawyer.

- Requirements: 42 of 46 done
- Tracker tasks: 61 of 70 done
- All 19 screens, the notification engine, 26 planned tables and 48 planned API entries are in place

## Not finished

| Task | What is missing |
|---|---|
| TASK-038 Hardened Scanner Worker Container (Trivy & Bandit) | Built and hardened. Self-scan: 6 High findings sit inside the Trivy program itself and need a newer Trivy release. |
| TASK-058 Staging OWASP ZAP DAST, Bandit & Trivy Audit | Done on the local stack: ZAP 0 failures on 187 API addresses, Bandit clean. On GitHub: Semgrep clean, no High finding with an available fix in the web, backend and agent images. Open: 6 High inside the Trivy program itself, and the run on staging. |
| TASK-061 Backup PITR Restoration & Hash-Chain Drill | Local restore to the exact moment passes. The Amazon RDS drill script is ready and needs an AWS account. |
| TASK-062 Legal Counsel Review: DPDPA 2023 & CERT-In 2022 | Needs your legal counsel. A 13-point checklist is ready in docs/security-and-compliance.md. |
| TASK-063 Provision AWS Terraform Production Stack (ap-south-1) | Terraform is valid and its tests pass. Not applied: needs an AWS account, a budget and the legal review. |
| TASK-064 Centralized Logging, OTel, NTP & PagerDuty Alerts | Alarms, log shipping, tracing and dashboards are written. They start with the AWS stack. |
| TASK-065 CD Blue/Green Pipeline & Production Smoke Soak | Pipeline, blue/green deployment and rollback are written; the deploy steps pass tests with a stand-in for AWS. The 48-hour soak needs production. |
| TASK-067 AWS Security Hub & GuardDuty IAM Connector | Built and tested with sample AWS findings. Try it with a real AWS account. |
| TASK-068 Enterprise SAML 2.0 / OIDC SSO & WebAuthn FIDO2 | SAML, OIDC and passkeys tested with stand-in identity providers. Try it with a real Okta or Entra account. |

Other limits to know about:

- **The models learned from synthetic data only.** Their accuracy on a real bank's data is unknown. Retrain and compare before relying on them ([models](models.md)).
- **LeakWatch shows demo data until a breach feed is licensed** (DEC-04).
- **No outside penetration test has been done.** The scans here were run by the same party that wrote the code.
- Docker Compose keeps files in a Docker volume. The MinIO option (`docker-compose.minio.yml`) has not been run, because MinIO no longer offers free images.
- NVD, Amazon SES, PagerDuty and a real language model were not contacted.

## Platform hardening (TASK-074, TASK-075 and their part of TASK-076)

Built on 2 January 2027. Done first, before the payment check, because the vendor kill-switch and bank feeds depend on it.

| Part | Status | Proof |
|---|---|---|
| Refresh limit counts the caller, not the load balancer | Done | test_hardening: refresh limit |
| Ingestion keys: networks, end date, certificate | Done | test_hardening: networks, expiry, certificate |
| Fresh second step for critical actions, with app code, backup code, passkey or company sign-in | Done | test_hardening: critical actions, step-up; test_platform: passkey, OIDC |
| Signed requests for bank feeds and scanners, with replay protection | Done | test_hardening: signed requests, upload, agent |
| Master key rotation | Done with local keys | test_hardening: rotation. Not tried with AWS KMS |
| Client certificates on port 8443 for bank feeds | In progress | Written in Terraform, not run on AWS |
| Screens | Done | step-up.test; journey.spec |

Also fixed: a caller could forge the client certificate header behind the bundled nginx; the audit log filter never matched actions with an underscore.

## Banking defence (TASK-071 to TASK-073, and the rest of TASK-076)

| Part | Status | Proof |
|---|---|---|
| Payment check before release, with a second step, a hold and a person's answer | Done | test_banking: new beneficiary, drain, hold and release |
| Answer within 50 ms (95 of 100) | Done on one machine, in process | test_banking: answers within 50 ms. Not yet measured over a network or on AWS |
| Corporate approvals: same person, same device, missing or skipped code, silent account, fresh limit change | Done | test_banking: maker-checker, CORR-011 and CORR-012 |
| Vendors: limits, working hours, pause, cut-off by two people | Done | test_banking: vendors. The gateway call was tested with a stand-in only |
| Screens | Done | payments.test; axe on every screen |

The rules' thresholds are sensible starting points, not measured on a real bank's data.

## Fusion (TASK-077 to TASK-082)

| Part | Status | Proof |
|---|---|---|
| Mule rings: circles and chains of 2 to 3 steps, shared devices, review, signed export | Done | test_fusion: circles, devices, ring to export |
| APIs missing from the inventory, retired APIs, id walking on live traffic | Done | test_fusion: shadow APIs |
| Alerts from ten other tools, CORR-013 | Built and tested with sample records | test_fusion: adapters. No live vendor account was used |
| Imitated domains, new certificate issuers | Done | test_fusion: certificate log |
| STIX files and TAXII 2.1 feeds | Built and tested with a stand-in server | test_fusion: feeds |
| Okta, Entra ID, Cloudflare and AWS WAF containment | Built and tested with stand-ins | test_fusion: containment. Try each with a test account first |
| Screens | Done | fusion.test; axe on every screen |

## Scam signals, decoys and drills (TASK-083 to TASK-086)

| Part | Status | Proof |
|---|---|---|
| Signals from the customer's device: remote access, overlay, pasted account number, typing rhythm | Done, as far as the bank sends them | test_lab: device rules, steered session; client-signals.test. A web page cannot see remote access tools; the bank's app must tell us |
| Decoy keys and addresses that open a P1 case | Done | test_lab: decoys |
| 30 known attacks played against our own rules | Done | test_lab: every attack is noticed, nothing is left behind, a switched-off rule is reported as missed |
| Draft for CERT-In and RBI | Draft only | test_lab: draft. **The layout is ours.** Somebody must compare it with the current official form |
| A customer's own AWS key | Built and tested with a stand-in for KMS | test_lab: own key. Not tried on AWS |
| Content policy without inline styles, and integrity hashes | Done | Every browser test runs with the real policy |
| OpenSearch only with TLS and a login | Done | test_lab: production settings refused |
| Screens | Done | resilience.test; axe on every screen |

The attack simulation tests this platform's alarms with made-up data. It says nothing about the bank's own systems and is not an RBI certificate.

**Not started, because they need other people:** TASK-087 (outside penetration test) and TASK-088 (ISO 27001 and SOC 2).

## Requirements and proof

Backend tests are in `backend/tests`, browser tests (`.spec`) in `frontend/tests/e2e`. Commands and measurements: [testing](testing.md).

| Requirement | What it asks | Status | Proof |
|---|---|---|---|
| FR-AUTH-001 | Registration, login, password reset, logout revoking refresh token family | Done | test_auth: register, sign in, reset, reused refresh token |
| FR-AUTH-002 | Mandatory TOTP MFA (RFC 6238) + backup codes for privileged roles | Done | test_auth: codes and backup codes work once |
| FR-AUTH-003 | Granular RBAC permission enforcement across all endpoints & WS | Done | test_tenancy: role matrix; browser test: roles see only their screens |
| FR-AUTH-004 | Multi-tenant organization_id isolation via JWT + PostgreSQL FORCE RLS | Done | test_tenancy: database refuses other tenants' rows even without a filter |
| FR-ORG-001 | Org creation, timezone/retention config, member invites, synthetic seed | Done | journey.spec: sign-up to a filled workspace |
| FR-ORG-002 | Scoped SHA-256 ingestion API keys & retention/policy settings | Done | test_guards: key stored as a hash; stops at once when revoked |
| FR-ASM-001 | Asset registration, hierarchy DAG, criticality & exposure classification | Done | test_guards: assets cannot form a loop |
| FR-ASM-002 | Cryptographic domain ownership verification gate (DNS TXT / HTTPS) | Done | test_engines: domain proof; unverified and public domains refused |
| FR-BS-001 | Ingest auth & session events -> canonical OCSF normalization | Done | test_engines: events accepted, secrets refused with 422 |
| FR-BS-002 | Detect brute force, impossible travel (>900 km/h), unseen device & bad IPs | Done | test_engines: brute force, impossible travel, explanation |
| FR-BS-003 | Hybrid rule + Isolation Forest 0-100 risk score & alert emission | Done | test_engines, test_core: score range, floors, one alert |
| FR-LW-001 | Scheduled & on-demand breach checks for verified corporate domains | Done | test_engines. Real breach data needs a paid licence |
| FR-LW-002 | Metadata-only exposure storage (strictly zero stolen passwords/hashes) | Done | test_engines: secrets in the feed are never stored |
| FR-LW-003 | Exposure remediation status lifecycle tracking & history reports | Done | test_engines, LeakWatch screen |
| FR-AG-001 | Import OpenAPI 3.x YAML/JSON or register API endpoints | Done | test_engines: OpenAPI import, remote references refused |
| FR-AG-002 | Authorised non-destructive OWASP API checks with SSRF egress guard | Done | test_engines, test_core: scan guards and private addresses |
| FR-AG-003 | Map API findings to OWASP API Top 10 & CVSS with redacted evidence | Done | test_engines: findings match the vulnerable test API and close after a fix |
| FR-FS-001 | Ingest pseudonymized/synthetic tx metadata (reject raw PAN/CVV) | Done | test_engines, test_core: card numbers refused anywhere in the data |
| FR-FS-002 | Statistical + Isolation Forest/GBDT anomaly scoring with SHAP drivers | Done | test_models: accuracy gates on synthetic data, reasons shown |
| FR-FS-003 | Surface Anomaly Review Cases (never auto-fraud) & capture feedback | Done | test_engines: review case and analyst feedback |
| FR-SBA-001 | Submit SBOMs, dependency manifests, IaC or container image refs | Done | test_engines: file types, bad image names, broken files |
| FR-SBA-002 | Sandboxed Trivy/OSV/Bandit execution enriched with NVD & CISA KEV | Done | test_engines, test_guards: findings carry CVSS and KEV |
| FR-SBA-003 | Passive SSL/TLS checks & KEV+exposure patch prioritization | Done | test_guards: TLS grades; test_engines: KEV raises priority to 100 |
| FR-HUB-001 | Normalize all engine events, threat intel enrich & link to assets | Done | test_hub: graph and indicator lookup |
| FR-HUB-002 | Sliding 24h-7d cross-engine correlation rules -> Investigation Case | Done | test_hub: three engines, one case |
| FR-HUB-003 | Deduplicate repeating alerts within configurable time buckets | Done | test_engines: 12 events, one alert, count 12 |
| FR-HUB-004 | Citation-backed AI investigation brief with deterministic fallback | Done | test_guards: attacker text never leaves; answers without real citations rejected |
| FR-INC-001 | Incident creation, assignment & valid state machine transitions | Done | test_hub: states, and 409 on an old version |
| FR-INC-002 | Unified chronological timeline, S3 evidence SHA-256 & tasks | Done | test_hub: timeline, evidence and tasks |
| FR-INC-003 | Mandatory closing_disposition & resolution summary on closure | Done | test_hub: closing needs an outcome and a summary |
| FR-RPT-001 | Async PDF/CSV/JSON reports via 5m pre-signed S3 URLs | Done | test_hub: PDF, CSV and JSON; spreadsheet formulas made harmless |
| FR-NOTIF-001 | WebSocket, In-App & Email delivery with dedup, 4x retry & P1 escalation | Done | test_platform: retries, dead letter, escalation; test_guards: quiet hours |
| FR-INT-001 | Configure, test & rotate KMS-encrypted external connectors | Done | test_platform: secrets encrypted and never shown |
| FR-ADM-001 | SuperAdmin tenant quotas, queue health & ML PSI drift (no payloads) | Done | test_platform: admin sees totals, never customer data |
| NFR-PERF-001 | Dashboard GET API latency P95 <= 300ms (100 concurrent users) | Done | Load test: 32 ms (95%) with 100 people, one 4-core machine |
| NFR-PERF-002 | Event ingestion POST latency P95 <= 80ms (202 Accepted) | Done | Load test: 31 ms (95%) at 502 events a second |
| NFR-PERF-003 | Ingest -> normalize -> rule/ML -> WebSocket alert P95 <= 5s | Done | Live test: 0.03 s from alert to 100 browsers (95%) |
| NFR-SCAL-001 | Sustain 500 EPS burst & 10M events/mo (Kafka path >5k EPS) | Done | 502 events a second here; Kafka 42,000 a second, queue only |
| NFR-SEC-001 | TLS 1.3 transit + AWS KMS envelope encryption at rest | In Progress | Field encryption tested. TLS and KMS are in Terraform, not running yet |
| NFR-SEC-002 | Zero cross-tenant data leakage (Application + FORCE RLS) | Done | test_tenancy: every tenant table has forced row security |
| NFR-SEC-003 | Append-only SHA-256 hash-chained audit_logs <= 1s emission | Done | test_tenancy: tampering breaks the chain and is found |
| NFR-REL-001 | RPO <= 15 minutes (WAL) and RTO <= 60 minutes recovery | In Progress | Local restore passes; RDS drill needs AWS |
| NFR-ACC-001 | WCAG 2.2 Level AA compliance across all 19 modules | Done | axe on every screen at three sizes, and keyboard.spec |
| NFR-COMP-001 | UTC storage, NTP sync, >=180d log retention in ap-south-1 (verify legal) | In Progress | 180-day minimum and Mumbai region built in; counsel must confirm |
| NFR-AVAIL-001 | 99.9% monthly uptime; queues hold up to 24 h of events during database maintenance | In Progress | Two zones, waiting workers and 503 with retry are built. Uptime can only be measured in production |
| NFR-OBS-001 | X-Correlation-ID / trace_id carried through logs, metrics and traces | Done | One id in the answer, the logs, the event queue and the trace (test_guards; trace checked with a local collector) |

## Mistakes found in the plan, and what was done

| Problem | Fix |
|---|---|
| The demo data step (Phase 1) needed tables from Phase 2 | It runs after all tables exist |
| The correlator (TASK-044) needed the incidents table from TASK-050 | The table is created first |
| No task built the assets API or its screen | Both are built |
| Domain proof was Phase 1 in the blueprint and Phase 3 in the tracker | Built in Phase 1; no scan runs without it |
| Sign-in tokens were RS256 in one place and EdDSA in another | EdDSA, with RS256 as a setting |
| NFR-AVAIL-001 and NFR-OBS-001 were missing from the tracker | Added to the tracker copy |
