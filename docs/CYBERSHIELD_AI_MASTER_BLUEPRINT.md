# CYBERSHIELD AI — Master Product Blueprint & Technical Documentation

> **Tagline:** Detect Early. Prevent Threats. Protect Everything.  
> **Product Category:** AI-Powered Enterprise Cybersecurity Intelligence & Threat Detection SaaS Platform  
> **Document Status:** Master Architecture & Engineering Baseline (Pre-Implementation)  
> **Document Version:** `1.0.0`  
> **Date:** 2026-12-25  
> **Target Audience:** Product Management, Software Architects, Backend/Frontend Engineers, AI/ML Engineers, DevSecOps Engineers, Database Architects, Security Auditors, QA Engineers

---

## Document Control & Revision History

| Version | Date | Author(s) | Summary of Changes | Approval Status |
|---|---|---|---|---|
| `0.1.0` | 2026-12-25 | Principal Architecture & Security Working Group | Initial structural baseline and domain boundary definition | Draft |
| `1.0.0` | 2026-12-25 | Principal Software Architect, Senior Cybersecurity Eng, AI/ML Lead, PM, DevSecOps, DB Architect | Complete 28-deliverable enterprise SaaS blueprint, database DDL, API contracts, ML pipeline, STRIDE threat model, workflows, UI/UX spec, QA, DevOps, and roadmap | Baseline Ready for Technical Validation |

> [!IMPORTANT]
> **Documentation Governance & Accuracy Policy:**  
> This document is the single source of truth for **CYBERSHIELD AI** prior to writing production application code. No feature described herein is claimed to be implemented yet. All proposed external provider endpoints are explicitly flagged as **Proposed Integration Contracts** requiring sandbox verification during implementation. All regulatory interpretations (e.g., India's Digital Personal Data Protection Act, 2023 and CERT-In Directions, 2022) and pricing figures are marked as **Assumptions / Requiring Legal or Market Validation**.

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Product Vision & Core Security Engines](#2-product-vision--core-security-engines)
   - [2.1 Core Security Engines](#21-core-security-engines)
   - [2.2 Central Security Intelligence Hub](#22-central-security-intelligence-hub)
   - [2.3 Cross-Module Correlation Worked Scenario](#23-cross-module-correlation-worked-scenario)
3. [Complete Product Requirements Document (PRD)](#3-complete-product-requirements-document-prd)
4. [Functional Requirements (FR)](#4-functional-requirements-fr)
5. [Non-Functional Requirements (NFR)](#5-non-functional-requirements-nfr)
6. [Module-Wise Application & Notification Specifications](#6-module-wise-application--notification-specifications)
   - [6.1–6.19 Complete 19 Application Modules](#61-landing-page-m-01)
   - [6.20 Notification System Specification](#620-notification-system-specification)
7. [System Architecture](#7-system-architecture)
8. [Mermaid Architecture Diagrams](#8-mermaid-architecture-diagrams)
9. [Data Flow Diagrams (DFD)](#9-data-flow-diagrams-dfd)
10. [Database Schema & Data Architecture](#10-database-schema--data-architecture)
11. [Entity-Relationship (ER) Diagram](#11-entity-relationship-er-diagram)
12. [API Specification & Contracts](#12-api-specification--contracts)
13. [AI and Machine Learning Architecture](#13-ai-and-machine-learning-architecture)
14. [Security Architecture & Regulatory Alignment](#14-security-architecture--regulatory-alignment)
15. [Threat Modelling (STRIDE)](#15-threat-modelling-stride)
16. [Threat Detection Workflows](#16-threat-detection-workflows)
17. [Frontend UI/UX Specification](#17-frontend-uiux-specification)
18. [Integration Strategy](#18-integration-strategy)
19. [Testing & Quality Assurance Strategy](#19-testing--quality-assurance-strategy)
20. [DevOps & Deployment Architecture](#20-devops--deployment-architecture)
21. [Project Directory Structure](#21-project-directory-structure)
22. [Development Roadmap & Prioritised Backlog](#22-development-roadmap--prioritised-backlog)
23. [Product Business Model](#23-product-business-model)
24. [Risks and Limitations Register](#24-risks-and-limitations-register)
25. [Acceptance Criteria & Traceability Matrix](#25-acceptance-criteria--traceability-matrix)
26. [Glossary](#26-glossary)
27. [References and Technical Resources](#27-references-and-technical-resources)
28. [Open Decisions and Assumptions](#28-open-decisions-and-assumptions)

---

## 1. Executive Summary

Modern financial institutions—including banks, Non-Banking Financial Companies (NBFCs), payment aggregators, fintech startups, and high-compliance B2B SaaS enterprises—face fragmented security telemetry. Authentication anomalies live in identity providers, credential leaks appear in external breach feeds, API misconfigurations sit in unmonitored microservices, suspicious transaction patterns sit in payment ledgers, and vulnerable dependencies hide inside CI/CD pipelines. Because these signals remain siloed across disconnected point solutions, security operations teams struggle to connect weak indicators into coherent attack narratives before material loss occurs.

**CYBERSHIELD AI** is a multi-tenant, enterprise-grade cybersecurity intelligence and threat detection SaaS platform engineered to unify five defensive capabilities into a single, correlated operational plane:

1. **BankShield** — Banking and identity threat detection (authentication anomalies, credential-stuffing bursts, impossible travel, IP reputation, session hijacking indicators).
2. **LeakWatch** — Authorised corporate domain and data-breach exposure intelligence (metadata-only breach monitoring without collecting or storing stolen plaintext passwords).
3. **API Guardian** — Authorised API inventory and OWASP API Security Top 10 posture validation (strictly gated by domain/asset ownership verification and safe non-destructive checks).
4. **FraudSense AI** — Hybrid rule-based and Machine Learning transaction anomaly detection on authorised/synthetic financial metadata (surfacing explainable anomaly indicators without falsely claiming automated fraud confirmation).
5. **SecureBank Auditor** — Automated dependency, CVE, container image, SSL/TLS, and infrastructure configuration auditing backed by industry tools such as Trivy, OSV, OWASP Dependency-Check, and Bandit.

At the core sits the **Central Security Intelligence Hub**, which ingests telemetry into a canonical normalized event schema, maps observations to an explicit asset graph, enriches alerts with threat intelligence, executes cross-module correlation rules, deduplicates noise, and coordinates human-in-the-loop incident response.

### Architectural Philosophy
- **Pragmatic Modular Monolith First:** The backend launches as a domain-partitioned **FastAPI (Python)** modular monolith backed by **PostgreSQL 16 (with Row-Level Security)**, **Redis** (caching, rate limiting, and async worker queues), **S3-compatible object storage** (immutable evidence and compliance reports), and **OpenSearch** (hot searchable telemetry for high-volume logs). Asynchronous compute-heavy workloads (active API scans, container audits, ML batch scoring, correlation sweeps) run in isolated worker pools. An event-bus abstraction (`EventPublisher`) supports Redis Streams for MVP/Phase 1–7 and seamless swap-in of Apache Kafka when sustained ingestion crosses ~5,000 events/sec.
- **Security & Ethics by Design:** Strict multi-tenant isolation enforced at both application middleware and PostgreSQL RLS layers; zero offensive hacking capabilities; zero storage of raw stolen credentials; mandatory cryptographic ownership verification prior to active scanning; synthetic financial datasets for initial ML training; and explicit human review gates on incident confirmation and regulatory reporting.

---

## 2. Product Vision & Core Security Engines

### Vision Statement
To empower banks, NBFCs, fintechs, payment providers, SaaS companies, and digital enterprises with unified, explainable, and compliance-ready cyber defense—transforming disconnected security alerts into prioritized, evidence-backed incident investigations.

### 2.1 Core Security Engines

#### Engine 1: BankShield — Banking Threat Detection
* **Scope & Purpose:** Monitors customer/employee authentication telemetry and session lifecycle events ingested via secure webhooks, SDKs, or SIEM log shippers from authorised banking/fintech applications.
* **Capabilities:**
  * Suspicious login detection (anomalous ASN, Tor/VPN/datacenter egress, mismatched geolocation).
  * Brute-force and credential-stuffing burst detection across failed authentication attempts.
  * Unusual login locations ("impossible travel" velocity checks) and unseen device fingerprint anomalies.
  * IP reputation enrichment against vetted threat intelligence feeds.
  * Session activity analysis (rapid token replay, mid-session IP/User-Agent drift, concurrent distant sessions).
  * Authentication anomaly detection using statistical baselines and Isolation Forest scoring.
  * Suspicious account activity monitoring (sudden MFA disablement, high-risk profile edits).
  * Security event correlation, explainable 0–100 risk scoring, and real-time alert emission.
* **Boundary:** BankShield consumes telemetry from *authorised tenant environments* only; it never intercepts live banking traffic without tenant integration or performs active attacks against external login portals.

#### Engine 2: LeakWatch — Data Breach Intelligence
* **Scope & Purpose:** Continuously monitors tenant-verified corporate domains for publicly disclosed breach exposures and credential-exposure indicators.
* **Capabilities:**
  * Corporate domain registration with mandatory ownership verification (DNS TXT record or `/.well-known/` HTTP token).
  * Monitoring of publicly disclosed data breach indices and authorised threat intelligence providers.
  * Exposed corporate email address and affected breach source identification (breach name, disclosure date, exposed data classes such as `email`, `username`, `phone_partial`).
  * Exposure severity classification (based on employee privilege level if mapped in `assets`, data classes exposed, and recency).
  * Historical exposure timeline tracking and remediation status (e.g., password rotation verified, session revoked).
  * Automated notifications and structured exposure investigation reports.
* **Strict Privacy & Ethics Guardrail:** LeakWatch **never** scrapes, collects, downloads, caches, or stores stolen plaintext passwords, password hashes, credit card PANs, or unnecessary personal identifiable information (PII). It stores only safe exposure indicators (e.g., masked/hashed local-part indicator or corporate work email metadata, breach identifier, exposed field taxonomy, and source reference).

#### Engine 3: API Guardian — API Security Scanner
* **Scope & Purpose:** Discovers, inventories, and evaluates tenant-owned REST/GraphQL/OpenAPI endpoints against OWASP API Security Top 10 (2023) risks.
* **Capabilities:**
  * API endpoint inventory imported from OpenAPI/Swagger 3.x specifications, Postman collections, or manual registration.
  * Non-destructive authentication checks (missing auth headers, weak JWT algorithm acceptance checks such as `alg=none` on staging/authorised test endpoints, expired token rejection).
  * Authorisation checks using tenant-provided *test credentials for distinct privilege roles* to validate Broken Object Level Authorization (BOLA / IDOR) and Broken Function Level Authorization (BFLA) safely.
  * Rate-limiting validation (bounded, controlled burst checks configured below DoS thresholds).
  * Input validation and error-leakage checks (stack trace exposure, verbose SQL/ORM errors, unexpected schema handling).
  * HTTP security header analysis (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `Cache-Control`).
  * CORS configuration audit (wildcard `Access-Control-Allow-Origin: *` paired with `Access-Control-Allow-Credentials: true`, arbitrary origin reflection).
  * OWASP API Top 10 mapping, CVSS-aligned severity scoring, actionable remediation code snippets, and assessment PDF/JSON reports.
* **Authorisation & Safety Guardrail:** Every target host must belong to a verified `domain` or explicitly authorised private/staging target approved by an `org_owner` or `org_admin` with a signed scope window. Egress workers enforce strict SSRF protections blocking link-local metadata endpoints (`169.254.169.254`), localhost, and unauthorized internal CIDRs unless routed via an authenticated tenant scanning agent.

#### Engine 4: FraudSense AI — Financial Fraud Detection
* **Scope & Purpose:** Evaluates financial transaction metadata streams using deterministic rules plus machine learning anomaly models to flag suspicious financial patterns for human fraud-ops review.
* **Capabilities:**
  * Unusual transaction amount detection (robust z-score and MAD against user and peer-group 30/90-day baselines).
  * Transaction velocity and frequency anomalies (sliding 5m, 1h, 24h windows).
  * Suspicious behavioral pattern recognition (structuring/smurfing near reporting thresholds, rapid pass-through withdrawals, dormant account reactivation).
  * New beneficiary risk indicators (time since beneficiary added, first-transfer amount ratio, cross-account beneficiary fan-in).
  * Behavioral anomaly detection combining entity history with authentication context from BankShield.
  * Transaction risk scoring (0–100) with SHAP-style top contributing factors.
  * Fraud investigation queues, analyst feedback capture (`confirmed_fraud_by_analyst`, `false_positive`, `legitimate_exception`), and false-positive suppression tuning.
* **Data & Epistemic Guardrail:** Initial development, model prototyping, and demo sandboxes **strictly use synthetic financial metadata** (no raw card PANs, CVVs, or real customer PII; accounts represented by salted pseudonymous tokens). Critically, FraudSense AI reports **anomaly scores and risk indicators**—it **never** declares a transaction "confirmed fraud" automatically; confirmation remains an explicit analyst/compliance workflow outcome.

#### Engine 5: SecureBank Auditor — Automated Security Auditing
* **Scope & Purpose:** Audits software artifacts, dependencies, containers, infrastructure-as-code (IaC), and TLS posture to prioritize patching and maintain compliance readiness.
* **Capabilities:**
  * Software dependency and SBOM (CycloneDX / SPDX) scanning for known CVEs via **Trivy** and **OSV**.
  * Outdated dependency and End-of-Life (EOL) runtime detection.
  * Container image vulnerability and root/privilege misconfiguration scanning via **Trivy**.
  * Python/app static security configuration checks via **Bandit** (plus IaC misconfiguration checks via Trivy config mode).
  * Passive SSL/TLS configuration inspection (TLS 1.0/1.1 deprecation, weak ciphers, certificate expiry, chain completeness).
  * Patch prioritization factoring CVSS base score, **CISA KEV** (Known Exploited Vulnerabilities) presence, and asset internet-exposure status.
  * Security compliance posture reports (mapped to OWASP ASVS, NIST CSF, CERT-In baseline hygiene), historical audit drift comparison, and prioritized remediation tasks.

### 2.2 Central Security Intelligence Hub
The Central Security Intelligence Hub acts as the nervous system bridging all five engines:
1. **Unified Event Ingestion:** Accepts telemetry via REST APIs, webhooks, and worker callbacks, enforcing tenant authentication, schema validation, and payload caps.
2. **Event Normalization:** Transforms heterogeneous engine payloads into a canonical OCSF-aligned `SecurityEvent` envelope (`event_id`, `organization_id`, `source_engine`, `event_category`, `event_type`, `actor_ref`, `asset_id`, `source_ip`, `severity`, `occurred_at`, `normalized_attributes`).
3. **Threat Intelligence Enrichment:** Appends GeoIP/ASN metadata, IP/domain reputation scores, and CVE exploitability (KEV) tags asynchronously from cached Redis/local datasets.
4. **Asset Relationship Mapping:** Links events, domains, endpoints, repositories, and pseudonymous user/account refs to unified nodes in `assets`, enabling blast-radius analysis.
5. **Cross-Module Risk Analysis & Correlation:** Executes sliding time-window correlation rules (e.g., 24h–7d lookbacks across LeakWatch + BankShield + API Guardian + FraudSense) to elevate weak isolated signals into high-confidence investigation cases.
6. **Attack Surface Visibility:** Aggregates verified domains, exposed endpoints, open critical CVEs, and high-risk accounts into a unified attack surface posture view.
7. **Alert Deduplication & Suppression:** Collapses identical repeating triggers within configurable time buckets (`dedup_key`, `occurrence_count`, `first_seen_at`, `last_seen_at`) to prevent alert fatigue.
8. **Security Incident Prioritization & AI-Assisted Investigation:** Computes composite case priority (`P1`–`P4`) and generates grounded, citation-linked natural-language investigation summaries (referencing only observed event IDs and evidence—never hallucinating root causes).
9. **Incident Timeline & False-Positive Management:** Renders a chronological cross-engine timeline and captures analyst dispositions (`false_positive`, `benign_positive`, `true_positive`) to suppress noisy rules and improve ML threshold calibration.

### 2.3 Cross-Module Correlation Worked Scenario

> [!NOTE]
> **Correlation Principle:** Correlated signals trigger an *Investigation Case* with weighted confidence and evidence—never an automated declaration of a confirmed breach.

**Scenario: Multi-Signal Account Takeover & API Exploitation Risk**
1. **T+00h (LeakWatch):** Scheduled domain monitoring queries an authorised breach metadata feed for `examplebank-demo.in` and discovers `devops-lead@examplebank-demo.in` listed in a newly disclosed third-party vendor breach (`exposed_data_classes: ["email", "job_title"]`). Severity: `Medium` (`exposure_score: 48`).
2. **T+06h (BankShield):** Ingested auth telemetry shows three failed login attempts followed by a successful login for pseudonymous test account `acct_test_042` (mapped in `assets` to the same corporate engineering identity group) from an unrecognised residential ASN in a distant region (`impossible_travel: true`, `IsolationForest anomaly: 0.87`). BankShield emits a `High` alert (`alert_score: 76`).
3. **T+08h (API Guardian):** An authorised scheduled scan on `https://staging-api.examplebank-demo.in/v1/accounts/{id}` (linked to the same application asset `asset_core_api`) detects missing rate-limiting and a BOLA/IDOR authorization weakness (`OWASP API1:2023`, severity `High`).
4. **T+08h02m (Central Intelligence Hub Correlation):** The Correlation Worker matches all three alerts within a 24-hour sliding window sharing `asset_group` / `actor_ref` / `domain` relationships (`Correlation Rule CORR-001: Credential Exposure + Auth Anomaly + Exposed API`).
5. **Output:** Instead of three disconnected alerts, the Hub creates **one prioritized Investigation Case (`INC-2026-0041`)** marked `Status: Open — Needs Triage`, `Severity: Critical`, `Correlation Confidence: 0.89 (High Signal Convergence)`, **without labeling it a confirmed breach**. The AI Investigation Summarizer drafts a concise brief linking exact evidence IDs (`LW-901`, `BS-4412`, `AG-118`) and recommends: (a) force session revocation & credential rotation for `acct_test_042`, (b) restrict staging API access & patch BOLA check, and (c) verify whether any FraudSense transaction anomalies occurred on linked test accounts.

---

## 3. Complete Product Requirements Document (PRD)

### 3.1 Product Vision & Business Objectives
* **Primary Objective:** Deliver an integrated cybersecurity SaaS platform enabling security, fraud, and DevSecOps teams to detect multi-vector threats earlier, prioritize remediations accurately, and produce audit-ready compliance evidence from a single pane of glass.
* **Measurable Business Objectives (First 12 Months Post-MVP Launch — Targets/Assumptions):**
  * Reduce mean alert triage time (MTTT) by unifying 5 security views and deduplicating repetitive alerts by ≥ 40% in pilot deployments.
  * Provide deployable sandbox onboarding in < 15 minutes using synthetic telemetry + OpenAPI/SBOM upload.
  * Enable verifiable compliance artifact export mapped to OWASP, NIST CSF, and India CERT-In / DPDPA readiness checklists.

### 3.2 Problem Statement
Financial institutions and SaaS companies suffer from three acute operational failures:
1. **Tool Sprawl & Context Loss:** Identity monitoring, breach lookups, API scanners, fraud scoring, and SCA/CVE tools operate in silos with incompatible schemas, forcing analysts to manually pivot across 5+ consoles.
2. **Alert Fatigue vs. Blind Spots:** Single-signal rule thresholds generate thousands of low-context false positives while slow, multi-stage attacks (credential leak → anomalous login → API BOLA probe → anomalous transfer) slip through individual thresholds unnoticed.
3. **High Cost & Rigidity of Legacy Enterprise SIEM/SOAR:** Smaller NBFCs, fintechs, and SaaS teams lack dedicated detection-engineering headcount to write custom SIEM correlation rules and train ML anomaly pipelines from scratch.

### 3.3 Market Opportunity *(Assumptions Requiring Market Validation)*
* Rapid digital payment growth, stricter regulatory oversight (RBI cybersecurity guidelines for banks/NBFCs, CERT-In 6-hour incident reporting, DPDPA 2023 data protection duties), and API-first open banking architectures create sustained demand for unified defensive platforms tailored to mid-market fintechs and SaaS firms that cannot afford multi-million-dollar legacy SOC stacks.
* *Note:* Exact Total Addressable Market (TAM) sizing and willingness-to-pay require structured customer discovery interviews prior to commercial pricing lock-in.

### 3.4 Target Audience & Stakeholders

| Category | Role / Entity | Primary Interest in CYBERSHIELD AI |
|---|---|---|
| **Target Customers** | Banks, NBFCs, Payment Aggregators, Fintechs, B2B SaaS Providers, Regulated Enterprises | Consolidated security visibility, fraud-cyber convergence, regulatory audit readiness |
| **Internal Stakeholders** | CISO / Head of Security, CTO / VP Engineering, Risk & Compliance Officers, Fraud Operations Head | Risk reduction, audit trails, board/regulator reporting, engineering velocity |
| **Platform Users** | SOC Analysts (T1/T2), AppSec/DevSecOps Engineers, Fraud Analysts, Org Admins, Platform Operators | Fast investigation timelines, accurate risk scoring, clear remediation tasks, low false positives |

### 3.5 Detailed User Personas

1. **Aarav — CISO / Security Director (`org_owner`)**
   * *Goals:* Understand enterprise risk posture in 30 seconds; prove regulatory readiness (CERT-In, DPDPA, SOC 2/ISO 27001); justify security ROI.
   * *Pain Points:* Disconnected spreadsheets and PDF reports from five tools; unclear correlation between AppSec flaws and active threat telemetry.
2. **Meera — Lead SOC Analyst (`security_lead`)**
   * *Goals:* Triage correlated incidents rapidly, inspect cross-engine timelines, assign tasks, tune suppression rules to cut noise.
   * *Pain Points:* Alert overload; switching tabs between auth logs, threat intel, and API scan logs during an active investigation.
3. **Rohan — AppSec / DevSecOps Engineer (`security_analyst`)**
   * *Goals:* Discover undocumented API endpoints, validate OWASP API Top 10 posture in staging, prioritize CVEs using KEV + exposure context.
   * *Pain Points:* Scanners returning hundreds of theoretical CVEs on unreachable dependencies without patch priority.
4. **Priya — Fraud Operations Analyst (`fraud_analyst`)**
   * *Goals:* Review high-risk transaction anomalies with explainable reasons ("amount 4.8σ above 30d median + new beneficiary + BankShield impossible travel"); mark false positives cleanly.
   * *Pain Points:* Black-box ML scores with zero explanation and no visibility into preceding login/account compromise indicators.
5. **Vikram — Risk & Compliance Auditor (`auditor_readonly`)**
   * *Goals:* Export immutable incident audit logs, vulnerability remediation timelines, and compliance posture summaries without risking accidental config changes.
   * *Pain Points:* Chasing engineers for screenshots and log extracts prior to external audits.
6. **Neha — Platform Operations Admin (`platform_super_admin`)**
   * *Goals:* Monitor multi-tenant health, queue lag, ML model drift, and tenant onboarding quotas while strictly respecting zero-access isolation boundaries for customer payloads.

### 3.6 Value Proposition
* **5-in-1 Unified Telemetry:** Replaces fragmented point dashboards with one canonical data model and shared asset graph.
* **Cyber-Fraud Convergence:** Directly links identity anomalies (`BankShield`) and exposed domains (`LeakWatch`) to financial transaction risk (`FraudSense AI`).
* **Explainable AI, Not Black-Box Hype:** Every ML risk score includes deterministic rule hits and top contributing features, explicitly separating anomaly detection from confirmed fraud.
* **Safe, Authorised, Compliance-First:** Built-in domain ownership checks, SSRF guardrails, hash-chained audit logs, and metadata-only breach tracking.

### 3.7 Product Assumptions & Constraints
* **Assumptions:**
  1. Tenants will integrate authentication and transaction metadata streams via provided REST ingestion APIs / webhooks (or test via built-in synthetic data generators during evaluation).
  2. Tenants possess legal authority and DNS/HTTP control to verify domains before enabling LeakWatch monitoring or API Guardian active assessments.
  3. Initial FraudSense AI models will be trained and benchmarked exclusively on synthetic transaction datasets until enterprise pilots provide anonymised, legally cleared historical datasets under signed Data Processing Addenda (DPAs).
* **Constraints:**
  1. Single-region cloud deployment initially (AWS `ap-south-1` Mumbai recommended for Indian financial data localization expectations, subject to legal review).
  2. No offensive exploitation, brute-force password cracking, or collection of cleartext leaked passwords.
  3. Architecture starts as a modular monolith + asynchronous workers to optimize engineering speed and operational simplicity for a lean team.

### 3.8 Success Metrics & KPIs

| Metric Category | KPI Name | Target Baseline (Post-Launch Assumption) | Measurement Method |
|---|---|---|---|
| **Detection Quality** | Alert Deduplication Ratio | ≥ 40% reduction in raw triggers vs. surfaced cases | `1 - (unique_alerts / raw_events_matched)` |
| **Detection Quality** | Analyst-Validated Precision (BankShield & FraudSense) | ≥ 75% true/actionable anomaly rate in high-severity tier | Analyst feedback disposition logs |
| **Operational Speed** | Event Ingestion-to-Alert Latency (P95) | < 5 seconds for streaming rules; < 15s with ML scoring | OpenTelemetry trace spans |
| **Operational Speed** | Mean Time to Triage (MTTT) | < 15 minutes for P1 correlated incidents | `incident.acknowledged_at - incident.created_at` |
| **Platform Reliability** | API Availability SLA | ≥ 99.9% (excluding scheduled maintenance) | Health probes & synthetic uptime monitors |
| **Security Posture** | Cross-Tenant Isolation Leakage | **0** unauthorized cross-tenant reads | Automated RLS bypass test suite in CI |

### 3.9 Scope Definition

#### MVP Scope (Phases 1–8)
* Multi-tenant authentication with Argon2id, JWT + refresh rotation, TOTP MFA, RBAC, and PostgreSQL RLS.
* Organisation onboarding with DNS/HTTP domain verification and synthetic sandbox demo seeding.
* Canonical event ingestion pipeline (REST + Redis queues + PostgreSQL partitioned storage).
* Core functionality for all 5 engines: BankShield rules + Isolation Forest, LeakWatch domain verification + metadata breach adapter, API Guardian OpenAPI import + safe passive/authorised OWASP API Top 10 checks, FraudSense AI synthetic data + Isolation Forest/XGBoost scoring + human feedback, SecureBank Auditor SBOM/Trivy/Bandit/OSV integration.
* Central Intelligence Hub correlation rules (time-window cross-engine rules) + Incident Response Center + LLM-assisted grounded summaries (optional pluggable provider / template fallback).
* Compliance PDF/JSON/CSV report generation, In-App/WebSocket/Email notifications, Dark Navy Enterprise UI.

#### Post-MVP Scope (Phases 9+ / V2 Roadmap)
* Apache Kafka ingestion tier for >5,000 EPS enterprise tenants.
* Bi-directional SOAR playbooks (automated IdP session revocation via Okta/Entra webhooks upon human approval).
* WebAuthn / FIDO2 hardware key MFA and Enterprise SAML 2.0 / OIDC SSO.
* Cloud Security Posture Management (CSPM) deep connectors for AWS/Azure/GCP.
* Bring-Your-Own-Key (BYOK) KMS encryption and dedicated single-tenant VPC deployments.

#### Explicitly Out-of-Scope Functionality
* Offensive penetration testing, exploit weaponization, DDoS stress testing, or scanning unverified third-party domains.
* Storing, indexing, querying, or displaying stolen plaintext passwords or payment card CVVs/PANs.
* Autonomous fund freezing or irreversible account deletion without explicit human approval or tenant-owned policy integration.
* Real-time inline payment gateway blocking (FraudSense operates as an asynchronous/near-real-time risk intelligence API, not a PCI-DSS Level 1 card authorization switch in MVP).

---

## 4. Functional Requirements (FR)

| Req ID | Module / Engine | Requirement Description | Priority |
|---|---|---|---|
| `FR-AUTH-001` | Authentication (`M-02`) | System shall support user registration, login with email/password, password reset via time-limited cryptographic tokens, and secure logout revoking active refresh token families. | P0 |
| `FR-AUTH-002` | Authentication (`M-02`) | System shall enforce TOTP-based Multi-Factor Authentication (RFC 6238) with single-use backup recovery codes for all privileged roles (`org_owner`, `org_admin`, `security_lead`, `platform_super_admin`). | P0 |
| `FR-AUTH-003` | Auth & RBAC (`M-15`) | System shall enforce granular Role-Based Access Control (`role -> permissions`) on every REST endpoint and WebSocket channel. | P0 |
| `FR-AUTH-004` | Multi-Tenancy | Every tenant-scoped query and write shall enforce `organization_id` isolation at application context and PostgreSQL Row-Level Security (RLS). | P0 |
| `FR-ORG-001` | Onboarding (`M-03`) | Authenticated owners/admins shall be able to create an organization, configure primary timezone/retention tier, invite team members, and trigger optional synthetic sandbox data seeding. | P0 |
| `FR-ORG-002` | Settings (`M-18`) | Org admins shall be able to generate scoped API ingestion keys (displayed once, stored as SHA-256 hash) and configure retention/notification thresholds. | P0 |
| `FR-ASM-001` | Asset & ASM (`M-13`) | Users shall be able to register, categorize, tag criticality (`critical`, `high`, `medium`, `low`), and map relationships across assets (domains, APIs, apps, containers, repos, accounts). | P0 |
| `FR-ASM-002` | Asset & ASM (`M-13`) | System shall require domain ownership verification (DNS TXT `cybershield-verify=<token>` or HTTPS well-known challenge) before enabling LeakWatch or active API Guardian scans on external domains. | P0 |
| `FR-BS-001` | BankShield (`M-06`) | System shall ingest authentication and session telemetry events via `/api/v1/bankshield/events` (single and batch) and normalize them into `security_events`. | P0 |
| `FR-BS-002` | BankShield (`M-06`) | BankShield shall detect brute-force failed logins (sliding window threshold), impossible travel (geodesic velocity > 900 km/h), anomalous device fingerprints, and malicious/Tor IP reputations. | P0 |
| `FR-BS-003` | BankShield (`M-06`) | BankShield shall combine rule triggers and Isolation Forest anomaly scores into an explainable 0–100 authentication risk score and emit `threat_alerts` when thresholds are breached. | P0 |
| `FR-LW-001` | LeakWatch (`M-07`) | LeakWatch shall execute scheduled and on-demand breach intelligence checks for verified corporate domains via authorised exposure metadata providers. | P0 |
| `FR-LW-002` | LeakWatch (`M-07`) | LeakWatch shall store strictly metadata exposure indicators (`exposed_assets`: email/account indicator, breach name, breach date, exposed classes, severity) and reject/strip any credential secrets. | P0 |
| `FR-LW-003` | LeakWatch (`M-07`) | Analysts shall be able to track exposure remediation lifecycle (`open`, `notified_user`, `password_reset_confirmed`, `false_positive`) and export exposure reports. | P1 |
| `FR-AG-001` | API Guardian (`M-08`) | Users shall be able to import API inventories via OpenAPI 3.x YAML/JSON specifications or manual endpoint registration. | P0 |
| `FR-AG-002` | API Guardian (`M-08`) | Authorised scan jobs shall evaluate security headers, CORS policy, TLS posture, input error leakage, bounded rate-limit checks, and test-token BOLA/auth checks strictly on verified targets. | P0 |
| `FR-AG-003` | API Guardian (`M-08`) | Findings shall be mapped to OWASP API Security Top 10 (2023), assigned CVSS-aligned severity, stored in `vulnerabilities`, and paired with remediation guidance. | P0 |
| `FR-FS-001` | FraudSense AI (`M-09`) | System shall ingest pseudonymized/synthetic transaction metadata (never raw PAN/CVV) and validate schema integrity. | P0 |
| `FR-FS-002` | FraudSense AI (`M-09`) | FraudSense AI shall compute statistical deviations (amount z-score, 1h/24h velocity, new beneficiary age) and ML anomaly scores with SHAP-style feature contributions. | P0 |
| `FR-FS-003` | FraudSense AI (`M-09`) | System shall surface high-scoring transactions as *Anomaly Investigation Cases* (never labeled "confirmed fraud" automatically) and capture analyst feedback (`true_fraud`, `false_positive`). | P0 |
| `FR-SBA-001` | SecureBank Auditor (`M-10`) | Users shall be able to submit SBOM files (CycloneDX/SPDX), dependency manifests (`requirements.txt`, `package-lock.json`), IaC/code scan inputs, or authorised container image refs for audit jobs. | P0 |
| `FR-SBA-002` | SecureBank Auditor (`M-10`) | Worker shall invoke Trivy, OSV, and Bandit analyzers in sandboxed containers, deduplicate findings, enrich with NVD/CISA KEV, and store CVEs/misconfigurations in `vulnerabilities`. | P0 |
| `FR-SBA-003` | SecureBank Auditor (`M-10`) | Auditor shall run passive SSL/TLS configuration checks on verified domains and compute patch priority scores combining CVSS, KEV status, and asset exposure. | P1 |
| `FR-HUB-001` | Intelligence Hub (`M-11`) | Hub shall normalize all engine events to canonical schema, enrich with threat intel, and map links to `assets`. | P0 |
| `FR-HUB-002` | Intelligence Hub (`M-11`) | Hub correlation engine shall execute cross-module rules across 24h–7d sliding windows (e.g., LeakWatch + BankShield + FraudSense/API Guardian) and calculate composite confidence. | P0 |
| `FR-HUB-003` | Intelligence Hub (`M-11`) | Hub shall deduplicate identical repeating alerts within configurable suppression windows and maintain `occurrence_count`. | P0 |
| `FR-HUB-004` | Intelligence Hub (`M-11`) | Hub shall provide grounded, evidence-citing AI-assisted investigation summaries for incidents (with deterministic template fallback if LLM is disabled or unreachable). | P1 |
| `FR-INC-001` | Incident Response (`M-12`) | Analysts shall be able to create incidents manually or escalate correlated alerts into incidents with status workflow (`open`, `triaging`, `investigating`, `contained`, `resolved`, `closed`). | P0 |
| `FR-INC-002` | Incident Response (`M-12`) | Incidents shall display a unified cross-engine chronological timeline, linked evidence references (`incident_evidence`), assignee, and linked `remediation_tasks`. | P0 |
| `FR-INC-003` | Incident Response (`M-12`) | Closing an incident shall require a documented resolution disposition (`true_positive_contained`, `false_positive`, `benign_activity`, `duplicate`) and summary notes. | P0 |
| `FR-RPT-001` | Reports (`M-14`) | Users shall be able to generate executive posture, engine audit, and compliance readiness reports in PDF, JSON, and CSV stored in encrypted Object Storage with time-limited pre-signed download links. | P1 |
| `FR-NOTIF-001` | Notifications (`M-17`) | System shall deliver real-time WebSocket toast/stream alerts, persistent in-app notifications, and asynchronous Email notifications with retry/backoff, escalation rules, and per-user preferences. | P0 |
| `FR-INT-001` | Integrations (`M-16`) | Org admins shall be able to configure, test connectivity, and rotate credentials for external threat intel, SIEM export, and email/webhook integrations. | P1 |
| `FR-ADM-001` | Platform Admin (`M-19`) | Platform super admins shall be able to view tenant health, ingestion volume metrics, worker queue depth, and ML model drift telemetry without viewing raw tenant payloads. | P1 |

---

## 5. Non-Functional Requirements (NFR)

| Req ID | Category | Specification & Measurable Target | Verification Method |
|---|---|---|---|
| `NFR-PERF-001` | Performance | Interactive dashboard and list API endpoints (`GET`) shall respond in `≤ 300ms` at P95 under standard load (100 concurrent active analysts). | Locust load test + APM metrics |
| `NFR-PERF-002` | Performance | Single event ingestion API (`POST /bankshield/events`, `/fraudsense/transactions`) shall return `202 Accepted` in `≤ 80ms` at P95 by decoupling enrichment to async queues. | Locust ingestion benchmark |
| `NFR-PERF-003` | Performance | End-to-end streaming detection latency (ingest → normalize → rule + ML inference → WebSocket push) shall be `≤ 5 seconds` (P95) for single events. | Synthetic E2E timestamp delta test |
| `NFR-SCAL-001` | Scalability | MVP architecture shall sustain `500 events/sec` burst and `10M events/month` via stateless API replicas, Redis queue workers, and monthly PostgreSQL partitions; Kafka swap path supports `> 5,000 EPS`. | Load test & partitioning benchmark |
| `NFR-AVAIL-001` | Availability | Core ingestion and API tier target `99.9%` monthly uptime; worker queues buffer up to 24h of telemetry during downstream database maintenance without event loss. | Multi-AZ RDS + Redis persistence |
| `NFR-SEC-001` | Security | All data in transit enforced via `TLS 1.2+` (prefer `TLS 1.3` with HSTS); sensitive integration tokens encrypted at rest using envelope encryption (AWS KMS / AES-256-GCM). | TLS scan + config audit |
| `NFR-SEC-002` | Tenant Isolation | Zero cross-tenant leakage enforced by mandatory PostgreSQL RLS (`FORCE ROW LEVEL SECURITY`) on every tenant table + integration test verification. | Automated cross-tenant RLS test suite |
| `NFR-SEC-003` | Auditability | All authentication, RBAC changes, scan launches, incident transitions, and data exports recorded in append-only hash-chained `audit_logs` within `1s`. | Audit verification test |
| `NFR-REL-001` | Backup & DR | Recovery Point Objective (`RPO ≤ 15 minutes`) via continuous WAL archiving; Recovery Time Objective (`RTO ≤ 60 minutes`) for primary database and API services. | Quarterly backup restoration drill |
| `NFR-OBS-001` | Observability | Every HTTP request and worker job shall propagate a `X-Correlation-ID` / OpenTelemetry `trace_id` across structured JSON logs, Prometheus metrics, and traces. | Trace correlation inspection |
| `NFR-ACC-001` | Accessibility | Frontend UI shall conform to **WCAG 2.2 Level AA** (contrast ≥ 4.5:1 normal text, keyboard navigation, ARIA live announcements, non-color-only severity indicators). | Axe-core automated + keyboard audit |
| `NFR-COMP-001` | Compliance Readiness | All platform timestamps stored in `UTC` with NTP sync; audit logs and security telemetry support configurable retention ≥ `180 days` to align with CERT-In log retention guidance (subject to customer tier & legal verification). | Schema & retention policy checks |

---

## 6. Module-Wise Application & Notification Specifications

This section specifies all **19 application modules (`M-01` through `M-19`)** plus the cross-cutting **Notification System (`6.20`)**. Every module adheres strictly to the canonical RBAC roles, PostgreSQL tables (Section 10), and REST/WebSocket APIs (Section 12).

### 6.1 Landing Page (`M-01`)
* **Purpose:** Public marketing, architecture showcase, security trust portal, and sandbox trial entry point introducing CYBERSHIELD AI's five security engines and compliance posture.
* **User Roles:** Unauthenticated public visitors, prospective CISOs, evaluators, and returning authenticated users (redirected to `/dashboard` when active session detected).
* **Features:** Interactive 5-engine capability matrix, synthetic live-threat demo preview (static/sanitized mock data), security & privacy trust badges (OWASP, DPDPA/CERT-In alignment), pricing tier overview (marked illustrative), documentation links, and "Request Demo / Start Sandbox" CTA.
* **User Interactions:** Scroll navigation across engine tabs, switch preview cards (`BankShield` → `SecureBank Auditor`), launch `/auth/register` or `/auth/login`, open sandbox request modal.
* **Inputs:** Optional demo inquiry form (`full_name`, `work_email`, `organization_name`, `industry_vertical`, `estimated_assets`).
* **Outputs:** Rendered static/SSR-friendly marketing bundle, demo inquiry confirmation toast, redirect to `/auth/register`.
* **Backend Operations:** Public inquiry submission persists lead metadata (optional CRM webhook) with CAPTCHA/bot rate throttling; zero access to internal tenant tables.
* **Database Dependencies:** None for core page rendering; optional `demo_inquiries` or CRM integration queue (isolated from tenant schemas).
* **API Dependencies:** `GET /api/v1/health` (status pill), `POST /api/v1/public/demo-request` (rate-limited public lead endpoint, optional).
* **Validation Rules:** Strict email RFC validation, disposable domain warning (soft), input length caps (`<= 200` chars), HTML stripping.
* **Error Handling:** Graceful degradation if health probe fails (`Status: Checking`); inline validation errors on inquiry form without clearing valid fields; `429 Too Many Requests` friendly retry banner.
* **Security Requirements:** Content-Security-Policy (CSP), strict CORS, no sensitive cookies or tenant identifiers exposed on public routes, SRI/subresource protection, DDoS rate limits at WAF/CDN.
* **Acceptance Criteria:** Page LCP `< 2.0s` on desktop broadband; WCAG 2.2 AA contrast verified; zero unauthenticated calls to tenant-scoped endpoints; inquiry form rejects malformed payloads with HTTP `422`.

---

### 6.2 Authentication (`M-02`)
* **Purpose:** Secure identity verification, session lifecycle management, TOTP Multi-Factor Authentication, and password recovery for all platform users.
* **User Roles:** All prospective and registered users (`org_owner`, `org_admin`, `security_lead`, `security_analyst`, `fraud_analyst`, `auditor_readonly`, `platform_super_admin`).
* **Features:** Email/password registration with email verification, login with brute-force lockouts, TOTP MFA enrollment (QR provisioning URI + 10 single-use backup codes), MFA challenge verification, automatic silent access-token refresh, active session list & remote revocation, and password reset flow.
* **User Interactions:** Fill login/register forms, scan QR code in authenticator app, enter 6-digit TOTP, click "Forgot Password", manage active devices, sign out everywhere.
* **Inputs:** `email`, `password` (min 12 chars, zxcvbn entropy check), `totp_code`, `backup_code`, `reset_token`, `new_password`.
* **Outputs:** Short-lived JWT access token (`15m`, RS256/EdDSA), `HttpOnly; Secure; SameSite=Strict` rotating refresh cookie (`7d`), MFA provisioning secret (shown once), user profile & active permission bitmap.
* **Backend Operations:** Password hashing via Argon2id (`m=65536, t=3, p=4`), constant-time credential verification, Redis login attempt counter (`5` failures → exponential backoff / 15m temporary lock), refresh token family rotation with reuse detection (revoking entire family on replay), immutable `audit_logs` emission.
* **Database Dependencies:** `users`, `user_sessions`, `user_roles`, `roles`, `permissions`, `role_permissions`, `audit_logs`.
* **API Dependencies:** `POST /api/v1/auth/register`, `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`, `POST /api/v1/auth/refresh`, `POST /api/v1/auth/mfa/enroll`, `POST /api/v1/auth/mfa/verify`, `POST /api/v1/auth/password-reset/request`, `POST /api/v1/auth/password-reset/confirm`.
* **Validation Rules:** Email normalized lowercase trimmed; password ≥ 12 chars excluding common breached list; TOTP strictly 6 numeric digits within ±1 30s time step.
* **Error Handling:** Generic `"Invalid credentials"` message for wrong email or wrong password (prevents user enumeration); HTTP `423 Locked` / `429` on brute-force lock with retry-after seconds; HTTP `401` on expired/reused refresh token triggering forced re-login.
* **Security Requirements:** Zero plaintext password logging; TOTP secret encrypted with KMS envelope key before DB storage; CSRF double-submit or SameSite=Strict cookie protection on `/refresh`; forced MFA enrollment gate for privileged roles.
* **Acceptance Criteria:** Reusing an already-rotated refresh token immediately invalidates the whole `user_sessions` token family; Argon2id hashing verified in unit tests; failed login lockout triggers after 5 invalid attempts; audit log created on every login/logout/MFA change.

---

### 6.3 Organisation Onboarding (`M-03`)
* **Purpose:** Guided multi-step tenant provisioning allowing new organizations to configure tenancy metadata, verify their first domain, invite initial security members, generate ingestion keys, and optionally seed synthetic sandbox telemetry.
* **User Roles:** Newly registered user becoming `org_owner`, or invited `org_admin`.
* **Features:** 4-step wizard (1. Organization profile & timezone/region, 2. Primary domain registration & DNS/HTTP ownership verification instructions, 3. Team invitations & default RBAC role assignment, 4. Optional "Seed Synthetic Demo Workspace" toggle + ingestion API key generation).
* **User Interactions:** Complete wizard steps, copy DNS TXT verification token, click "Verify Domain Now", invite colleagues by email, click "Seed Synthetic Data" to explore all 5 dashboards immediately.
* **Inputs:** `organization_name`, `slug`, `industry_type` (`bank`, `nbfc`, `fintech`, `saas`, `enterprise`), `primary_domain`, `timezone`, `member_invites[]`, `seed_sandbox: bool`.
* **Outputs:** Created tenant workspace, verified domain badge, initial API ingestion key (shown once), seeded synthetic telemetry preview (if selected).
* **Backend Operations:** Transactional creation of `organizations`, default org-scoped role bindings, `domains` verification token generation (`cybershield-verify=<random_32b>`), asynchronous DNS TXT lookup job via `dnspython` / HTTP `.well-known` check, synthetic data generator worker task (marked `is_synthetic=true`).
* **Database Dependencies:** `organizations`, `users`, `user_roles`, `domains`, `assets`, `audit_logs`.
* **API Dependencies:** `POST /api/v1/organizations`, `GET/PATCH /api/v1/organizations/{org_id}/onboarding`, `POST /api/v1/leakwatch/domains`, `POST /api/v1/leakwatch/domains/{domain_id}/verify`, `POST /api/v1/organizations/{org_id}/members`.
* **Validation Rules:** `slug` lowercase alphanumeric + hyphens (`3–48` chars, globally unique); valid FQDN regex excluding internal TLDs (`.local`, `.internal`) for external verification; max 25 initial member invites per batch.
* **Error Handling:** Slug conflict returns `409 Conflict` with suggested alternatives; DNS propagation delay shows non-blocking `"Pending DNS propagation — check again in 60s"` guidance rather than hard error.
* **Security Requirements:** User can belong to ≥ 1 org only via verified membership; DNS verification enforces authoritative resolver check preventing DNS cache poisoning tricks; sandbox seed explicitly tagged `synthetic` so real compliance reports exclude demo noise.
* **Acceptance Criteria:** New tenant completes onboarding end-to-end in `< 5 minutes`; RLS isolates seeded synthetic data strictly to the created `organization_id`; unverified domains cannot initiate active scans.

---

### 6.4 Main Overview Dashboard (`M-04`)
* **Purpose:** Executive and operational command center summarizing enterprise cyber posture across all 5 security engines, active correlated incidents, risk trends, and attack surface coverage.
* **User Roles:** All authenticated tenant roles (`org_owner`, `org_admin`, `security_lead`, `security_analyst`, `fraud_analyst`, `auditor_readonly`).
* **Features:** Top-level Enterprise Risk Score gauge (0–100) with 7d/30d delta, Engine Health & Alert Cards (one per engine: BankShield, LeakWatch, API Guardian, FraudSense AI, SecureBank Auditor), 30-day alert/incident trend time-series chart, Top 5 Critical Open Incidents table, High-Risk Assets leaderboard, and Quick Time-Range Filter (`24h`, `7d`, `30d`, `90d`).
* **User Interactions:** Toggle time window, click any engine card to drill into its dashboard, click an incident row to open Incident Response Center (`M-12`), export executive snapshot.
* **Inputs:** `time_range`, `environment_filter` (`all`, `production`, `staging`), `exclude_synthetic` toggle.
* **Outputs:** Aggregated KPI cards, Recharts/ECharts time-series & severity distribution charts, live open incident summary list.
* **Backend Operations:** Materialized/cached aggregation queries (Redis TTL `30s–60s` keyed by `org_id + filters`) reading from `risk_scores`, `threat_alerts`, `incidents`, `vulnerabilities`, `exposed_assets`.
* **Database Dependencies:** `risk_scores`, `threat_alerts`, `incidents`, `vulnerabilities`, `exposed_assets`, `assets`.
* **API Dependencies:** `GET /api/v1/intelligence/risk-posture`, `GET /api/v1/incidents?status=open&limit=5`, `GET /api/v1/assets/attack-surface`.
* **Validation Rules:** `time_range` enum (`24h`, `7d`, `30d`, `90d`); `limit` capped at `100`.
* **Error Handling:** Partial widget degradation—if one engine aggregation fails or times out, other engine cards still render with an inline retry state on the failed card.
* **Security Requirements:** Strict RLS tenant filtering; sensitive entity identifiers masked for `auditor_readonly` if privacy masking is enabled in org settings.
* **Acceptance Criteria:** Dashboard initial render P95 `< 400ms` cached / `< 900ms` cold; clicking every engine summary navigates cleanly with preserved time-range context.

---

### 6.5 Live Threat Monitoring (`M-05`)
* **Purpose:** Real-time SOC operations stream providing sub-5-second visibility into incoming normalized security events, active alert triggers, and anomalous spikes across engines.
* **User Roles:** `security_lead`, `security_analyst`, `fraud_analyst`, `org_owner` (read-only watch for `auditor_readonly`).
* **Features:** Live WebSocket event ticker (pause/resume stream buffer), severity & engine filter pills (`BankShield`, `FraudSense`, `API Guardian`, `LeakWatch`, `SecureBank`), real-time EPS (events/sec) sparkline, Geo-IP origin summary table, one-click "Escalate to Incident" or "Inspect Raw Normalized JSON" side drawer.
* **User Interactions:** Pause stream to inspect event, filter by `severity >= High` or `source_ip`, inspect event payload drawer, click "Create Incident from Event".
* **Inputs:** Filter criteria (`engine`, `severity`, `asset_id`, `search_query`), stream control (`paused: bool`).
* **Outputs:** Real-time WebSocket frames (`security_event`, `threat_alert`) + historical scrollback via REST pagination.
* **Backend Operations:** Event pipeline publishes newly scored alerts/high-signal events to Redis Pub/Sub channel `org:{org_id}:live_stream`; FastAPI WebSocket manager authenticates JWT + org membership and forwards filtered frames.
* **Database Dependencies:** `security_events`, `threat_alerts`, `assets`.
* **API Dependencies:** `WS /ws/v1/live-events`, `GET /api/v1/bankshield/events` (or unified search `/api/v1/intelligence/events`), `POST /api/v1/incidents`.
* **Validation Rules:** WebSocket subscription validates tenant JWT and channel permissions before upgrade; max 500 buffered events client-side to prevent browser memory bloat.
* **Error Handling:** Automatic exponential backoff reconnection (`1s, 2s, 4s, max 30s`) with missed-window REST backfill on reconnect (`since=last_seen_timestamp`).
* **Security Requirements:** Cross-tenant channel spoofing prevented by deriving `organization_id` exclusively from server-verified JWT claims—never client query parameters; XSS-safe JSON rendering (no `dangerouslySetInnerHTML`).
* **Acceptance Criteria:** Simulated ingested high-risk event appears in Live Threat Monitor UI within `≤ 5 seconds`; pausing stream retains incoming queue count badge without UI freeze.

---

### 6.6 BankShield Dashboard (`M-06`)
* **Purpose:** Specialized monitoring and investigation workspace for Engine 1 (**BankShield**), focused on authentication anomalies, brute-force attacks, impossible travel, device anomalies, and IP reputation alerts.
* **User Roles:** `security_lead`, `security_analyst`, `org_owner`, `auditor_readonly` (read-only).
* **Features:** Failed vs. Successful Login velocity chart, Top Flagged IP Addresses & ASNs, Impossible Travel Geo-Pair list, Unseen Device Fingerprints table, Pseudonymous Account Risk Leaderboard, BankShield Alert Queue with alert disposition actions (`acknowledge`, `suppress_rule`, `escalate`).
* **User Interactions:** Inspect account authentication timeline, filter by `impossible_travel` or `brute_force`, view Isolation Forest anomaly feature drivers, mark false positive or escalate to incident.
* **Inputs:** `date_range`, `actor_ref`, `ip_address`, `alert_status`, `min_risk_score`.
* **Outputs:** Paginated login activity logs, suspicious activity cards, account risk trajectories, alert details with rule + ML breakdowns.
* **Backend Operations:** Queries normalized auth events from `security_events` (`source_engine='bankshield'`), `threat_alerts`, and `risk_scores`; computes baseline comparisons and dispatches alert status mutations.
* **Database Dependencies:** `security_events`, `threat_alerts`, `risk_scores`, `model_predictions`, `assets`, `audit_logs`.
* **API Dependencies:** `POST /api/v1/bankshield/events`, `GET /api/v1/bankshield/logins`, `GET /api/v1/bankshield/suspicious-activities`, `GET /api/v1/bankshield/risk-scores`, `GET/PATCH /api/v1/bankshield/alerts`.
* **Validation Rules:** IPv4/IPv6 CIDR format validation on filters; `min_risk_score` integer `0–100`.
* **Error Handling:** Invalid IP filter returns inline field error; empty state guides admins on ingesting sample auth logs via webhook/SDK.
* **Security Requirements:** Customer end-user identifiers stored as salted pseudonymous `actor_ref` tokens rather than cleartext PII wherever configured; zero raw password fields accepted on `/bankshield/events` (rejected at Pydantic schema validator if key matches `password`/`secret`/`token`).
* **Acceptance Criteria:** Submitting payload containing a `password` key is rejected with `422 Unprocessable Entity`; brute-force burst of ≥ 10 failed logins in 2 min triggers High alert with exact rule citation.

---

### 6.7 LeakWatch Dashboard (`M-07`)
* **Purpose:** Workspace for Engine 2 (**LeakWatch**) displaying verified corporate domains, publicly disclosed breach exposure indicators, severity breakdown, and credential-hygiene remediation tracking.
* **User Roles:** `org_owner`, `org_admin`, `security_lead`, `security_analyst`, `auditor_readonly` (read-only).
* **Features:** Verified Domain Monitor list (status, last checked, exposure count), Exposure Indicator Table (corporate email/indicator, breach name, disclosure date, exposed data classes—excluding passwords), Remediation Workflow status (`open`, `notified`, `reset_verified`, `false_positive`), Breach Timeline visualization, On-demand Refresh Scan button, Export Exposure Report.
* **User Interactions:** Add/verify new corporate domain, trigger manual exposure refresh (rate-limited), filter exposures by `severity` or `breach_name`, update remediation status with verification note.
* **Inputs:** `domain_name`, `verification_method` (`dns_txt` | `http_well_known`), `monitoring_frequency` (`daily` | `weekly`), `exposure_status_update`.
* **Outputs:** Verified domain registry, sanitized exposure records, breach history timeline, CSV/PDF report artifact.
* **Backend Operations:** Background worker validates DNS TXT/HTTP ownership, queries configured external breach intelligence adapter (Proposed Integration Contract), strips any sensitive credential values at ingestion boundary, scores severity, and writes `exposed_assets` + `threat_alerts`.
* **Database Dependencies:** `domains`, `exposed_assets`, `threat_alerts`, `assets`, `audit_logs`.
* **API Dependencies:** `POST /api/v1/leakwatch/domains`, `POST /api/v1/leakwatch/domains/{domain_id}/verify`, `GET /api/v1/leakwatch/exposures`, `GET /api/v1/leakwatch/breach-history`, `PATCH /api/v1/leakwatch/config`.
* **Validation Rules:** Strict domain ownership gate before monitoring (`verification_status == 'verified'`); block wildcard root queries (`*`) or public free-email domains (`gmail.com`, `yahoo.com`) from corporate domain monitoring.
* **Error Handling:** Attempting to monitor `gmail.com` or an unverified domain returns `403 Forbidden` with explicit domain-verification policy error; upstream threat feed outage triggers graceful exponential retry and `"Source stale — last synced at <UTC>"` badge.
* **Security Requirements:** **Hard Prohibitive Control:** Schema and ingestion sanitizer explicitly reject/drop any field resembling `password`, `plaintext_secret`, `hash`, `ssn`, or `pan`; only safe metadata indicators are persisted.
* **Acceptance Criteria:** Unverified domain cannot run breach lookup; attempting to register public webmail domain fails validation; exposure record displays source, date, and exposed attribute categories without any password string.

---

### 6.8 API Guardian Dashboard (`M-08`)
* **Purpose:** Workspace for Engine 3 (**API Guardian**) managing API endpoint inventories, launching authorised OWASP API Top 10 assessments, inspecting vulnerabilities, and tracking remediation.
* **User Roles:** `org_owner`, `org_admin`, `security_lead`, `security_analyst` (launch/manage), `auditor_readonly` (read-only).
* **Features:** API Endpoint Inventory table (method, path, auth scheme, linked service, last scanned), OpenAPI 3.x / Postman importer, Authorised Scan Launcher (profile: `passive_headers`, `auth_and_cors`, `full_owasp_authorised`), Scan Job Progress tracker, Findings Table mapped to `OWASP API1–API10:2023`, HTTP request/response evidence viewer (secrets redacted), Remediation code recipes.
* **User Interactions:** Upload OpenAPI spec YAML/JSON, select verified base URL & scan profile, provide optional non-prod test role tokens (encrypted transiently for BOLA checks), trigger scan, review findings, create `remediation_task`.
* **Inputs:** `openapi_spec_file` (≤ 5 MB), `base_url`, `scan_profile`, `test_auth_headers` (encrypted, ephemeral or KMS-backed), `rate_limit_rps_cap` (max 10 RPS default).
* **Outputs:** Parsed `api_endpoints` catalog, `scan_jobs` status stream, `vulnerabilities` list with CVSS & OWASP category, exportable API assessment PDF.
* **Backend Operations:** OpenAPI parser extracts endpoints safely (no remote `$ref` fetching to avoid XXE/SSRF); worker verifies `base_url` matches a verified tenant `domain` + active authorization flag; executes bounded non-destructive checks (TLS, CORS, security headers, auth bypass, controlled rate-limit test, error leakage); stores sanitized evidence.
* **Database Dependencies:** `api_endpoints`, `assets`, `domains`, `scan_jobs`, `vulnerabilities`, `remediation_tasks`, `audit_logs`.
* **API Dependencies:** `POST /api/v1/api-guardian/endpoints`, `GET /api/v1/api-guardian/endpoints`, `POST /api/v1/api-guardian/scans`, `GET /api/v1/api-guardian/scans/{scan_id}`, `GET /api/v1/api-guardian/vulnerabilities`, `GET /api/v1/api-guardian/vulnerabilities/{vuln_id}`.
* **Validation Rules:** Target URL scheme strictly `https://` (unless explicitly flagged internal staging agent); host must resolve via verified DNS pinning outside private/link-local IPs (`127.0.0.0/8`, `10.0.0.0/8`, `169.254.169.254`, `::1`, `fc00::/7`); OpenAPI YAML parsed via `yaml.safe_load` only.
* **Error Handling:** DNS resolving to metadata IP aborts job immediately with `SSRF_TARGET_BLOCKED` security audit event; unreachable target transitions `scan_jobs.status` to `failed` with sanitized diagnostic summary.
* **Security Requirements:** Mandatory target ownership check + explicit scan authorization confirmation checkbox + SSRF egress firewall + automatic credential redaction (`Authorization`, `Cookie`, `X-API-Key`) in stored scan evidence.
* **Acceptance Criteria:** OpenAPI import accurately populates endpoint inventory; scan targeting unverified domain or `169.254.169.254` is blocked pre-execution and logged in `audit_logs`; missing `Strict-Transport-Security` or wildcard credentialed CORS is detected accurately.

---

### 6.9 FraudSense Dashboard (`M-09`)
* **Purpose:** Workspace for Engine 4 (**FraudSense AI**) enabling fraud operations and risk teams to monitor transaction anomaly scores, inspect explainable ML/rule drivers, manage investigation queues, and log human disposition feedback.
* **User Roles:** `fraud_analyst`, `security_lead`, `security_analyst`, `org_owner`, `auditor_readonly` (read-only).
* **Features:** Transaction Anomaly Volume & Score Distribution charts, Prioritized Anomaly Review Queue (`0–100` composite risk score), Explainability Panel (top 5 SHAP/rule contributors e.g., `amount_zscore: +32`, `new_beneficiary_under_1h: +24`, `bankshield_recent_impossible_travel: +18`), Synthetic Dataset Simulator panel (for dev/demo sandbox testing), Human Disposition Controls (`Confirmed Anomaly / Fraud Escalated`, `False Positive`, `Legitimate Business Exception`).
* **User Interactions:** Inspect flagged transaction metadata, compare against account 30-day behavioral baseline, expand cross-module BankShield link if user had prior auth anomaly, submit analyst feedback & notes.
* **Inputs:** Authorised/synthetic transaction metadata batches (`tx_ref`, `account_pseudonym`, `amount`, `currency`, `channel`, `merchant_category`, `beneficiary_pseudonym`, `beneficiary_age_hours`, `geo_country`), analyst feedback disposition.
* **Outputs:** Anomaly risk scores, explainable reason codes, investigation case cards, precision/false-positive telemetry feed for ML monitoring.
* **Backend Operations:** Validates absence of raw PCI data, computes sliding-window behavioral features (1h/24h/30d), runs deterministic fraud heuristics + Scikit-learn Isolation Forest / Gradient Boosting scoring pipeline, writes `transactions_metadata`, `model_predictions`, `risk_scores`, and emits `threat_alerts` when threshold ≥ 70.
* **Database Dependencies:** `transactions_metadata`, `model_predictions`, `model_versions`, `risk_scores`, `threat_alerts`, `incidents`, `audit_logs`.
* **API Dependencies:** `POST /api/v1/fraudsense/transactions`, `POST /api/v1/fraudsense/analyze`, `GET /api/v1/fraudsense/scores`, `GET /api/v1/fraudsense/cases`, `POST /api/v1/fraudsense/cases/{case_id}/feedback`.
* **Validation Rules:** `amount > 0` (`Numeric(18,4)`); ISO 4217 currency code; **strict rejection** of fields named `card_number`, `pan`, `cvv`, `cvv2`, `pin`, or regex matching 13–19 digit raw card numbers (Luhn-checked safeguard).
* **Error Handling:** Payloads containing potential raw PANs are immediately rejected with `422` (`PII_PCI_DATA_PROHIBITED`) without writing to disk or logs; ML worker unavailability falls back gracefully to deterministic rule-engine scoring marked `scoring_mode: "rules_fallback"`.
* **Security Requirements:** **Epistemic & Regulatory Safeguard:** UI labels high scores strictly as **"Anomalous / High Risk — Requires Review"**, never "Confirmed Fraud"; feedback mutations audited immutably; synthetic data tagged `is_synthetic=true`.
* **Acceptance Criteria:** Synthetic batch ingestion computes scores + top SHAP explanations; UI prominently separates anomaly alerts from human-verified dispositions; raw PAN regex test payload is blocked prior to persistence.

---

### 6.10 SecureBank Auditor Dashboard (`M-10`)
* **Purpose:** Workspace for Engine 5 (**SecureBank Auditor**) centralizing software dependency CVEs, container image audit results, static code/IaC misconfigurations, SSL/TLS posture, and prioritized patch management.
* **User Roles:** `security_lead`, `security_analyst`, `org_admin`, `org_owner`, `auditor_readonly` (read-only).
* **Features:** Security Audit Job launcher (SBOM upload, dependency manifest upload, container image tag scan, domain TLS audit), Vulnerability Prioritization Matrix (CVSS vs. CISA KEV Exploited vs. Internet Exposed), CVE & Advisory Detail Drawer (OSV/NVD links, fixed version), SSL/TLS Grade Card (protocol versions, cipher strength, expiry countdown), Patch Remediation Task Assignment.
* **User Interactions:** Upload `cyclonedx.json` / `package-lock.json` / `requirements.txt` or enter verified image/domain target, filter vulnerabilities by `kev_listed=true` or `severity=Critical`, assign remediation task to engineering owner, compare audit drift between two scan runs.
* **Inputs:** `audit_type` (`sbom`, `dependencies`, `container_image`, `iac_code`, `tls_check`), uploaded manifest/SBOM file (≤ 20 MB), `asset_id`, `target_ref`.
* **Outputs:** `scan_jobs` execution report, normalized `vulnerabilities` list, patch priority score (`0–100`), compliance hygiene checklist.
* **Backend Operations:** Sandboxed worker stores uploaded artifact temporarily in isolated ephemeral volume (or encrypted object store), runs `trivy` / `bandit` / OSV API lookup / TLS socket inspection (`ssl` + `cryptography`), enriches CVEs with CISA KEV catalog cached in PostgreSQL/Redis, deduplicates against existing `vulnerabilities` by `(asset_id, cve_id, package_name)`.
* **Database Dependencies:** `scan_jobs`, `vulnerabilities`, `assets`, `remediation_tasks`, `audit_logs`.
* **API Dependencies:** `POST /api/v1/auditor/jobs`, `GET /api/v1/auditor/jobs/{job_id}`, `GET /api/v1/auditor/findings/cves`, `GET /api/v1/auditor/reports/dependencies`, `GET /api/v1/auditor/findings/misconfigurations`.
* **Validation Rules:** File extension + content MIME validation for JSON/YAML/lockfiles; max 20 MB artifact size; container image string sanitized via strict OCI reference regex (preventing shell command injection into `trivy` subprocess).
* **Error Handling:** Malformed SBOM returns `422` with parser diagnostic line; subprocess timeout (`> 300s`) marks job `timed_out` cleanly and cleans temp workspace.
* **Security Requirements:** Scanners executed via `subprocess.run([...], shell=False)` with non-root UID, read-only rootfs, network egress limited to vulnerability DB mirrors/authorised TLS target; zero arbitrary code execution on scanned repositories.
* **Acceptance Criteria:** Uploading vulnerable test `requirements.txt` / CycloneDX SBOM detects known CVEs via Trivy/OSV, tags KEV status accurately, and generates assignable `remediation_tasks`.

---

### 6.11 Central Intelligence Center (`M-11`)
* **Purpose:** Cross-module analytics and threat correlation workspace connecting telemetry across all 5 engines via asset relationships, threat intelligence enrichment, and grounded AI investigation briefs.
* **User Roles:** `security_lead`, `security_analyst`, `fraud_analyst`, `org_owner`, `auditor_readonly`.
* **Features:** Interactive Attack Surface & Entity Correlation Graph (Asset ↔ Domain ↔ Endpoint ↔ Account ↔ Alerts), Active Correlation Rules Matrix (`CORR-001`..`CORR-010`), Threat Intelligence IOC Lookup (IP, Domain, CVE, Hash), Cross-Module Risk Trend Comparison, AI-Assisted Investigation Brief generator (citation-backed summary of linked alerts + next steps).
* **User Interactions:** Select an asset or account to inspect cross-engine blast radius, run manual correlation sweep on a time window, inspect IOC enrichment metadata, trigger "Generate Grounded AI Brief" inside an investigation context.
* **Inputs:** `entity_ref` or `asset_id`, `correlation_window_hours` (`1–168`), `ioc_query` (`ip` | `domain` | `cve`).
* **Outputs:** Correlated alert clusters, confidence score (`0.0–1.0`), visual node-edge relationship payload, threat intel verdict, structured AI summary citing exact event/alert IDs.
* **Backend Operations:** Correlation engine executes sliding-window graph joins across `threat_alerts`, `exposed_assets`, `vulnerabilities`, `transactions_metadata`, and `assets`; AI summarizer formats verified structured context (strictly no raw PII) into deterministic template or configured LLM endpoint with strict citation verification.
* **Database Dependencies:** `security_events`, `threat_alerts`, `assets`, `exposed_assets`, `vulnerabilities`, `transactions_metadata`, `incidents`, `risk_scores`.
* **API Dependencies:** `POST /api/v1/intelligence/correlate`, `GET /api/v1/intelligence/threat-intel`, `GET /api/v1/intelligence/investigations/{incident_id}/summary`, `GET /api/v1/intelligence/risk-posture`.
* **Validation Rules:** Correlation lookback window capped at `168 hours` (7 days) per interactive request; IOC query strictly typed to prevent arbitrary regex injection.
* **Error Handling:** If LLM summarizer API times out or is unconfigured, seamlessly falls back to deterministic rule-template summary (`summary_source: "deterministic_engine"`) and informs analyst.
* **Security Requirements:** Prompt injection defense—untrusted event strings (e.g., User-Agent headers or URL paths) are delimited, length-bounded, and passed as escaped JSON data with system instructions forbidding instruction execution; **no correlation cluster is auto-labeled "Confirmed Breach"**.
* **Acceptance Criteria:** Cross-engine scenario (LeakWatch + BankShield + API Guardian within 24h) produces 1 unified investigation cluster with confidence score, asset links, and evidence citations without false breach claim.

---

### 6.12 Incident Response Center (`M-12`)
* **Purpose:** Full case management workflow for triaging, investigating, containing, documenting evidence, tracking remediation tasks, and resolving security incidents.
* **User Roles:** `security_lead` (full lifecycle + close/override), `security_analyst` & `fraud_analyst` (investigate, comment, attach evidence), `org_owner` (escalate/view), `auditor_readonly` (read-only audit).
* **Features:** Kanban/Table Incident Queue (`Open`, `Triaging`, `Investigating`, `Contained`, `Resolved`, `Closed`), Severity (`P1 Critical`..`P4 Low`) & SLA Countdown Badges, Unified Cross-Engine Chronological Timeline, Evidence Vault (immutable snapshots/attachments stored in S3 with SHA-256 hash), Linked Remediation Tasks checklist, Analyst Notes & Regulatory Escalation Readiness Flag (e.g., CERT-In 6h assessment timer indicator for internal triage teams).
* **User Interactions:** Claim/assign incident, transition status along valid state machine, attach evidence reference or exported log snippet, add timestamped investigation notes, create linked remediation tasks, close incident with mandatory disposition.
* **Inputs:** `title`, `severity`, `assignee_id`, `status_transition`, `evidence_payload_or_ref`, `closing_disposition`, `resolution_summary`.
* **Outputs:** Updated incident record, immutable timeline events, SHA-256 evidence checksums, notification triggers on assignment/escalation.
* **Backend Operations:** Enforces valid state transitions (`open → triaging → investigating → contained → resolved → closed`), computes SHA-256 checksum on uploaded/snapshotted evidence stored in S3 Object Lock bucket, writes every state change to `audit_logs` and fires escalation notifications.
* **Database Dependencies:** `incidents`, `incident_evidence`, `threat_alerts`, `remediation_tasks`, `users`, `audit_logs`, `notifications`.
* **API Dependencies:** `POST /api/v1/incidents`, `GET /api/v1/incidents`, `GET /api/v1/incidents/{incident_id}`, `PATCH /api/v1/incidents/{incident_id}/assign`, `PATCH /api/v1/incidents/{incident_id}/status`, `POST /api/v1/incidents/{incident_id}/evidence`, `POST /api/v1/incidents/{incident_id}/close`, `POST/PATCH /api/v1/remediation-tasks`.
* **Validation Rules:** Closing an incident requires non-empty `closing_disposition` enum (`true_positive_contained`, `false_positive`, `benign_activity`, `duplicate`) and `resolution_summary >= 20` chars; `auditor_readonly` blocked from all write transitions (`403`).
* **Error Handling:** Concurrent edit collision prevented via optimistic locking (`version` integer column returning `409 Conflict` if stale); invalid state transitions rejected with `400 Bad Request` detailing allowed next states.
* **Security Requirements:** Evidence attachments scanned/validated for allowed extensions (`json`, `txt`, `csv`, `png`, `pdf`, `log`) and never served inline from primary domain (served via signed S3 URLs with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`).
* **Acceptance Criteria:** State transitions follow state machine strictly; closing without disposition fails `422`; every evidence item stores verifiable SHA-256 digest and audit record.

---

### 6.13 Asset and Attack Surface Management (`M-13`)
* **Purpose:** Unified inventory and relationship graph of all organizational digital assets (domains, web/mobile apps, APIs, microservices, containers, repositories, and pseudonymous high-value service/test accounts).
* **User Roles:** `org_owner`, `org_admin`, `security_lead` (create/edit/delete), `security_analyst` (view/tag), `auditor_readonly` (read-only).
* **Features:** Hierarchical Asset Tree & Graph View, Criticality Classification (`Tier-1 Crown Jewel` to `Tier-4 Dev/Sandbox`), Exposure Classification (`Internet-Facing`, `Partner-Facing`, `Internal`), Asset Ownership Assignment (Engineering team/owner email), Automated Discovery Sync from API Guardian OpenAPI imports & LeakWatch verified domains, Unified Asset Risk Posture Card (open CVEs + API vulns + auth alerts).
* **User Interactions:** Register asset manually or import CSV/JSON inventory, link child endpoints/repos to parent application asset, update criticality tier, view unified risk timeline per asset.
* **Inputs:** `name`, `asset_type` (`domain`, `application`, `api_service`, `container_image`, `repository`, `identity_group`), `environment` (`production`, `staging`, `sandbox`), `criticality`, `exposure`, `owner_team`, `parent_asset_id`, `tags[]`.
* **Outputs:** Asset registry records, attack surface exposure metrics, topological parent-child mappings.
* **Backend Operations:** Validates parent-child DAG (no circular references), recalculates asset composite risk score whenever child vulnerabilities/alerts update, enforces dependency checks before archiving assets with active open incidents.
* **Database Dependencies:** `assets`, `domains`, `api_endpoints`, `vulnerabilities`, `exposed_assets`, `threat_alerts`, `risk_scores`.
* **API Dependencies:** `GET /api/v1/assets`, `POST /api/v1/assets`, `GET/PATCH/DELETE /api/v1/assets/{asset_id}`, `GET /api/v1/assets/attack-surface`.
* **Validation Rules:** Asset name unique within `(organization_id, asset_type, environment)`; cycle prevention check on `parent_asset_id`.
* **Error Handling:** Soft delete (`archived_at`) enforced when historical alerts/incidents reference the asset; circular parent assignment returns `422`.
* **Security Requirements:** Strictly tenant-scoped; asset tags sanitized against XSS; criticality changes logged to `audit_logs` because criticality multiplies incident priority scores.
* **Acceptance Criteria:** Attack Surface summary accurately counts verified internet-facing assets, critical assets with unpatched KEV CVEs, and unmonitored domains.

---

### 6.14 Reports and Compliance (`M-14`)
* **Purpose:** Automated generation, scheduling, export, and historical archiving of executive security summaries, technical vulnerability/exposure reports, and regulatory compliance evidence packs.
* **User Roles:** `org_owner`, `org_admin`, `security_lead`, `auditor_readonly` (generate & download), `security_analyst` & `fraud_analyst` (view/download module reports).
* **Features:** Report Templates: (1) Executive Security Posture Summary, (2) BankShield Auth Threat Summary, (3) LeakWatch Domain Exposure Report, (4) API Guardian OWASP Top 10 Assessment, (5) SecureBank Dependency/CVE & Patch Compliance Report, (6) Incident & Audit Log Readiness Pack (aligned to NIST CSF / OWASP ASVS / India CERT-In & DPDPA readiness checklists). Multi-format export (`PDF`, `JSON`, `CSV`), Scheduled weekly/monthly report delivery, Report History archive with checksum verification.
* **User Interactions:** Choose template, set date range & scope filters (`exclude_synthetic: true` default for compliance), trigger async generation, monitor status, download via pre-signed URL.
* **Inputs:** `report_type`, `format` (`pdf`, `json`, `csv`), `date_from`, `date_to`, `include_synthetic: bool`, `filter_asset_ids[]`.
* **Outputs:** Generated report artifact stored in encrypted S3, download pre-signed URL (`TTL 5 minutes`), metadata record stored in `scan_jobs` (`engine = 'reports'`).
* **Backend Operations:** Asynchronous worker queries tenant PostgreSQL tables using read-replica/snapshot read, renders structured HTML-to-PDF (WeasyPrint in isolated sandboxed container—no remote resource loading) or streaming CSV/JSON, computes SHA-256 hash, uploads to S3 KMS-encrypted bucket, logs export in `audit_logs`.
* **Database Dependencies:** `incidents`, `threat_alerts`, `vulnerabilities`, `exposed_assets`, `risk_scores`, `audit_logs`, `assets`, `scan_jobs`.
* **API Dependencies:** `POST /api/v1/reports`, `GET /api/v1/reports/{report_id}/export`, `GET /api/v1/reports/history`.
* **Validation Rules:** Max report date window `365 days`; `format` strictly `pdf | json | csv`; default `include_synthetic=false` with conspicuous watermark `"CONTAINS SYNTHETIC DEMO DATA"` if enabled.
* **Error Handling:** Large export timeouts mitigated by async worker generation + notification when ready; missing report object returns `404` or `410 Gone` if past retention.
* **Security Requirements:** CSV formula injection neutralization (prefixing cells starting with `=`, `+`, `-`, `@` with `'`); WeasyPrint local-file-access disabled; pre-signed URLs short-lived (5m) and export download event recorded in `audit_logs`.
* **Acceptance Criteria:** PDF, JSON, and CSV exports succeed asynchronously without blocking API threads; CSV export neutralizes `=CMD()` test strings; synthetic data watermark triggers whenever `is_synthetic` records are included.

---

### 6.15 User and Role Management (`M-15`)
* **Purpose:** Tenant-scoped Identity & Access Management enabling organization owners and admins to invite members, assign RBAC roles, inspect permission matrices, and enforce MFA/account deactivation.
* **User Roles:** `org_owner`, `org_admin` (full management, except only `org_owner` can grant/revoke `org_owner`), all other users (view own profile/role only).
* **Features:** Member Directory (name, email, role(s), MFA status, last active, status), Invite Member Modal (72-hour signed invitation token), Role & Permission Matrix Viewer (standard roles + optional custom role scoping in enterprise tier), Instant User Suspension / Session Revocation.
* **User Interactions:** Invite new analyst, change member role, revoke suspended user's active sessions, inspect permission breakdown per role.
* **Inputs:** `email`, `full_name`, `role_ids[]`, `status` (`active`, `suspended`).
* **Outputs:** Updated `user_roles`, sent invitation email, revoked `user_sessions`, immutable audit entry.
* **Backend Operations:** Validates privilege escalation guard (`org_admin` cannot assign `org_owner` or `platform_super_admin`), issues signed one-time invite token (hashed in DB), revokes Redis session cache & DB refresh tokens immediately on suspension.
* **Database Dependencies:** `users`, `roles`, `permissions`, `role_permissions`, `user_roles`, `user_sessions`, `audit_logs`, `notifications`.
* **API Dependencies:** `GET /api/v1/organizations/{org_id}/members`, `POST /api/v1/organizations/{org_id}/members`, `PATCH /api/v1/organizations/{org_id}/members/{user_id}`, `DELETE /api/v1/organizations/{org_id}/members/{user_id}`, `GET /api/v1/organizations/{org_id}/roles`.
* **Validation Rules:** At least 1 active `org_owner` must remain in every organization (preventing orphan lockouts); cannot self-escalate own role.
* **Error Handling:** Attempting to remove the last `org_owner` returns `409 Conflict` (`LAST_OWNER_PROTECTED`); duplicate email invite returns clear status message.
* **Security Requirements:** Zero privilege escalation across tenants or up to `platform_super_admin`; instant session invalidation via Redis revocation list (`revoked_jti` / user `token_version` bump) effective within `< 5s`.
* **Acceptance Criteria:** Suspended user's existing JWT/refresh flow fails on next API call; `org_admin` attempting to assign `org_owner` fails `403 Forbidden`.

---

### 6.16 Integration Management (`M-16`)
* **Purpose:** Centralized connector hub allowing organizations to configure, test, rotate secrets, and monitor health for external threat feeds, SIEM shippers, email/webhook alert sinks, and CI/CD security scanners.
* **User Roles:** `org_owner`, `org_admin`, `security_lead` (configure/test), `auditor_readonly` (view metadata status without secrets).
* **Features:** Integration Catalog (OSV, NVD, CISA KEV, AbuseIPDB, HIBP Domain API, Slack/MS Teams Webhooks, Splunk/OpenSearch SIEM export, AWS Security Hub, CI/CD Trivy/Bandit Webhook), Secret Masking (write-only credential fields), "Test Connection" probe button, Health Status & Error Count Dashboard, Rate-Limit / Sync Interval Settings.
* **User Interactions:** Select connector, paste API key/webhook URL, test connectivity, toggle enabled/disabled, rotate credentials, view last sync timestamp and error diagnostics.
* **Inputs:** `provider_type`, `display_name`, `config_json` (non-secret endpoints/settings), `credentials_json` (write-only secrets), `sync_interval_minutes`.
* **Outputs:** Encrypted connector record, sanitized health test response (`ok`, latency ms, or safe error), sync metrics.
* **Backend Operations:** Encrypts `credentials_json` via envelope encryption (AWS KMS Data Key + AES-256-GCM) before writing to `integrations.encrypted_credentials`; validates outbound webhook URLs against SSRF private IP blocklist before executing connection test.
* **Database Dependencies:** `integrations`, `audit_logs`.
* **API Dependencies:** `GET /api/v1/integrations`, `POST /api/v1/integrations`, `PATCH /api/v1/integrations/{integration_id}`, `POST /api/v1/integrations/{integration_id}/test`, `DELETE /api/v1/integrations/{integration_id}`.
* **Validation Rules:** Webhook URLs strictly `https://` resolving outside private/loopback/link-local ranges; sync interval ≥ 5 minutes for external polling feeds.
* **Error Handling:** Test probe timeout (`5s`) returns clean diagnostic state without leaking internal stack traces or decrypted secrets.
* **Security Requirements:** Secrets are **never returned** in `GET` responses (masked as `****abcd`); rotation logs who rotated when in `audit_logs`; webhook signing secret (`HMAC-SHA256`) enforced for outbound payloads.
* **Acceptance Criteria:** `GET /api/v1/integrations` never includes plaintext API keys; testing webhook targeting `http://127.0.0.1` is blocked `422`.

---

### 6.17 Notification Center (`M-17`)
* **Purpose:** Unified user inbox and rule configuration interface for managing security alert notifications, incident assignments, escalation reminders, and channel preferences.
* **User Roles:** All authenticated tenant users (manage own preferences & read own notifications); `org_owner` / `org_admin` / `security_lead` (configure tenant escalation policies).
* **Features:** Notification Inbox (unread badge, severity grouping, mark read/all read, direct deep-link to alert/incident), Channel Preferences Matrix (In-App Toast, WebSocket Sound/Badge, Email Digest vs. Immediate Email for P1/Critical), Tenant Alert Escalation Policy builder (e.g., unacknowledged P1 incident > 15m escalates to `security_lead` + `org_owner`).
* **User Interactions:** Open notification drawer from header bell, filter unread critical items, click notification to jump straight to incident/alert, toggle per-severity email channels.
* **Inputs:** `notification_id` (mark read), `preference_updates` (`channel`, `min_severity`, `digest_mode`, `quiet_hours`).
* **Outputs:** Notification list, updated preference profile, unread count badge synced via WebSocket.
* **Backend Operations:** Notification dispatcher evaluates preferences, deduplication window, and escalation timers (see Section 6.20), updating delivery status in `notifications`.
* **Database Dependencies:** `notifications`, `notification_preferences`, `users`, `incidents`, `threat_alerts`.
* **API Dependencies:** `GET /api/v1/notifications`, `PATCH /api/v1/notifications/{notification_id}/read`, `POST /api/v1/notifications/read-all`, `GET/PUT /api/v1/notifications/preferences`.
* **Validation Rules:** Minimum notification channel rule ensures Critical P1 escalation always retains at least 1 active org recipient channel.
* **Error Handling:** Email SMTP/SES bounce updates delivery state to `failed_permanent` and displays warning banner in Notification Center.
* **Security Requirements:** Email notification bodies **redact sensitive payloads** (include Incident ID, severity, title, and authenticated deep-link—never raw event details or confidential indicators).
* **Acceptance Criteria:** Unread badge updates in real time on WebSocket push; disabling email for Low alerts suppresses Low emails while retaining P1 Critical escalation.

---

### 6.18 Organisation Settings (`M-18`)
* **Purpose:** Tenant-level configuration console for security policies, retention durations, API ingestion keys, session timeouts, and compliance preferences.
* **User Roles:** `org_owner`, `org_admin` (edit), `auditor_readonly` (view-only).
* **Features:** General Organization Profile, Data Retention Policy Config (`security_events` hot/warm retention e.g. 90d/180d/365d, `audit_logs` min 180d/365d), Security Policy Controls (enforce MFA for all members, idle session timeout `15m–120m`, allowed IP CIDR allowlist for admin access), Scoped Ingestion API Keys manager (create, scope to engine, revoke), Synthetic Data Visibility Toggle.
* **User Interactions:** Update retention policy, enforce org-wide MFA, generate scoped ingestion key (`bankshield:ingest`, `fraudsense:ingest`, `auditor:scan`), revoke compromised key.
* **Inputs:** `org_profile`, `retention_days`, `mfa_required_all: bool`, `session_timeout_minutes`, `api_key_label`, `api_key_scopes[]`.
* **Outputs:** Updated `organizations.settings_json`, newly minted API key token (shown once), updated compliance policy summary.
* **Backend Operations:** Hashes API keys with SHA-256 + prefix (`cs_live_...`), stores hash only in `integrations` (`kind = 'ingestion_key'`), invalidates cached tenant policies in Redis (`org_policy:{org_id}`), logs all policy changes immutably.
* **Database Dependencies:** `organizations`, `integrations`, `audit_logs`.
* **API Dependencies:** `GET /api/v1/organizations/{org_id}`, `PATCH /api/v1/organizations/{org_id}`, `POST /api/v1/organizations/{org_id}/ingestion-keys`, `DELETE /api/v1/organizations/{org_id}/ingestion-keys/{key_id}`.
* **Validation Rules:** `audit_logs_retention_days >= 180` (default aligned with CERT-In guidance); `session_timeout_minutes` between `15` and `480`; valid CIDR notation for IP allowlist.
* **Error Handling:** Locking yourself out via IP allowlist prevented by validating current caller IP matches proposed allowlist before saving (or returning warning/confirmation guard).
* **Security Requirements:** Ingestion API keys strictly scoped per engine and organization; reducing audit retention below policy floor rejected with `422`.
* **Acceptance Criteria:** Revoking an ingestion API key immediately causes subsequent ingestion requests using that key to fail `401 Unauthorized` within `≤ 5s`.

---

### 6.19 Platform Administration (`M-19`)
* **Purpose:** Internal SaaS operator console for managing tenant provisioning, plan quotas, system health, worker queues, ML model versions, and global vulnerability feed synchronization—strictly isolated from reading customer security telemetry.
* **User Roles:** `platform_super_admin` ONLY (all tenant roles receive `403 Forbidden`).
* **Features:** Tenant Registry & Plan Quota Manager (active status, EPS rate limit, asset cap, suspend tenant), System Health & Queue Lag Telemetry (FastAPI pods, Redis queue depths, PostgreSQL partition status, OpenSearch cluster health), Global Threat Feed Sync Status (NVD, OSV, CISA KEV last refresh), ML Model Registry & Drift Monitor (`model_versions` promotions, PSI drift alerts, rollback trigger).
* **User Interactions:** Suspend abusive tenant, adjust tenant rate limit quota, inspect failed worker job counts, promote/rollback ML model version across canary vs. production.
* **Inputs:** `tenant_id`, `quota_overrides`, `tenant_status` (`active`, `suspended`, `sandbox`), `model_version_id`, `promotion_stage`.
* **Outputs:** Cross-tenant operational metrics (counts/latencies only—zero raw event rows), updated plan limits, promoted ML model metadata.
* **Backend Operations:** Queries system tables and Prometheus/metrics endpoints without bypassing RLS on tenant payload tables (`security_events`, `incidents`, `exposed_assets`, `transactions_metadata` remain inaccessible to platform admin UI by design).
* **Database Dependencies:** `organizations`, `model_versions`, `scan_jobs` (aggregate status metrics only), `audit_logs` (platform admin action log).
* **API Dependencies:** `GET /api/v1/admin/tenants`, `PATCH /api/v1/admin/tenants/{org_id}`, `GET /api/v1/admin/system-health`, `GET/POST /api/v1/admin/ml-models/{model_id}/promote`.
* **Validation Rules:** Strict separation of roles (`platform_super_admin` verified via hardware/TOTP MFA + internal VPN/allowlist policy); model promotion requires passing offline evaluation gate (`pr_auc >= threshold`).
* **Error Handling:** Attempting model rollback when previous artifact missing returns `409`; non-super-admin hits return immediate `403` and emit security audit alert.
* **Security Requirements:** **Zero-Payload Privacy Principle:** Platform admins see only aggregate telemetry (e.g., `event_count`, `queue_lag`, `storage_mb`), never tenant PII, transaction rows, leaked emails, or incident notes. Any emergency diagnostic access requires separate customer-approved, time-bound support token outside this console.
* **Acceptance Criteria:** Non-super-admin users receive `403`; super admin cannot query `security_events` rows via `/admin/*` endpoints; suspending a tenant halts ingestion within `≤ 10s`.

---

### 6.20 Notification System Specification

The Notification System ensures critical threats reach responders rapidly without drowning teams in duplicate alert noise.

#### Supported Delivery Channels
1. **In-App Notifications (`notifications` table):** Persistent inbox with unread state, read timestamps, and deep links to affected alerts/incidents.
2. **Real-Time WebSocket Alerts (`/ws/v1/live-events`):** Instant browser toast + live counter updates pushed via Redis Pub/Sub within `< 2s` of alert persistence.
3. **Email Notifications (AWS SES / SMTP / Postmark adapter):** Templated, payload-redacted HTML + plaintext notifications sent asynchronously by worker queues (Immediate for Critical/High or Escalations; Scheduled Digest for Medium/Low if configured).
4. **Outbound Webhook / ChatOps (via `M-16` Integrations):** Signed `HMAC-SHA256` JSON notifications to Slack, Microsoft Teams, or PagerDuty for Critical incidents.

#### Severity & Notification Priority Matrix

| Alert / Incident Severity | Composite Risk Score | Default Notification Priority | Immediate Channels | Escalation SLA (Unacknowledged) |
|---|---|---|---|---|
| **Critical (`P1`)** | `85 – 100` | `URGENT` | WebSocket Toast + In-App + Immediate Email + Configured Webhook/Pager | Escalate at `15 min` to `security_lead` & `org_owner` |
| **High (`P2`)** | `65 – 84` | `HIGH` | WebSocket Toast + In-App + Immediate Email (if opted-in) | Escalate at `60 min` to `security_lead` |
| **Medium (`P3`)** | `40 – 64` | `NORMAL` | In-App Inbox + WebSocket Stream + Hourly/Daily Digest Email | No auto-escalation (reviewed in triage queue) |
| **Low / Info (`P4`)** | `0 – 39` | `LOW` | In-App Inbox (optional) + Weekly Digest Summary | None |

#### Deduplication, Escalation & Delivery Reliability
* **Deduplication:** Notification Dispatcher computes a sliding deduplication key `notif_dedup:{org_id}:{user_id}:{alert_dedup_key}:{channel}` in Redis (`TTL = 15 min` for Critical/High, `60 min` for Medium). Repeated occurrences update the existing alert's `occurrence_count` rather than spamming 100 emails.
* **Delivery Retries & Dead-Letter Queue (DLQ):** Failed email/webhook dispatches retry with exponential backoff + jitter (`30s → 2m → 10m → 30m`, max `4` attempts). Exhausted failures record `delivery_status = 'failed_dlq'` and alert Org Admin in-app.
* **Alert Escalation Worker:** A periodic cron/beat sweep (`every 60s`) scans `incidents` where `severity IN ('critical', 'high')` and `acknowledged_at IS NULL` past SLA threshold, creating an escalation notification to secondary on-call/owner targets and recording the escalation in the incident timeline.
* **Notification Preferences & History:** Users configure channel overrides, digest cadence, and quiet hours (never suppressing `URGENT/P1` incident escalations if configured as org safety floor). Full delivery history (`sent_at`, `channel`, `status`, `error_code`) is retained in `notifications` for auditability.

---

## 7. System Architecture

### 7.1 Architectural Strategy: Pragmatic Modular Monolith + Independent Workers
CYBERSHIELD AI rejects premature microservices fragmentation in favor of a **strictly boundary-enforced Modular Monolith (FastAPI)** paired with **independent asynchronous Worker Pools**.

#### Why Modular Monolith + Independent Workers?
1. **Shared Transactional Integrity:** Cross-engine correlation, asset graphs, RBAC checks, and incident timelines frequently join data across engines (`assets`, `threat_alerts`, `incidents`). Keeping domain modules inside one cohesive PostgreSQL cluster with explicit Python module interfaces eliminates distributed 2-phase commit complexity and cross-service network latency.
2. **Independent Compute Isolation Where Needed:** Heavy CPU/IO tasks—active API Guardian HTTP checks, Trivy/Bandit subprocess container audits, ML batch scoring, PDF rendering, and LeakWatch polling—run in separate worker processes/containers so user-facing REST/WebSocket P95 latency stays `< 300ms`.
3. **Clean Future Extraction Path:** Each engine resides under `backend/app/modules/<engine>/` with explicit `service.py` interfaces and communicates across engines via an abstracted `EventBus` interface (`RedisStreamsBus` in Phase 1–7, swappable to `KafkaEventBus` when sustained telemetry exceeds ~5,000 events/sec).

---

### 7.2 Component Layer Breakdown

#### 1. Frontend Architecture (SPA)
* **Stack:** React 18+, TypeScript (strict mode), Tailwind CSS, Vite build toolchain.
* **State & Server Cache:** **TanStack Query (React Query v5)** manages server data fetching, caching, background revalidation, and optimistic UI updates; **Zustand** holds minimal client-only state (sidebar collapse state, active tenant context, live-stream pause toggle, active theme/accessibility settings).
* **Visualization:** **Recharts** (standard time-series, area, bar, radial risk gauges) paired with **Apache ECharts** or **React Flow** (for Central Intelligence Center attack-surface/correlation entity graph).
* **Real-Time Transport:** Native browser `WebSocket` wrapped in a singleton connection manager with JWT ticket handshake (never exposing long-lived JWT in URL query strings—uses short-lived single-use WS ticket endpoint or subprotocol header), heartbeat ping/pong, exponential backoff reconnect, and missed-window REST backfill.

#### 2. Backend Architecture (FastAPI Modular Monolith)
* **Runtime & Framework:** Python 3.12+, FastAPI (ASGI via Uvicorn/Gunicorn), Pydantic v2 for strict boundary validation, SQLAlchemy 2.0 (async `asyncpg` driver), Alembic for schema migrations.
* **Module Structure:** Strict separation into `router.py` (HTTP/WS edge), `schemas.py` (Pydantic DTOs), `service.py` (business logic & rules), `repository.py` (SQLAlchemy tenant-aware DB queries), and `models.py`. Cross-module calls occur through `service.py` contracts or domain events—never direct cross-module SQL table imports.
* **Middleware Pipeline:** Security Headers → Request Correlation ID (`X-Correlation-ID`) → Rate Limiter (Redis sliding window) → JWT/API-Key Auth Resolver → Tenant Context Binder (sets PostgreSQL `SET LOCAL app.current_organization_id` per DB transaction) → Structured Access Logger.

#### 3. Event Ingestion & Processing Architecture
* **Gateway:** `/api/v1/bankshield/events` and `/api/v1/fraudsense/transactions` perform fast syntactic validation + PII/credential rejection and enqueue raw payloads onto **Redis Streams** (`stream:events:ingest`), returning `202 Accepted` within `< 80ms`.
* **Normalization Pipeline:** Ingestion workers consume events via consumer groups (`cg:normalizers`), validate asset/org mapping, enrich GeoIP/ASN/Threat Intel from local/Redis caches, map fields into the canonical **OCSF-aligned `SecurityEvent` schema**, batch-insert into partitioned PostgreSQL `security_events` (and index into OpenSearch asynchronously), and publish normalized events to engine evaluators (`stream:events:normalized`).
* **Scale Migration Path (Kafka):** When sustained tenant volume exceeds Redis Streams single-cluster throughput (~5,000 EPS or multi-region replication requirements), the `EventBus` interface swaps to **Apache Kafka** partitioned by `organization_id` without altering FastAPI module handlers.

#### 4. Database & Storage Architecture
* **Primary Store — PostgreSQL 16:** Stores transactional tenant data, RBAC, asset graphs, partitioned `security_events` (monthly range partitions), `threat_alerts`, `vulnerabilities`, `exposed_assets`, `transactions_metadata`, `incidents`, `audit_logs`, and ML metadata. Enforces **Row-Level Security (`FORCE ROW LEVEL SECURITY`)** on every tenant-scoped table.
* **Cache, Rate Limits & Queues — Redis 7:** Stores short-lived threat intel lookups, session revocation lists (`jti` blocklist), sliding-window API rate limits, notification deduplication keys, WebSocket Pub/Sub fan-out, and worker task queues (ARQ / Celery).
* **Search & Hot Telemetry Analytics — OpenSearch (Justified Role):** PostgreSQL handles structured relational queries and 30–90 day partitioned operational lookups cleanly, but high-volume full-text payload searches across millions of historical `security_events` (regex IP/User-Agent hunting, arbitrary JSON attribute aggregations) degrade OLTP transactional performance. OpenSearch indexes normalized events asynchronously with Index State Management (ISM) hot-warm-delete lifecycle, while PostgreSQL remains the authoritative system of record for alerts, incidents, and audit logs. *(Optional toggle in local dev/minimal Starter deployments; recommended in Professional/Enterprise profiles.)*
* **Immutable Artifact & Report Store — S3-Compatible Object Storage (MinIO dev / AWS S3 prod):** Stores generated PDF/CSV/JSON compliance reports, uploaded SBOMs/OpenAPI specs, and immutable `incident_evidence` blobs encrypted via KMS with S3 Object Lock (`GOVERNANCE`/`COMPLIANCE` mode for evidence retention).

#### 5. AI/ML Architecture Overview
* **Training & Registry:** Offline Python/Scikit-learn pipelines trained on synthetic/anonymised data generate serialized artifacts (`.joblib` / `.onnx`), logged in `model_versions` with metrics (`PR-AUC`, `ROC-AUC`, `FPR`) and stored in S3.
* **Inference:** Dedicated ML scoring workers load pinned model versions in memory, extract rolling behavioral features from Redis/PostgreSQL feature views, compute anomaly scores + SHAP feature contributions, and combine with deterministic rule engines into explainable `0–100` risk scores.
* **LLM-Assisted Summarization:** Optional pluggable LLM adapter generates grounded investigation briefs strictly from sanitized, citation-indexed incident JSON (`incident_id`, `alert_ids`, `timeline`), backed by deterministic template generation if external LLM access is disabled for strict air-gap/data-residency profiles.

### 7.3 Component Responsibility & Selection Rationale Matrix

| Component | Technology | Primary Responsibility | Communication Method | Selection Rationale |
|---|---|---|---|---|
| **Web Client** | React 18 + TS + Tailwind | Enterprise SOC dashboard & analyst workflows | HTTPS REST + WSS | Strong static typing, mature ecosystem, rapid dark-navy design token enforcement |
| **API Gateway / Edge** | AWS ALB + WAF (Nginx in dev) | TLS termination, DDoS/OWASP filtering, routing | HTTPS / WSS → HTTP | Offloads TLS/L7 filtering before reaching Python app workers |
| **Application Server** | FastAPI (Python 3.12) | Auth, RBAC, REST APIs, WS broker, Ingestion API | Async ASGI, `asyncpg`, Redis | Native async performance, auto OpenAPI docs, shared Python ecosystem with ML & security tools |
| **Async Workers** | Celery / ARQ Workers | Normalization, ML scoring, Scans, Audits, Reports, Email | Redis Queues / Streams | Isolates long-running scans & ML CPU bursts from low-latency REST endpoints |
| **Primary RDBMS** | PostgreSQL 16 | Authoritative transactional, relational & RLS storage | TCP (`asyncpg` + TLS) | Native Row-Level Security, JSONB GIN indexing, range partitioning, ACID reliability |
| **In-Memory Store** | Redis 7 | Queues, cache, rate limiting, Pub/Sub WS fan-out | RESP3 / TLS | Sub-millisecond reads for sliding-window rate limits & threat-intel hot cache |
| **Telemetry Search** | OpenSearch 2.x | High-volume security event search & aggregations | HTTPS REST (Bulk API) | Prevents heavy full-text/JSON log hunting from impacting PostgreSQL OLTP latency |
| **Object Storage** | AWS S3 / MinIO | Reports, SBOMs, ML artifacts, immutable evidence | HTTPS S3 API | Durable, KMS-encrypted, Object-Lock capable, pre-signed URL offload |
| **Security Scanners** | Trivy, Bandit, OSV | CVE/container/IaC/Python static & vuln auditing | Isolated Subprocess / Worker | Battle-tested open-source tools avoiding fragile custom CVE parsers |

---

## 8. Mermaid Architecture Diagrams

### 8.1 High-Level System Architecture
```mermaid
flowchart TB
    Users["Enterprise Users & Analysts (Browser SPA)"]
    Tenants["Tenant Apps, IdPs & CI/CD Pipelines (Webhooks / SDK / CLI)"]
    Edge["ALB + WAF + TLS 1.3 Termination"]

    subgraph AppPlane["CYBERSHIELD AI Application Plane"]
        Frontend["React + TypeScript SPA (Tailwind + Recharts + WS Client)"]
        API["FastAPI Modular Monolith (REST APIs + Auth/RBAC + WebSocket Manager)"]
        Hub["Central Security Intelligence Hub (Correlator + Deduplicator + Risk Engine)"]
    end

    subgraph WorkerPlane["Asynchronous Processing & Scanning Plane"]
        NormWorker["Event Normalization & Enrichment Workers"]
        MLWorker["FraudSense & BankShield ML Scoring Workers"]
        ScanWorker["Sandboxed Scan Workers (API Guardian + Trivy + Bandit)"]
        NotifWorker["Notification, Report PDF & Escalation Workers"]
    end

    subgraph DataPlane["Persistence, Caching & Search Plane"]
        PG["PostgreSQL 16 Primary (RLS + Partitioned Events)"]
        Redis["Redis 7 (Queues, Streams, Rate Limits, Pub/Sub)"]
        S3["S3 Object Storage (Evidence Vault, Reports, ML Artifacts)"]
        OS["OpenSearch (Searchable Telemetry & Historical Logs)"]
    end

    ExtFeeds["External Intelligence & Providers (OSV, NVD, CISA KEV, AbuseIPDB, HIBP, SES)"]

    Users --> Edge
    Tenants --> Edge
    Edge --> Frontend
    Edge --> API
    Frontend <--> API
    API --> Hub
    API --> PG
    API --> Redis
    Redis --> NormWorker
    Redis --> MLWorker
    Redis --> ScanWorker
    Redis --> NotifWorker
    NormWorker --> PG
    NormWorker --> OS
    NormWorker --> Hub
    MLWorker --> PG
    MLWorker --> S3
    ScanWorker --> PG
    ScanWorker --> S3
    NotifWorker --> PG
    NotifWorker --> S3
    ScanWorker --> ExtFeeds
    NormWorker --> ExtFeeds
    NotifWorker --> ExtFeeds
```

### 8.2 Detailed Component Architecture
```mermaid
flowchart LR
    subgraph Edge["API & Ingestion Edge"]
        AuthMW["Auth & JWT/API-Key Middleware"]
        RateMW["Redis Sliding-Window Rate Limiter"]
        TenantMW["PostgreSQL RLS Context Middleware"]
    end

    subgraph Monolith["FastAPI Modular Monolith"]
        ModAuth["Auth & Organizations Module"]
        ModBS["BankShield Service"]
        ModLW["LeakWatch Service"]
        ModAG["API Guardian Service"]
        ModFS["FraudSense Service"]
        ModSBA["SecureBank Auditor Service"]
        ModHub["Central Intelligence Hub"]
        ModInc["Incident & Remediation Service"]
        ModRpt["Reporting & Notifications"]
    end

    subgraph Queues["Redis Streams & Task Queues"]
        QIngest["stream:events:ingest"]
        QNorm["stream:events:normalized"]
        QScan["queue:security_scans"]
        QML["queue:ml_inference"]
        QAlert["queue:notifications_reports"]
    end

    AuthMW --> RateMW --> TenantMW
    TenantMW --> ModAuth
    TenantMW --> ModBS
    TenantMW --> ModLW
    TenantMW --> ModAG
    TenantMW --> ModFS
    TenantMW --> ModSBA
    TenantMW --> ModHub
    TenantMW --> ModInc
    TenantMW --> ModRpt

    ModBS --> QIngest
    ModFS --> QIngest
    ModAG --> QScan
    ModLW --> QScan
    ModSBA --> QScan
    QIngest --> QNorm
    QNorm --> QML
    ModHub --> QAlert
    ModInc --> QAlert
```

### 8.3 Frontend Component & State Architecture
```mermaid
flowchart TB
    Router["React Router (Auth Guards & Role Route Policies)"]
    Shell["AppShell (Collapsible Sidebar + Header + Org Switcher + Cmd+K Search)"]
    WS["WebSocket Manager (Ticket Auth + Auto-Reconnect + Backfill)"]

    subgraph StateLayer["Client & Server State"]
        TQ["TanStack Query v5 (Server Cache, Polling, Optimistic Mutations)"]
        Zustand["Zustand Store (UI Prefs, Stream Buffer Pause, Active Filters)"]
    end

    subgraph FeatureModules["Feature UI Modules (M-01 to M-19)"]
        ViewsDash["Overview & Live Monitor (M-04, M-05)"]
        ViewsEngines["5 Engine Workspaces (M-06 to M-10)"]
        ViewsIntel["Intelligence Hub & Incidents (M-11, M-12)"]
        ViewsGov["ASM, Reports, RBAC, Integrations, Settings, Admin (M-13 to M-19)"]
    end

    subgraph SharedUI["Reusable Design System"]
        Cards["KPI Stat Cards & Risk Gauges"]
        Tables["Virtualized Data Tables & Filter Bars"]
        Charts["Recharts & Entity Graph Views"]
        Drawers["Incident Timeline, JSON Inspector & Alert Drawer"]
    end

    Router --> Shell
    Shell --> ViewsDash
    Shell --> ViewsEngines
    Shell --> ViewsIntel
    Shell --> ViewsGov
    WS --> Zustand
    WS --> TQ
    FeatureModules --> TQ
    FeatureModules --> Zustand
    FeatureModules --> SharedUI
```

### 8.4 Backend Modular Monolith & Worker Architecture
```mermaid
flowchart TB
    ASGI["FastAPI ASGI App (Lifespan + OpenTelemetry + Exception Handler)"]

    subgraph DomainLayer["Domain Modules (Strict Package Boundaries)"]
        Router["router.py (HTTP/WS Validation & Authz Deps)"]
        Service["service.py (Domain Rules, Risk Aggregation, Correlation)"]
        Repo["repository.py (SQLAlchemy Async + RLS Session)"]
        Schemas["schemas.py (Pydantic v2 Input/Output Contracts)"]
    end

    subgraph SharedCore["Shared Kernel (app/core & app/db)"]
        Security["Argon2id, JWT, KMS Envelope, SSRF Guard"]
        EventBus["EventBus Interface (Redis Streams / Kafka Adapter)"]
        DBSession["AsyncSession Factory + RLS SET LOCAL Hook"]
    end

    subgraph WorkerProcesses["Independent Worker Containers"]
        WIngest["worker-ingest (Normalization & GeoIP/Threat Enrich)"]
        WML["worker-ml (Isolation Forest, XGBoost, SHAP)"]
        WScan["worker-scanner (API Guardian, Trivy, Bandit, TLS)"]
        WHub["worker-correlator (Sliding Window Rules + Escalation)"]
    end

    ASGI --> Router --> Service --> Repo --> DBSession
    Router --> Schemas
    Service --> Security
    Service --> EventBus
    EventBus --> WIngest
    EventBus --> WML
    EventBus --> WScan
    EventBus --> WHub
```

### 8.5 Event Ingestion & Normalization Pipeline
```mermaid
flowchart LR
    Source["Tenant Telemetry / Synthetic Stream"]
    Endpoint["FastAPI Ingestion Endpoint (202 Accepted <= 80ms)"]
    Sanitizer["Boundary Privacy Filter (Reject Raw Passwords / PANs)"]
    Stream["Redis Stream (or Kafka Topic in Scale Tier)"]
    Normalizer["Normalizer Worker (Map to Canonical OCSF Schema)"]
    Enricher["Enrichment Step (GeoIP, ASN, Asset ID Lookup, Threat Intel Cache)"]
    Rules["Deterministic Rule Evaluator"]
    MLScorer["ML Inference Worker (Isolation Forest / GBDT)"]
    Persist["Batch Write: PostgreSQL security_events + OpenSearch Bulk"]
    Alerts["Alert Deduplicator & Threat Alert Emitter"]
    DLQ["Dead-Letter Queue (Malformed / Retry Exhausted)"]

    Source --> Endpoint --> Sanitizer
    Sanitizer -->|Valid| Stream
    Sanitizer -->|Prohibited PII| DLQ
    Stream --> Normalizer --> Enricher
    Enricher -->|Success| Persist
    Enricher -->|Schema/Fatal Error| DLQ
    Enricher --> Rules
    Enricher --> MLScorer
    Rules --> Alerts
    MLScorer --> Alerts
```

### 8.6 AI/ML Architecture
```mermaid
flowchart LR
    subgraph OfflinePipeline["Offline Training & Evaluation Pipeline"]
        SynthGen["Synthetic Data Generator (Auth & Financial Patterns)"]
        Prep["Feature Engineering & Robust Scaling"]
        Train["Model Training (Isolation Forest + GBDT / XGBoost)"]
        Eval["Validation Suite (PR-AUC, F1, FPR, Threshold Tuning)"]
        Registry["Model Registry (PostgreSQL model_versions + S3 Artifact)"]
    end

    subgraph OnlinePipeline["Real-Time Scoring & Feedback Pipeline"]
        FeatStore["Rolling Window Feature Extractor (1h / 24h / 30d)"]
        Inference["Inference Worker (Pinned Production Model)"]
        Explain["SHAP / Feature Contribution Extractor"]
        Hybrid["Hybrid Risk Engine (Rule Score + ML Score + Asset Criticality)"]
        PredDB["model_predictions & risk_scores"]
        Analyst["Human Analyst Review & Disposition"]
        Drift["Drift Monitor (PSI / KS-Test & Retraining Trigger)"]
    end

    SynthGen --> Prep --> Train --> Eval --> Registry
    Registry -->|Load Active Version| Inference
    FeatStore --> Inference --> Explain --> Hybrid --> PredDB
    PredDB --> Analyst
    Analyst -->|Labels: True Anomaly / False Positive| Drift
    PredDB --> Drift
    Drift -->|PSI > 0.25 or Precision Drop| Train
```

### 8.7 Database & Storage Topology
```mermaid
flowchart TB
    App["FastAPI & Workers (Tenant Context: org_id)"]
    PgBouncer["PgBouncer Connection Pool (Transaction Pooling)"]

    subgraph PostgreSQLCluster["PostgreSQL 16 Multi-AZ"]
        Primary["Primary RDBMS (RLS Enforced on All Tenant Tables)"]
        Replica["Read Replica (Heavy Dashboard Aggregations & Reports)"]
        Partitions["Monthly Partitions (security_events_YYYY_MM)"]
        WAL["Continuous WAL Archive -> S3 (PITR RPO <= 15m)"]
    end

    subgraph AuxiliaryStores["Cache, Search & Object Stores"]
        RedisCluster["Redis 7 Cluster (Cache, Queues, Rate Limits, Pub/Sub)"]
        OpenSearch["OpenSearch Cluster (Hot 30d / Warm 180d Telemetry Index)"]
        S3Vault["S3 KMS Encrypted Bucket (Object Lock Evidence & Reports)"]
    end

    App --> PgBouncer --> Primary
    App --> Replica
    Primary --- Partitions
    Primary --> WAL
    App --> RedisCluster
    App --> OpenSearch
    App --> S3Vault
```

### 8.8 AWS-Compatible Production Deployment Architecture
```mermaid
flowchart TB
    Internet["Public Internet & Tenant Systems"]
    DNS["Route53 DNS + CloudFront CDN (Static SPA + S3 Origin)"]
    WAF["AWS WAF + Application Load Balancer (TLS 1.3)"]

    subgraph VPC["AWS VPC (ap-south-1 Recommended for India Residency)"]
        subgraph PublicSubnets["Public Subnets (Multi-AZ)"]
            NAT["NAT Gateways & ALB Endpoints"]
        end
        subgraph PrivateAppSubnets["Private App Subnets (Multi-AZ)"]
            ECS_API["ECS Fargate: FastAPI API & WS Tasks (Auto-Scaling)"]
            ECS_Worker["ECS Fargate: Ingest, ML & Notification Workers"]
            ECS_Scan["Isolated Sandboxed Scan Subnet (Egress Proxy + SSRF Firewall)"]
        end
        subgraph IsolatedDataSubnets["Isolated Data Subnets (Multi-AZ)"]
            RDS["Amazon RDS PostgreSQL 16 Multi-AZ"]
            ElastiCache["Amazon ElastiCache Redis 7"]
            OSDomain["Amazon OpenSearch Service"]
        end
    end

    Secrets["AWS Secrets Manager & KMS"]
    Obs["CloudWatch + OpenTelemetry + Prometheus/Grafana"]
    S3Prod["Amazon S3 (Evidence Object Lock + Reports + ML Models)"]

    Internet --> DNS --> WAF --> ECS_API
    ECS_API --> RDS
    ECS_API --> ElastiCache
    ECS_Worker --> RDS
    ECS_Worker --> ElastiCache
    ECS_Worker --> OSDomain
    ECS_Worker --> S3Prod
    ECS_Scan --> NAT
    ECS_API --> Secrets
    ECS_Worker --> Secrets
    ECS_API --> Obs
    ECS_Worker --> Obs
```

### 8.9 Security Architecture (Defense-in-Depth)
```mermaid
flowchart TB
    Layer1["Layer 1 Perimeter: WAF, DDoS Rate Limits, TLS 1.3, HSTS, CSP"]
    Layer2["Layer 2 Identity: Argon2id, Short-Lived RS256 JWT, TOTP MFA, Refresh Rotation"]
    Layer3["Layer 3 Authorization: Fine-Grained RBAC + API Key Scoping + Domain Ownership Gate"]
    Layer4["Layer 4 Tenant Isolation: SET LOCAL app.current_organization_id + PostgreSQL FORCE RLS"]
    Layer5["Layer 5 App & Egress Safety: Pydantic Input Scrub, SSRF IP Blocklist, Shell=False Sandboxes"]
    Layer6["Layer 6 Data & Crypto: KMS Envelope Encryption, Zero Plaintext Passwords/PANs, S3 Object Lock"]
    Layer7["Layer 7 Audit & Detection: Hash-Chained Append-Only audit_logs + Self-Monitoring Alerts"]

    Layer1 --> Layer2 --> Layer3 --> Layer4 --> Layer5 --> Layer6 --> Layer7
```

### 8.10 Cross-Engine Module Interaction Diagram
```mermaid
flowchart LR
    E1["BankShield (Auth & Session Telemetry)"]
    E2["LeakWatch (Verified Domain Breach Indicators)"]
    E3["API Guardian (Authorised API Weaknesses)"]
    E4["FraudSense AI (Transaction Anomaly Scoring)"]
    E5["SecureBank Auditor (CVEs, Containers, TLS)"]

    ASM["Asset & Attack Surface Registry (Shared Entity Graph)"]
    Hub["Central Intelligence Hub (Correlation, Deduplication, AI Brief)"]
    Inc["Incident Response Center & Remediation Tasks"]
    Notif["Notification & Escalation Engine"]
    Rpt["Compliance & Executive Reporting"]

    E1 --> Hub
    E2 --> Hub
    E3 --> Hub
    E4 --> Hub
    E5 --> Hub

    ASM <--> E1
    ASM <--> E2
    ASM <--> E3
    ASM <--> E4
    ASM <--> E5
    ASM <--> Hub

    Hub --> Inc
    Hub --> Notif
    Inc --> Notif
    Inc --> Rpt
    E3 --> Rpt
    E5 --> Rpt
```

### 8.11 Incident Lifecycle State Machine
```mermaid
stateDiagram-v2
    [*] --> Open: Alert Escalation or Manual Creation
    Open --> Triaging: Analyst Claims / Assigned
    Triaging --> Investigating: Initial Validation Confirmed
    Triaging --> Closed: Duplicate or Benign Noise (Disposition Required)
    Investigating --> Contained: Containment Tasks Executed
    Investigating --> Closed: Verified False Positive (Disposition Required)
    Contained --> Resolved: Root Cause Remediated & Verified
    Resolved --> Closed: Post-Incident Review & Audit Sign-off
    Closed --> Investigating: Reopened on New Correlated Evidence
```

---

## 9. Data Flow Diagrams (DFD)

### 9.1 DFD Level 0 — Context Diagram
```mermaid
flowchart LR
    ExtAuth["Tenant Apps & IdPs"]
    ExtPay["Authorised / Synthetic Financial Feeds"]
    ExtCode["CI/CD & SBOM / Container Sources"]
    ExtIntel["External Intel Feeds (OSV, NVD, KEV, AbuseIPDB, HIBP)"]
    Analysts["Security, Fraud & Compliance Teams"]

    Core(("CYBERSHIELD AI Platform"))

    ExtAuth -->|Auth & Session Metadata| Core
    ExtPay -->|Pseudonymized Tx Metadata| Core
    ExtCode -->|SBOMs, OpenAPI Specs, Image Refs| Core
    ExtIntel -->|CVE, IOC & Breach Metadata| Core
    Core -->|Real-Time Alerts, Incidents & Compliance Reports| Analysts
    Analysts -->|Triage Decisions, Scan Approvals, Configs| Core
```

### 9.2 DFD Level 1 — Core Telemetry, Engine Evaluation & Storage Flow
```mermaid
flowchart TB
    Source["1.0 External Sources & Analyst Inputs"]
    Ingest["2.0 Ingestion & Sanitization Gateway"]
    Norm["3.0 Normalization & Enrichment Pipeline"]
    Engines["4.0 Five Core Detection Engines"]
    Hub["5.0 Central Correlation & Risk Scoring"]
    CaseMgmt["6.0 Incident & Notification Dispatcher"]

    DS_Events[("D1: security_events & OpenSearch")]
    DS_Assets[("D2: assets, domains & api_endpoints")]
    DS_Findings[("D3: threat_alerts, vulns, exposed_assets")]
    DS_Incidents[("D4: incidents, evidence & audit_logs")]

    Source --> Ingest
    Ingest -->|Validated Metadata| Norm
    Norm -->|Normalized OCSF Event| DS_Events
    Norm <-->|Lookup Asset & Domain Mapping| DS_Assets
    Norm --> Engines
    Engines -->|Alerts, Scores, Vulns, Exposures| DS_Findings
    DS_Findings --> Hub
    Hub <-->|Asset Criticality & Cross-Links| DS_Assets
    Hub -->|Prioritized Incidents & Alerts| CaseMgmt
    CaseMgmt --> DS_Incidents
```

### 9.3 DFD Level 2 — Cross-Module Correlation & Privacy Trust Boundaries
```mermaid
flowchart LR
    subgraph TB1["Trust Boundary 1: Tenant Edge"]
        Raw["Raw Auth / Tx Payload"]
        PIIFilter["Privacy Guard (Drop Passwords/PANs, Validate Token)"]
    end

    subgraph TB2["Trust Boundary 2: Internal Pipeline"]
        Canon["Canonical Event + Pseudonymous actor_ref"]
        BSAlert["BankShield Alert (High Auth Risk)"]
        LWInd["LeakWatch Exposure Indicator (Metadata Only)"]
        AGVuln["API Guardian Vulnerability (OWASP API1)"]
    end

    subgraph TB3["Trust Boundary 3: Intelligence & Human Review"]
        Correlator["Sliding-Window Correlator (24h Match on Asset/Actor)"]
        AIBrief["AI Summarizer (Sanitized Evidence IDs Only)"]
        Human["Analyst Triage UI (Never Auto-Marked Confirmed Breach)"]
    end

    Raw --> PIIFilter --> Canon
    Canon --> BSAlert
    LWInd --> Correlator
    BSAlert --> Correlator
    AGVuln --> Correlator
    Correlator --> AIBrief --> Human
```

---

## 10. Database Schema & Data Architecture

### 10.1 Design Principles & Data Classification
* **Database Engine:** PostgreSQL 16 (`UUID` primary keys via `gen_random_uuid()`, UTC `TIMESTAMPTZ` everywhere, `JSONB` strictly for flexible semi-structured attributes indexed with GIN).
* **Multi-Tenant Isolation:** Every tenant-owned table includes `organization_id UUID NOT NULL REFERENCES organizations(id)` and activates `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY`. Every database transaction executes `SET LOCAL app.current_organization_id = '<org_uuid>';` via FastAPI/worker session middleware.
* **Data Minimization:** Zero raw leaked passwords, zero card PANs/CVVs, and pseudonymous `actor_ref` / `account_pseudonym` identifiers for end-customer identities.
* **Data Classification Levels:**
  * `Internal` — System configuration, catalog metadata, model registries.
  * `Confidential` — Tenant assets, vulnerabilities, alerts, incident records, risk scores.
  * `Restricted-Auth` — User credential hashes, TOTP secrets (KMS-encrypted), hashed session/API tokens.
  * `Confidential-Pseudonymous` — Sanitized auth/transaction metadata stripped of direct PII.

---

### 10.2 Comprehensive Table Specifications (All 26 Tables)

#### 1. `organizations`
* **Purpose:** Tenant master record holding subscription plan, retention settings, and security policies.
* **Columns:** `id UUID PK`, `name VARCHAR(150) NOT NULL`, `slug VARCHAR(64) NOT NULL`, `industry_type VARCHAR(32) NOT NULL`, `plan_tier VARCHAR(32) NOT NULL DEFAULT 'sandbox'`, `status VARCHAR(24) NOT NULL DEFAULT 'active'`, `default_timezone VARCHAR(64) NOT NULL DEFAULT 'Asia/Kolkata'`, `event_retention_days INTEGER NOT NULL DEFAULT 180`, `audit_retention_days INTEGER NOT NULL DEFAULT 365`, `settings_json JSONB NOT NULL DEFAULT '{}'`, `created_at TIMESTAMPTZ NOT NULL`, `updated_at TIMESTAMPTZ NOT NULL`.
* **Keys & Constraints:** PK `(id)`; UQ `(slug)`; CHECK `audit_retention_days >= 180`.
* **Indexes:** Unique B-tree on `slug`; B-tree on `(status, plan_tier)`.
* **Relationships:** Parent `1:N` to all tenant tables.
* **Tenant Isolation:** Root tenant table (`id = current_setting('app.current_organization_id')::uuid` for tenant roles; metadata readable by `platform_super_admin`).
* **Retention:** Active lifetime + 90-day soft-delete grace period prior to cryptographic erasure.
* **Classification:** `Confidential`.

#### 2. `users`
* **Purpose:** Platform human user accounts across organizations (plus platform admins).
* **Columns:** `id UUID PK`, `primary_organization_id UUID NULL FK -> organizations(id)`, `email CITEXT NOT NULL`, `full_name VARCHAR(150) NOT NULL`, `password_hash TEXT NOT NULL`, `mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE`, `mfa_secret_encrypted BYTEA NULL`, `mfa_backup_codes_hashes JSONB NULL`, `status VARCHAR(24) NOT NULL DEFAULT 'pending_verification'`, `is_platform_admin BOOLEAN NOT NULL DEFAULT FALSE`, `token_version INTEGER NOT NULL DEFAULT 1`, `failed_login_count INTEGER NOT NULL DEFAULT 0`, `locked_until TIMESTAMPTZ NULL`, `last_login_at TIMESTAMPTZ NULL`, `created_at TIMESTAMPTZ NOT NULL`, `updated_at TIMESTAMPTZ NOT NULL`.
* **Keys & Constraints:** PK `(id)`; UQ `(email)`.
* **Indexes:** Unique B-tree on `email`; B-tree on `(primary_organization_id, status)`.
* **Relationships:** `M:N` to `organizations` & `roles` via `user_roles`; `1:N` to `user_sessions`.
* **Tenant Isolation:** Scoped via membership in `user_roles` (`organization_id`); users can only read peers sharing an `organization_id`.
* **Retention:** Active lifetime + 30d erasure on offboarding (pseudonymizing historical `audit_logs` actor display).
* **Classification:** `Restricted-Auth`.

#### 3. `roles`
* **Purpose:** Defines canonical system roles (`org_owner`, `org_admin`, `security_lead`, `security_analyst`, `fraud_analyst`, `auditor_readonly`, `platform_super_admin`) and optional custom tenant roles.
* **Columns:** `id UUID PK`, `organization_id UUID NULL FK -> organizations(id)`, `name VARCHAR(64) NOT NULL`, `display_name VARCHAR(100) NOT NULL`, `description TEXT NOT NULL`, `is_system_role BOOLEAN NOT NULL DEFAULT FALSE`, `created_at TIMESTAMPTZ NOT NULL`.
* **Keys & Constraints:** PK `(id)`; UQ `(COALESCE(organization_id, '00000000-0000-0000-0000-000000000000'::uuid), name)`.
* **Indexes:** B-tree on `(organization_id, name)`.
* **Relationships:** `M:N` with `permissions` via `role_permissions`; `M:N` with `users` via `user_roles`.
* **Tenant Isolation:** System roles (`organization_id IS NULL`) globally readable; custom roles RLS-scoped to `organization_id`.
* **Retention:** Permanent while referenced.
* **Classification:** `Internal`.

#### 4. `permissions`
* **Purpose:** Atomic RBAC capability catalog (`resource:action`, e.g., `incidents:close`, `api_guardian:scan`).
* **Columns:** `id UUID PK`, `code VARCHAR(96) NOT NULL`, `module VARCHAR(48) NOT NULL`, `description TEXT NOT NULL`.
* **Keys & Constraints:** PK `(id)`; UQ `(code)`.
* **Indexes:** Unique B-tree on `code`.
* **Relationships:** `M:N` to `roles` via `role_permissions`.
* **Tenant Isolation:** Global static catalog (read-only).
* **Retention:** Permanent.
* **Classification:** `Internal`.

#### 5. `role_permissions`
* **Purpose:** Join table mapping `roles` to `permissions`.
* **Columns:** `role_id UUID FK -> roles(id) ON DELETE CASCADE`, `permission_id UUID FK -> permissions(id) ON DELETE CASCADE`.
* **Keys & Constraints:** Composite PK `(role_id, permission_id)`.
* **Indexes:** B-tree on `(permission_id)`.
* **Relationships:** Joins `roles` and `permissions`.
* **Tenant Isolation:** Inherited from `roles`.
* **Retention:** Tied to parent role.
* **Classification:** `Internal`.

#### 6. `user_roles`
* **Purpose:** Assigns users to roles within a specific organization (enables clean multi-org membership if needed).
* **Columns:** `id UUID PK`, `organization_id UUID NOT NULL FK -> organizations(id) ON DELETE CASCADE`, `user_id UUID NOT NULL FK -> users(id) ON DELETE CASCADE`, `role_id UUID NOT NULL FK -> roles(id) ON DELETE RESTRICT`, `granted_by UUID NULL FK -> users(id)`, `created_at TIMESTAMPTZ NOT NULL`.
* **Keys & Constraints:** PK `(id)`; UQ `(organization_id, user_id, role_id)`.
* **Indexes:** B-tree `(organization_id, user_id)`, `(user_id)`.
* **Relationships:** Links `organizations`, `users`, and `roles`.
* **Tenant Isolation:** RLS enforced on `organization_id`.
* **Retention:** Active membership + soft audit record in `audit_logs`.
* **Classification:** `Confidential`.

#### 7. `user_sessions`
* **Purpose:** Tracks rotating refresh token families, device metadata, and instant revocation status.
* **Columns:** `id UUID PK`, `user_id UUID NOT NULL FK -> users(id) ON DELETE CASCADE`, `organization_id UUID NULL FK -> organizations(id)`, `token_family_id UUID NOT NULL`, `refresh_token_hash CHAR(64) NOT NULL`, `ip_address INET NOT NULL`, `user_agent VARCHAR(512) NOT NULL`, `expires_at TIMESTAMPTZ NOT NULL`, `revoked_at TIMESTAMPTZ NULL`, `revocation_reason VARCHAR(64) NULL`, `created_at TIMESTAMPTZ NOT NULL`.
* **Keys & Constraints:** PK `(id)`; UQ `(refresh_token_hash)`.
* **Indexes:** B-tree `(user_id, revoked_at)`, `(token_family_id)`, `(expires_at)`.
* **Relationships:** `N:1` to `users`.
* **Tenant Isolation:** Scoped by `user_id` / `organization_id`.
* **Retention:** Purged 30 days after `expires_at` or `revoked_at`.
* **Classification:** `Restricted-Auth`.

#### 8. `assets`
* **Purpose:** Unified inventory & relationship graph node representing apps, APIs, domains, repositories, container images, or pseudonymous identity groups.
* **Columns:** `id UUID PK`, `organization_id UUID NOT NULL FK -> organizations(id)`, `parent_asset_id UUID NULL FK -> assets(id)`, `name VARCHAR(200) NOT NULL`, `asset_type VARCHAR(32) NOT NULL`, `environment VARCHAR(24) NOT NULL DEFAULT 'production'`, `criticality VARCHAR(16) NOT NULL DEFAULT 'medium'`, `exposure VARCHAR(24) NOT NULL DEFAULT 'internal'`, `owner_team VARCHAR(120) NULL`, `metadata_json JSONB NOT NULL DEFAULT '{}'`, `is_synthetic BOOLEAN NOT NULL DEFAULT FALSE`, `archived_at TIMESTAMPTZ NULL`, `created_at TIMESTAMPTZ NOT NULL`, `updated_at TIMESTAMPTZ NOT NULL`.
* **Keys & Constraints:** PK `(id)`; UQ `(organization_id, asset_type, environment, name)` WHERE `archived_at IS NULL`.
* **Indexes:** B-tree `(organization_id, asset_type, criticality)`, `(parent_asset_id)`, GIN `(metadata_json)`.
* **Relationships:** Self-referential `1:N` hierarchy; referenced by `domains`, `api_endpoints`, `security_events`, `threat_alerts`, `vulnerabilities`, `risk_scores`.
* **Tenant Isolation:** RLS enforced on `organization_id`.
* **Retention:** Retained while referenced by historical incidents/audits (soft-deleted via `archived_at`).
* **Classification:** `Confidential`.

#### 9. `domains`
* **Purpose:** Tracks corporate domains and cryptographic ownership verification state for LeakWatch and API Guardian.
* **Columns:** `id UUID PK`, `organization_id UUID NOT NULL FK -> organizations(id)`, `asset_id UUID NOT NULL FK -> assets(id)`, `domain_name VARCHAR(253) NOT NULL`, `verification_method VARCHAR(24) NOT NULL`, `verification_token VARCHAR(128) NOT NULL`, `verification_status VARCHAR(24) NOT NULL DEFAULT 'pending'`, `verified_at TIMESTAMPTZ NULL`, `monitoring_enabled BOOLEAN NOT NULL DEFAULT TRUE`, `scan_frequency_hours INTEGER NOT NULL DEFAULT 24`, `last_checked_at TIMESTAMPTZ NULL`, `created_at TIMESTAMPTZ NOT NULL`.
* **Keys & Constraints:** PK `(id)`; UQ `(organization_id, domain_name)`.
* **Indexes:** B-tree `(organization_id, verification_status)`, `(domain_name)`.
* **Relationships:** `N:1` to `assets`; `1:N` to `exposed_assets` and `api_endpoints`.
* **Tenant Isolation:** RLS enforced on `organization_id`.
* **Retention:** Retained across monitoring lifecycle; purged 90 days after explicit org removal.
* **Classification:** `Confidential`.

#### 10. `api_endpoints`
* **Purpose:** Inventory of discovered or registered REST/GraphQL endpoints evaluated by API Guardian.
* **Columns:** `id UUID PK`, `organization_id UUID NOT NULL FK -> organizations(id)`, `asset_id UUID NOT NULL FK -> assets(id)`, `domain_id UUID NULL FK -> domains(id)`, `method VARCHAR(10) NOT NULL`, `path_pattern VARCHAR(512) NOT NULL`, `base_url VARCHAR(512) NOT NULL`, `auth_scheme VARCHAR(48) NOT NULL DEFAULT 'unknown'`, `openapi_operation_id VARCHAR(128) NULL`, `is_internet_facing BOOLEAN NOT NULL DEFAULT TRUE`, `last_scanned_at TIMESTAMPTZ NULL`, `created_at TIMESTAMPTZ NOT NULL`.
* **Keys & Constraints:** PK `(id)`; UQ `(organization_id, base_url, method, path_pattern)`.
* **Indexes:** B-tree `(organization_id, asset_id)`, `(domain_id)`.
* **Relationships:** `N:1` to `assets` and `domains`; `1:N` to `vulnerabilities`.
* **Tenant Isolation:** RLS enforced on `organization_id`.
* **Retention:** Retained while endpoint exists or referenced by `vulnerabilities`.
* **Classification:** `Confidential`.

#### 11. `security_events` *(Range Partitioned Monthly by `occurred_at`)*
* **Purpose:** High-volume canonical OCSF-normalized telemetry store across BankShield and ingestion pipelines.
* **Columns:** `id UUID NOT NULL`, `organization_id UUID NOT NULL`, `asset_id UUID NULL`, `source_engine VARCHAR(32) NOT NULL`, `event_category VARCHAR(48) NOT NULL`, `event_type VARCHAR(64) NOT NULL`, `severity VARCHAR(16) NOT NULL`, `actor_ref VARCHAR(128) NULL`, `source_ip INET NULL`, `geo_country CHAR(2) NULL`, `geo_asn INTEGER NULL`, `device_fingerprint_hash CHAR(64) NULL`, `occurred_at TIMESTAMPTZ NOT NULL`, `ingested_at TIMESTAMPTZ NOT NULL`, `normalized_attributes JSONB NOT NULL DEFAULT '{}'`, `is_synthetic BOOLEAN NOT NULL DEFAULT FALSE`.
* **Keys & Constraints:** Composite PK `(id, occurred_at)` (required for PostgreSQL declarative partitioning).
* **Indexes:** BRIN `(occurred_at)`, B-tree `(organization_id, source_engine, occurred_at DESC)`, B-tree `(organization_id, actor_ref, occurred_at DESC)`, B-tree `(organization_id, source_ip)`, GIN `(normalized_attributes)`.
* **Relationships:** Logically references `organizations`, `assets`, and `threat_alerts`.
* **Tenant Isolation:** RLS enforced on `organization_id`.
* **Retention:** Hot in PostgreSQL (`90–180 days` per org plan), dropped cleanly via partition detach after archival to S3 Parquet/OpenSearch.
* **Classification:** `Confidential-Pseudonymous`.

#### 12. `threat_alerts`
* **Purpose:** Actionable rule/ML/correlation alerts generated by BankShield, LeakWatch, FraudSense AI, or Intelligence Hub, with deduplication counters.
* **Columns:** `id UUID PK`, `organization_id UUID NOT NULL FK -> organizations(id)`, `asset_id UUID NULL FK -> assets(id)`, `incident_id UUID NULL FK -> incidents(id)`, `source_engine VARCHAR(32) NOT NULL`, `rule_code VARCHAR(64) NOT NULL`, `dedup_key CHAR(64) NOT NULL`, `title VARCHAR(255) NOT NULL`, `description TEXT NOT NULL`, `severity VARCHAR(16) NOT NULL`, `risk_score NUMERIC(5,2) NOT NULL`, `confidence NUMERIC(4,3) NOT NULL`, `status VARCHAR(24) NOT NULL DEFAULT 'open'`, `occurrence_count INTEGER NOT NULL DEFAULT 1`, `evidence_event_ids JSONB NOT NULL DEFAULT '[]'`, `explanation_json JSONB NOT NULL DEFAULT '{}'`, `first_seen_at TIMESTAMPTZ NOT NULL`, `last_seen_at TIMESTAMPTZ NOT NULL`, `is_synthetic BOOLEAN NOT NULL DEFAULT FALSE`.
* **Keys & Constraints:** PK `(id)`; CHECK `risk_score BETWEEN 0 AND 100`.
* **Indexes:** B-tree `(organization_id, status, severity, last_seen_at DESC)`, `(organization_id, dedup_key, status)`, `(incident_id)`.
* **Relationships:** `N:1` to `organizations`, `assets`, `incidents`.
* **Tenant Isolation:** RLS enforced on `organization_id`.
* **Retention:** `365 days` online, archived thereafter.
* **Classification:** `Confidential`.

#### 13. `vulnerabilities`
* **Purpose:** Unified findings catalog from API Guardian (OWASP API weaknesses) and SecureBank Auditor (CVEs, container/IaC flaws, TLS issues).
* **Columns:** `id UUID PK`, `organization_id UUID NOT NULL FK -> organizations(id)`, `asset_id UUID NOT NULL FK -> assets(id)`, `api_endpoint_id UUID NULL FK -> api_endpoints(id)`, `scan_job_id UUID NOT NULL FK -> scan_jobs(id)`, `source_engine VARCHAR(32) NOT NULL`, `vuln_type VARCHAR(32) NOT NULL`, `cve_id VARCHAR(32) NULL`, `owasp_category VARCHAR(32) NULL`, `package_name VARCHAR(200) NULL`, `installed_version VARCHAR(64) NULL`, `fixed_version VARCHAR(64) NULL`, `cvss_score NUMERIC(3,1) NULL`, `is_kev_listed BOOLEAN NOT NULL DEFAULT FALSE`, `severity VARCHAR(16) NOT NULL`, `priority_score NUMERIC(5,2) NOT NULL`, `title VARCHAR(255) NOT NULL`, `remediation_text TEXT NOT NULL`, `evidence_redacted_json JSONB NOT NULL DEFAULT '{}'`, `status VARCHAR(24) NOT NULL DEFAULT 'open'`, `first_detected_at TIMESTAMPTZ NOT NULL`, `last_detected_at TIMESTAMPTZ NOT NULL`, `resolved_at TIMESTAMPTZ NULL`.
* **Keys & Constraints:** PK `(id)`.
* **Indexes:** B-tree `(organization_id, status, severity, priority_score DESC)`, `(organization_id, cve_id)`, `(asset_id, status)`.
* **Relationships:** `N:1` to `assets`, `api_endpoints`, `scan_jobs`; `1:N` to `remediation_tasks`.
* **Tenant Isolation:** RLS enforced on `organization_id`.
* **Retention:** Active + `365 days` post-resolution for compliance audit trend history.
* **Classification:** `Confidential`.

#### 14. `exposed_assets`
* **Purpose:** LeakWatch metadata-only breach exposure indicators for verified corporate domains (strictly zero stored passwords/secrets).
* **Columns:** `id UUID PK`, `organization_id UUID NOT NULL FK -> organizations(id)`, `domain_id UUID NOT NULL FK -> domains(id)`, `asset_id UUID NULL FK -> assets(id)`, `exposed_identifier VARCHAR(255) NOT NULL`, `identifier_hash CHAR(64) NOT NULL`, `breach_name VARCHAR(160) NOT NULL`, `breach_date DATE NULL`, `source_provider VARCHAR(64) NOT NULL`, `exposed_data_classes JSONB NOT NULL`, `severity VARCHAR(16) NOT NULL`, `remediation_status VARCHAR(24) NOT NULL DEFAULT 'open'`, `remediation_notes TEXT NULL`, `detected_at TIMESTAMPTZ NOT NULL`, `resolved_at TIMESTAMPTZ NULL`, `is_synthetic BOOLEAN NOT NULL DEFAULT FALSE`.
* **Keys & Constraints:** PK `(id)`; UQ `(organization_id, domain_id, identifier_hash, breach_name)`.
* **Indexes:** B-tree `(organization_id, remediation_status, severity)`, `(domain_id)`.
* **Relationships:** `N:1` to `domains`, `assets`.
* **Tenant Isolation:** RLS enforced on `organization_id`.
* **Retention:** `365 days` post-remediation or per org retention policy.
* **Classification:** `Confidential`.

#### 15. `transactions_metadata`
* **Purpose:** Pseudonymized/synthetic financial transaction metadata evaluated by FraudSense AI (no raw PANs, CVVs, or unmasked PII).
* **Columns:** `id UUID PK`, `organization_id UUID NOT NULL FK -> organizations(id)`, `asset_id UUID NULL FK -> assets(id)`, `external_tx_ref VARCHAR(128) NOT NULL`, `account_pseudonym VARCHAR(128) NOT NULL`, `beneficiary_pseudonym VARCHAR(128) NULL`, `amount NUMERIC(18,4) NOT NULL`, `currency CHAR(3) NOT NULL`, `channel VARCHAR(32) NOT NULL`, `merchant_category VARCHAR(64) NULL`, `geo_country CHAR(2) NULL`, `beneficiary_age_hours NUMERIC(10,2) NULL`, `occurred_at TIMESTAMPTZ NOT NULL`, `risk_score NUMERIC(5,2) NULL`, `anomaly_status VARCHAR(32) NOT NULL DEFAULT 'pending_scoring'`, `analyst_disposition VARCHAR(32) NULL`, `features_json JSONB NOT NULL DEFAULT '{}'`, `is_synthetic BOOLEAN NOT NULL DEFAULT FALSE`, `created_at TIMESTAMPTZ NOT NULL`.
* **Keys & Constraints:** PK `(id)`; UQ `(organization_id, external_tx_ref)`; CHECK `amount > 0`.
* **Indexes:** B-tree `(organization_id, account_pseudonym, occurred_at DESC)`, `(organization_id, anomaly_status, risk_score DESC)`.
* **Relationships:** `1:N` to `model_predictions`; `N:1` to `organizations`, `assets`.
* **Tenant Isolation:** RLS enforced on `organization_id`.
* **Retention:** `180–365 days` per tenant regulatory settings.
* **Classification:** `Confidential-Pseudonymous`.

#### 16. `risk_scores`
* **Purpose:** Time-series posture scores for organizations, assets, and pseudonymous actors computed by the hybrid rule + ML engine.
* **Columns:** `id UUID PK`, `organization_id UUID NOT NULL FK -> organizations(id)`, `entity_type VARCHAR(32) NOT NULL`, `entity_ref VARCHAR(128) NOT NULL`, `engine_scope VARCHAR(32) NOT NULL`, `score NUMERIC(5,2) NOT NULL`, `risk_level VARCHAR(16) NOT NULL`, `contributing_factors JSONB NOT NULL`, `calculated_at TIMESTAMPTZ NOT NULL`.
* **Keys & Constraints:** PK `(id)`; CHECK `score BETWEEN 0 AND 100`.
* **Indexes:** B-tree `(organization_id, entity_type, entity_ref, calculated_at DESC)`.
* **Relationships:** `N:1` to `organizations`.
* **Tenant Isolation:** RLS enforced on `organization_id`.
* **Retention:** `365 days` (downsampled daily averages kept longer for executive trends).
* **Classification:** `Confidential`.

#### 17. `incidents`
* **Purpose:** Unified investigation cases managed in Incident Response Center (`M-12`), linking cross-module correlated alerts.
* **Columns:** `id UUID PK`, `organization_id UUID NOT NULL FK -> organizations(id)`, `incident_number VARCHAR(32) NOT NULL`, `title VARCHAR(255) NOT NULL`, `summary TEXT NOT NULL`, `ai_investigation_brief TEXT NULL`, `severity VARCHAR(16) NOT NULL`, `priority VARCHAR(8) NOT NULL`, `correlation_confidence NUMERIC(4,3) NULL`, `status VARCHAR(24) NOT NULL DEFAULT 'open'`, `assigned_to UUID NULL FK -> users(id)`, `created_by UUID NULL FK -> users(id)`, `closing_disposition VARCHAR(32) NULL`, `resolution_summary TEXT NULL`, `version INTEGER NOT NULL DEFAULT 1`, `acknowledged_at TIMESTAMPTZ NULL`, `contained_at TIMESTAMPTZ NULL`, `resolved_at TIMESTAMPTZ NULL`, `closed_at TIMESTAMPTZ NULL`, `created_at TIMESTAMPTZ NOT NULL`, `updated_at TIMESTAMPTZ NOT NULL`.
* **Keys & Constraints:** PK `(id)`; UQ `(organization_id, incident_number)`.
* **Indexes:** B-tree `(organization_id, status, priority, created_at DESC)`, `(organization_id, assigned_to, status)`.
* **Relationships:** `1:N` to `threat_alerts`, `incident_evidence`, `remediation_tasks`.
* **Tenant Isolation:** RLS enforced on `organization_id`.
* **Retention:** `3–7 years` (configurable per financial regulatory tier).
* **Classification:** `Confidential`.

#### 18. `incident_evidence`
* **Purpose:** Immutable evidence references, timeline notes, and S3 Object Lock artifact pointers linked to an incident.
* **Columns:** `id UUID PK`, `organization_id UUID NOT NULL FK -> organizations(id)`, `incident_id UUID NOT NULL FK -> incidents(id) ON DELETE CASCADE`, `evidence_type VARCHAR(32) NOT NULL`, `title VARCHAR(200) NOT NULL`, `description TEXT NULL`, `storage_object_key VARCHAR(512) NULL`, `sha256_digest CHAR(64) NULL`, `metadata_json JSONB NOT NULL DEFAULT '{}'`, `added_by UUID NOT NULL FK -> users(id)`, `created_at TIMESTAMPTZ NOT NULL`.
* **Keys & Constraints:** PK `(id)`.
* **Indexes:** B-tree `(organization_id, incident_id, created_at ASC)`.
* **Relationships:** `N:1` to `incidents` and `users`.
* **Tenant Isolation:** RLS enforced on `organization_id`.
* **Retention:** Tied strictly to parent `incidents` retention + S3 Object Lock.
* **Classification:** `Confidential`.

#### 19. `audit_logs` *(Append-Only Hash-Chained)*
* **Purpose:** Tamper-evident compliance audit trail recording all security-sensitive mutations, auth events, scans, and exports.
* **Columns:** `id BIGSERIAL`, `organization_id UUID NULL`, `actor_user_id UUID NULL`, `actor_type VARCHAR(24) NOT NULL`, `action VARCHAR(96) NOT NULL`, `resource_type VARCHAR(48) NOT NULL`, `resource_id VARCHAR(128) NULL`, `ip_address INET NULL`, `correlation_id UUID NULL`, `details_json JSONB NOT NULL DEFAULT '{}'`, `prev_hash CHAR(64) NOT NULL`, `entry_hash CHAR(64) NOT NULL`, `occurred_at TIMESTAMPTZ NOT NULL`.
* **Keys & Constraints:** PK `(id)`. Append-only trigger rejects `UPDATE` and `DELETE`.
* **Indexes:** B-tree `(organization_id, occurred_at DESC)`, `(action, occurred_at DESC)`, `(actor_user_id, occurred_at DESC)`.
* **Relationships:** Logically references `organizations` and `users` (no cascading delete to preserve audit integrity).
* **Tenant Isolation:** RLS restricts tenant users to `organization_id = current_setting('app.current_organization_id')::uuid`.
* **Retention:** Minimum `180 days` hot + `3–7 years` cold S3 archive.
* **Classification:** `Confidential`.

#### 20. `integrations`
* **Purpose:** Stores external connector configurations, scoped ingestion key metadata, and KMS-encrypted credential blobs.
* **Columns:** `id UUID PK`, `organization_id UUID NOT NULL FK -> organizations(id)`, `kind VARCHAR(32) NOT NULL`, `provider_name VARCHAR(64) NOT NULL`, `display_name VARCHAR(120) NOT NULL`, `config_json JSONB NOT NULL DEFAULT '{}'`, `encrypted_credentials BYTEA NULL`, `kms_key_id VARCHAR(128) NULL`, `key_prefix VARCHAR(24) NULL`, `key_hash CHAR(64) NULL`, `status VARCHAR(24) NOT NULL DEFAULT 'active'`, `last_health_check_at TIMESTAMPTZ NULL`, `last_error TEXT NULL`, `created_at TIMESTAMPTZ NOT NULL`, `updated_at TIMESTAMPTZ NOT NULL`.
* **Keys & Constraints:** PK `(id)`; UQ `(key_hash)` WHERE `key_hash IS NOT NULL`.
* **Indexes:** B-tree `(organization_id, kind, status)`, `(key_hash)`.
* **Relationships:** `N:1` to `organizations`.
* **Tenant Isolation:** RLS enforced on `organization_id`.
* **Retention:** Deleted immediately on connector removal (secret material scrubbed, audit event preserved).
* **Classification:** `Restricted-Auth`.

#### 21. `notifications`
* **Purpose:** Delivery log and persistent in-app notification inbox per user/channel.
* **Columns:** `id UUID PK`, `organization_id UUID NOT NULL FK -> organizations(id)`, `user_id UUID NOT NULL FK -> users(id) ON DELETE CASCADE`, `source_type VARCHAR(32) NOT NULL`, `source_id UUID NOT NULL`, `channel VARCHAR(24) NOT NULL`, `priority VARCHAR(16) NOT NULL`, `title VARCHAR(255) NOT NULL`, `body_preview TEXT NOT NULL`, `deep_link VARCHAR(255) NOT NULL`, `delivery_status VARCHAR(24) NOT NULL DEFAULT 'queued'`, `retry_count SMALLINT NOT NULL DEFAULT 0`, `read_at TIMESTAMPTZ NULL`, `sent_at TIMESTAMPTZ NULL`, `created_at TIMESTAMPTZ NOT NULL`.
* **Keys & Constraints:** PK `(id)`.
* **Indexes:** B-tree `(organization_id, user_id, read_at, created_at DESC)`, `(delivery_status, created_at)`.
* **Relationships:** `N:1` to `organizations`, `users`.
* **Tenant Isolation:** RLS on `organization_id` + query filter `user_id = current_user`.
* **Retention:** `90 days` inbox purge (`read_at` older than 90d), critical escalation records preserved `365d`.
* **Classification:** `Confidential`.

#### 22. `notification_preferences`
* **Purpose:** Per-user, per-severity notification channel routing and quiet-hour settings.
* **Columns:** `id UUID PK`, `organization_id UUID NOT NULL FK -> organizations(id)`, `user_id UUID NOT NULL FK -> users(id) ON DELETE CASCADE`, `channel VARCHAR(24) NOT NULL`, `min_severity VARCHAR(16) NOT NULL DEFAULT 'high'`, `digest_mode VARCHAR(24) NOT NULL DEFAULT 'immediate'`, `quiet_hours_json JSONB NULL`, `enabled BOOLEAN NOT NULL DEFAULT TRUE`, `updated_at TIMESTAMPTZ NOT NULL`.
* **Keys & Constraints:** PK `(id)`; UQ `(organization_id, user_id, channel)`.
* **Indexes:** B-tree `(organization_id, user_id)`.
* **Relationships:** `N:1` to `users` and `organizations`.
* **Tenant Isolation:** RLS enforced on `organization_id`.
* **Retention:** Tied to user lifecycle.
* **Classification:** `Internal`.

#### 23. `scan_jobs`
* **Purpose:** Tracks lifecycle, authorization scope, timing, and error summary for API Guardian, SecureBank Auditor, LeakWatch, and Report jobs.
* **Columns:** `id UUID PK`, `organization_id UUID NOT NULL FK -> organizations(id)`, `asset_id UUID NULL FK -> assets(id)`, `engine VARCHAR(32) NOT NULL`, `job_type VARCHAR(48) NOT NULL`, `target_summary VARCHAR(255) NOT NULL`, `authorized_by UUID NOT NULL FK -> users(id)`, `config_json JSONB NOT NULL DEFAULT '{}'`, `status VARCHAR(24) NOT NULL DEFAULT 'queued'`, `findings_count INTEGER NOT NULL DEFAULT 0`, `artifact_storage_key VARCHAR(512) NULL`, `error_summary TEXT NULL`, `started_at TIMESTAMPTZ NULL`, `completed_at TIMESTAMPTZ NULL`, `created_at TIMESTAMPTZ NOT NULL`.
* **Keys & Constraints:** PK `(id)`.
* **Indexes:** B-tree `(organization_id, engine, status, created_at DESC)`.
* **Relationships:** `N:1` to `organizations`, `assets`, `users`; `1:N` to `vulnerabilities`.
* **Tenant Isolation:** RLS enforced on `organization_id`.
* **Retention:** `365 days`.
* **Classification:** `Confidential`.

#### 24. `model_versions`
* **Purpose:** ML model registry storing artifact locations, training dataset lineage, offline evaluation metrics, and active deployment stage.
* **Columns:** `id UUID PK`, `model_name VARCHAR(64) NOT NULL`, `engine VARCHAR(32) NOT NULL`, `version VARCHAR(32) NOT NULL`, `algorithm VARCHAR(48) NOT NULL`, `artifact_s3_key VARCHAR(512) NOT NULL`, `artifact_sha256 CHAR(64) NOT NULL`, `feature_schema_json JSONB NOT NULL`, `metrics_json JSONB NOT NULL`, `training_data_note TEXT NOT NULL`, `deployment_stage VARCHAR(24) NOT NULL DEFAULT 'staged'`, `promoted_by UUID NULL FK -> users(id)`, `promoted_at TIMESTAMPTZ NULL`, `created_at TIMESTAMPTZ NOT NULL`.
* **Keys & Constraints:** PK `(id)`; UQ `(model_name, version)`.
* **Indexes:** B-tree `(engine, deployment_stage)`.
* **Relationships:** `1:N` to `model_predictions`.
* **Tenant Isolation:** Platform-wide global ML registry (no tenant raw data stored in registry).
* **Retention:** Retained indefinitely for prediction reproducibility.
* **Classification:** `Internal`.

#### 25. `model_predictions`
* **Purpose:** Auditable log of ML anomaly inferences, SHAP feature attributions, latency, and human analyst ground-truth feedback.
* **Columns:** `id UUID PK`, `organization_id UUID NOT NULL FK -> organizations(id)`, `model_version_id UUID NOT NULL FK -> model_versions(id)`, `engine VARCHAR(32) NOT NULL`, `subject_type VARCHAR(32) NOT NULL`, `subject_id UUID NOT NULL`, `raw_anomaly_score NUMERIC(6,5) NOT NULL`, `normalized_risk_score NUMERIC(5,2) NOT NULL`, `explanation_json JSONB NOT NULL`, `inference_ms INTEGER NOT NULL`, `analyst_feedback VARCHAR(32) NULL`, `feedback_at TIMESTAMPTZ NULL`, `created_at TIMESTAMPTZ NOT NULL`.
* **Keys & Constraints:** PK `(id)`.
* **Indexes:** B-tree `(organization_id, engine, created_at DESC)`, `(model_version_id, analyst_feedback)`, `(subject_id)`.
* **Relationships:** `N:1` to `model_versions`, `organizations`.
* **Tenant Isolation:** RLS enforced on `organization_id`.
* **Retention:** `365 days` (used for drift & retraining analysis).
* **Classification:** `Confidential`.

#### 26. `remediation_tasks`
* **Purpose:** Actionable engineering/ops remediation tasks spawned from vulnerabilities, exposures, or security incidents.
* **Columns:** `id UUID PK`, `organization_id UUID NOT NULL FK -> organizations(id)`, `asset_id UUID NULL FK -> assets(id)`, `incident_id UUID NULL FK -> incidents(id)`, `vulnerability_id UUID NULL FK -> vulnerabilities(id)`, `title VARCHAR(255) NOT NULL`, `instructions TEXT NOT NULL`, `priority VARCHAR(16) NOT NULL`, `status VARCHAR(24) NOT NULL DEFAULT 'todo'`, `assigned_to UUID NULL FK -> users(id)`, `due_at TIMESTAMPTZ NULL`, `completed_at TIMESTAMPTZ NULL`, `created_at TIMESTAMPTZ NOT NULL`, `updated_at TIMESTAMPTZ NOT NULL`.
* **Keys & Constraints:** PK `(id)`.
* **Indexes:** B-tree `(organization_id, status, priority, due_at)`, `(assigned_to, status)`.
* **Relationships:** `N:1` to `assets`, `incidents`, `vulnerabilities`, `users`.
* **Tenant Isolation:** RLS enforced on `organization_id`.
* **Retention:** `365 days` post-completion.
* **Classification:** `Confidential`.

---

### 10.3 PostgreSQL Schema Examples (DDL, Partitioning, RLS & Immutability)

```sql
-- Extensions required
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS citext;

-- Helper function to retrieve tenant context safely (returns NULL if unset)
CREATE OR REPLACE FUNCTION app_current_org_id() RETURNS UUID AS $$
BEGIN
    RETURN NULLIF(current_setting('app.current_organization_id', true), '')::UUID;
END;
$$ LANGUAGE plpgsql STABLE;

-- Example 1: Partitioned security_events table with RLS & Composite Indexing
CREATE TABLE security_events (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL,
    asset_id UUID NULL,
    source_engine VARCHAR(32) NOT NULL,
    event_category VARCHAR(48) NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    severity VARCHAR(16) NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    actor_ref VARCHAR(128) NULL,
    source_ip INET NULL,
    geo_country CHAR(2) NULL,
    geo_asn INTEGER NULL,
    device_fingerprint_hash CHAR(64) NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    normalized_attributes JSONB NOT NULL DEFAULT '{}'::jsonb,
    is_synthetic BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (id, occurred_at)
) PARTITION BY RANGE (occurred_at);

-- Initial monthly partitions (managed automatically via pg_partman or scheduled Alembic/cron task)
CREATE TABLE security_events_2026_12 PARTITION OF security_events
    FOR VALUES FROM ('2026-12-01 00:00:00+00') TO ('2027-01-01 00:00:00+00');

CREATE INDEX idx_sec_events_org_engine_time
    ON security_events (organization_id, source_engine, occurred_at DESC);
CREATE INDEX idx_sec_events_org_actor_time
    ON security_events (organization_id, actor_ref, occurred_at DESC)
    WHERE actor_ref IS NOT NULL;
CREATE INDEX idx_sec_events_attrs_gin
    ON security_events USING GIN (normalized_attributes);
CREATE INDEX idx_sec_events_occurred_brin
    ON security_events USING BRIN (occurred_at);

ALTER TABLE security_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_events FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation_security_events ON security_events
    USING (organization_id = app_current_org_id())
    WITH CHECK (organization_id = app_current_org_id());

-- Example 2: Threat Alerts with Deduplication & Incidents FK
CREATE TABLE incidents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id),
    incident_number VARCHAR(32) NOT NULL,
    title VARCHAR(255) NOT NULL,
    summary TEXT NOT NULL,
    ai_investigation_brief TEXT NULL,
    severity VARCHAR(16) NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    priority VARCHAR(8) NOT NULL CHECK (priority IN ('P1', 'P2', 'P3', 'P4')),
    correlation_confidence NUMERIC(4,3) NULL CHECK (correlation_confidence BETWEEN 0 AND 1),
    status VARCHAR(24) NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'triaging', 'investigating', 'contained', 'resolved', 'closed')),
    assigned_to UUID NULL REFERENCES users(id),
    created_by UUID NULL REFERENCES users(id),
    closing_disposition VARCHAR(32) NULL,
    resolution_summary TEXT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    acknowledged_at TIMESTAMPTZ NULL,
    contained_at TIMESTAMPTZ NULL,
    resolved_at TIMESTAMPTZ NULL,
    closed_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_org_incident_number UNIQUE (organization_id, incident_number)
);

ALTER TABLE incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE incidents FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_incidents ON incidents
    USING (organization_id = app_current_org_id())
    WITH CHECK (organization_id = app_current_org_id());

-- Example 3: Append-Only Hash-Chained Audit Log Protection
CREATE TABLE audit_logs (
    id BIGSERIAL PRIMARY KEY,
    organization_id UUID NULL,
    actor_user_id UUID NULL,
    actor_type VARCHAR(24) NOT NULL,
    action VARCHAR(96) NOT NULL,
    resource_type VARCHAR(48) NOT NULL,
    resource_id VARCHAR(128) NULL,
    ip_address INET NULL,
    correlation_id UUID NULL,
    details_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_hash CHAR(64) NOT NULL,
    entry_hash CHAR(64) NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE OR REPLACE FUNCTION prevent_audit_log_mutation() RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'audit_logs is append-only; UPDATE and DELETE are prohibited';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_audit_logs_immutable
    BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_mutation();

ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_audit_logs ON audit_logs
    FOR SELECT USING (organization_id = app_current_org_id());
CREATE POLICY tenant_insert_audit_logs ON audit_logs
    FOR INSERT WITH CHECK (organization_id IS NULL OR organization_id = app_current_org_id());
```

---

### 10.4 Migration, Indexing, Lifecycle & Backup Strategy

#### Migration Strategy (Alembic + Zero-Downtime Expand-Contract)
* All schema changes live in versioned **Alembic** migrations verified in CI against an ephemeral PostgreSQL 16 container.
* Breaking column renames or drops follow **Expand → Backfill → Switch Code → Contract** across separate releases so blue/green ECS deployments never experience schema-mismatch errors.
* CI enforces a custom migration linter verifying: (a) every new tenant table enables `FORCE ROW LEVEL SECURITY`, (b) indexes on large tables use `CONCURRENTLY` in non-transactional migration mode, and (c) downgrades are scripted and tested.

#### Indexing Strategy
* **Composite Tenant Prefix:** Nearly every B-tree index leads with `organization_id` to maximize partition/index pruning under RLS.
* **Partial Indexes:** Applied to active queues (`WHERE status IN ('open', 'triaging')` or `WHERE archived_at IS NULL`) to keep hot working sets small in RAM.
* **BRIN + GIN:** `BRIN` indexes on monotonic `occurred_at` columns inside monthly `security_events` partitions (95% smaller than B-tree); `GIN` on `normalized_attributes` JSONB for dynamic attribute lookups.

#### Data Lifecycle & Archival
1. **Hot Tier (`0–90 days`):** PostgreSQL active partitions + OpenSearch Hot Nodes (`< 300ms` queries).
2. **Warm Tier (`91–180/365 days`):** OpenSearch Warm Nodes + compressed monthly PostgreSQL partitions detached after export to S3 Parquet.
3. **Cold Compliance Archive (`1–7 years`):** KMS-encrypted S3 Glacier Instant Retrieval / Object Lock buckets for `audit_logs` and closed `incidents`.

#### Backup & Recovery Strategy
* **Automated Daily Snapshots + Continuous WAL Archiving** to encrypted cross-AZ S3 (`RPO <= 15 minutes`, `RTO <= 60 minutes`).
* **Point-in-Time Recovery (PITR)** tested quarterly by automated Terraform/RDS restore drill into an isolated staging VPC, verifying row checksums and RLS enforcement post-restore.

---

## 11. Entity-Relationship (ER) Diagram

### 11.1 Core Platform ER Diagram (Mermaid)
```mermaid
erDiagram
    organizations ||--o{ user_roles : "has members"
    users ||--o{ user_roles : "assigned"
    roles ||--o{ user_roles : "grants"
    roles ||--o{ role_permissions : "contains"
    permissions ||--o{ role_permissions : "mapped to"
    users ||--o{ user_sessions : "owns"

    organizations ||--o{ assets : "owns"
    assets ||--o{ assets : "parent of"
    assets ||--o{ domains : "associated with"
    assets ||--o{ api_endpoints : "exposes"
    domains ||--o{ api_endpoints : "hosts"
    domains ||--o{ exposed_assets : "monitored for"

    organizations ||--o{ security_events : "ingests"
    assets ||--o{ security_events : "referenced by"

    organizations ||--o{ threat_alerts : "raises"
    assets ||--o{ threat_alerts : "targeted in"
    incidents ||--o{ threat_alerts : "correlates"

    organizations ||--o{ scan_jobs : "schedules"
    assets ||--o{ scan_jobs : "audited by"
    scan_jobs ||--o{ vulnerabilities : "discovers"
    assets ||--o{ vulnerabilities : "affected by"
    api_endpoints ||--o{ vulnerabilities : "vulnerable at"

    organizations ||--o{ transactions_metadata : "monitors"
    model_versions ||--o{ model_predictions : "produces"
    transactions_metadata ||--o{ model_predictions : "scored by"

    organizations ||--o{ incidents : "manages"
    incidents ||--o{ incident_evidence : "supported by"
    incidents ||--o{ remediation_tasks : "tracks"
    vulnerabilities ||--o{ remediation_tasks : "fixed via"

    organizations ||--o{ risk_scores : "computes"
    organizations ||--o{ integrations : "configures"
    organizations ||--o{ notifications : "dispatches"
    users ||--o{ notifications : "receives"
    users ||--o{ notification_preferences : "sets"
    organizations ||--o{ audit_logs : "records"
```

### 11.2 Domain Relationship Narrative
1. **Identity & Tenancy Plane:** `organizations` anchors multi-tenancy. Users connect to organizations exclusively through `user_roles`, decoupling global user credentials (`users`) from org-specific permissions (`roles` ↔ `permissions`) and enabling safe multi-org membership if consultants/MSSPs manage multiple tenants.
2. **Asset & Attack Surface Plane:** `assets` forms a hierarchical Directed Acyclic Graph (`parent_asset_id`) linking business applications down to `domains`, `api_endpoints`, repositories, and containers. Every detection engine writes findings referencing `asset_id` so the Central Intelligence Hub can join alerts across engines without brittle string matching.
3. **Detection & Telemetry Plane:** `security_events` captures normalized streams; `threat_alerts` records deduplicated BankShield/Hub/FraudSense alerts; `exposed_assets` captures LeakWatch domain metadata; `scan_jobs` links API Guardian and SecureBank Auditor executions directly to `vulnerabilities`; `transactions_metadata` links to `model_predictions` and `model_versions` for full ML explainability lineage.
4. **Response & Governance Plane:** Correlated `threat_alerts` elevate into `incidents` backed by immutable `incident_evidence` and assigned `remediation_tasks`. Every mutation across all planes emits an append-only hash-chained entry in `audit_logs` and drives `notifications`.

---

## 12. API Specification & Contracts

### 12.1 API Design Standards & Envelope Contracts
* **Base Path:** `/api/v1` (URI path versioning; OpenAPI 3.1 auto-generated by FastAPI and disabled or auth-gated in production).
* **Authentication Modes:**
  * `Bearer <JWT>` (RS256/EdDSA, 15m TTL) for human dashboard sessions.
  * `X-API-Key: cs_live_<prefix>_<secret>` (SHA-256 hashed in `integrations`) for machine-to-machine event ingestion (`/bankshield/events`, `/fraudsense/transactions`, `/auditor/jobs`).
* **Standard Response Envelope:**
```json
{
  "data": {},
  "meta": {
    "request_id": "9f3c7d1a-5c21-48f2-9214-2b8b7f40e911",
    "timestamp": "2026-12-25T17:38:00Z",
    "pagination": {
      "cursor": "eyJvY2N1cnJlZF9hdCI6IjIwMjYtMTItMjVUMTc6MzU6MDBaIn0=",
      "has_more": true,
      "limit": 50
    }
  },
  "error": null
}
```
* **Standard Error Envelope (RFC 9457-Aligned):**
```json
{
  "data": null,
  "meta": {
    "request_id": "9f3c7d1a-5c21-48f2-9214-2b8b7f40e911",
    "timestamp": "2026-12-25T17:38:00Z"
  },
  "error": {
    "code": "DOMAIN_NOT_VERIFIED",
    "message": "Active scanning requires verified domain ownership.",
    "details": [{ "field": "base_url", "issue": "Host api.example.in is not verified" }]
  }
}
```
* **Rate-Limiting Headers:** Every response returns `X-RateLimit-Limit`, `X-RateLimit-Remaining`, and `X-RateLimit-Reset` (Unix epoch). Violations return `429 Too Many Requests` with `Retry-After`.
* **Pagination Standard:** Cursor-based keyset pagination (`?cursor=<opaque>&limit=50`, default `25`, max `100`) for high-volume streams (`security_events`, `threat_alerts`, `transactions_metadata`); offset/page (`?page=1&limit=25`) permitted only on bounded tables (`roles`, `members`, `domains`).

---

### 12.2 Authentication Endpoints (`/api/v1/auth`)

#### 1. Register User
* **Method & Endpoint:** `POST /api/v1/auth/register`
* **Description:** Creates a new unverified user account and dispatches email verification token.
* **Authentication & Permissions:** Public (rate-limited by IP + email).
* **Validation:** Valid email, password ≥ 12 chars with minimum entropy score, `full_name` 2–150 chars.
* **Rate Limiting:** `5 req / min` per IP.
* **Audit Requirements:** Emits `auth.user.registered` to `audit_logs` (email hashed/masked in metadata if unverified).
* **Request Body:**
```json
{
  "email": "aarav.sharma@fintech-demo.in",
  "full_name": "Aarav Sharma",
  "password": "Strong!Passphrase#2026"
}
```
* **Response (`201 Created`):**
```json
{
  "data": {
    "user_id": "2c8b1b12-9a1e-4d55-b101-7e5c30d09811",
    "email": "aarav.sharma@fintech-demo.in",
    "status": "pending_verification",
    "mfa_enabled": false
  },
  "meta": { "request_id": "req-001", "timestamp": "2026-12-25T17:38:00Z" },
  "error": null
}
```
* **Status & Error Codes:** `201`, `409 EMAIL_EXISTS` (or generic confirmation response if anti-enumeration strict mode enabled), `422 VALIDATION_ERROR`, `429 RATE_LIMITED`.

#### 2. Login
* **Method & Endpoint:** `POST /api/v1/auth/login`
* **Description:** Authenticates credentials; returns either full JWT + refresh cookie or an interim `mfa_challenge_token` if MFA is enabled.
* **Authentication & Permissions:** Public.
* **Validation:** Non-empty email/password.
* **Rate Limiting:** `10 req / min` per IP; account lock after `5` consecutive failures (`15 min`).
* **Audit Requirements:** Emits `auth.login.succeeded` or `auth.login.failed` with source IP & User-Agent.
* **Request Body:**
```json
{
  "email": "aarav.sharma@fintech-demo.in",
  "password": "Strong!Passphrase#2026",
  "organization_slug": "fintech-demo"
}
```
* **Response (`200 OK` — MFA Challenge Required):**
```json
{
  "data": {
    "mfa_required": true,
    "mfa_challenge_token": "mfa_tmp_88a1c3f9d2...",
    "challenge_expires_in_seconds": 300
  },
  "meta": { "request_id": "req-002", "timestamp": "2026-12-25T17:38:05Z" },
  "error": null
}
```
* **Status & Error Codes:** `200`, `401 INVALID_CREDENTIALS`, `423 ACCOUNT_LOCKED`, `429 RATE_LIMITED`.

#### 3. MFA Enroll & Verify
* **Method & Endpoint:** `POST /api/v1/auth/mfa/enroll` and `POST /api/v1/auth/mfa/verify`
* **Description:** Provisions TOTP secret (`otpauth://` URI + 10 backup codes) and verifies 6-digit TOTP codes during enrollment or login challenge.
* **Authentication & Permissions:** Authenticated JWT for `/enroll`; JWT or `mfa_challenge_token` for `/verify`.
* **Validation:** `totp_code` strictly `^\d{6}$` or valid backup code.
* **Rate Limiting:** `5 req / 5 min` per user/challenge.
* **Audit Requirements:** Emits `auth.mfa.enrolled` or `auth.mfa.verified` / `auth.mfa.failed`.
* **Request Body (`/mfa/verify`):**
```json
{
  "mfa_challenge_token": "mfa_tmp_88a1c3f9d2...",
  "totp_code": "482910"
}
```
* **Response (`200 OK` — Issues Access Token + Sets `HttpOnly` Refresh Cookie):**
```json
{
  "data": {
    "access_token": "eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9...",
    "token_type": "Bearer",
    "expires_in": 900,
    "organization_id": "a7f20e11-45ab-43b9-9a00-112233445566",
    "roles": ["org_owner"]
  },
  "meta": { "request_id": "req-003", "timestamp": "2026-12-25T17:38:20Z" },
  "error": null
}
```
* **Status & Error Codes:** `200`, `400 INVALID_TOTP_CODE`, `401 CHALLENGE_EXPIRED`, `429 RATE_LIMITED`.

#### 4. Refresh Token & Logout
* **Method & Endpoint:** `POST /api/v1/auth/refresh` and `POST /api/v1/auth/logout`
* **Description:** Rotates `HttpOnly` refresh cookie and issues fresh access JWT (`/refresh`); revokes current session family or all sessions (`/logout`).
* **Authentication & Permissions:** `HttpOnly` refresh cookie + CSRF header (`X-CSRF-Token` or `SameSite=Strict`).
* **Rate Limiting:** `20 req / min` per user.
* **Audit Requirements:** Emits `auth.token.refreshed`, `auth.token.reuse_detected` (Critical security alert on replay!), and `auth.logout`.
* **Request Body (`/logout`):** `{ "revoke_all_sessions": false }`
* **Response (`200 OK`):** `{ "data": { "revoked": true }, "meta": {...}, "error": null }`
* **Status & Error Codes:** `200`, `401 REFRESH_INVALID_OR_REUSED`.

#### 5. Password Reset Request & Confirm
* **Method & Endpoint:** `POST /api/v1/auth/password-reset/request` and `POST /api/v1/auth/password-reset/confirm`
* **Description:** Dispatches single-use 15m reset token via email and updates Argon2id password hash, revoking all active `user_sessions`.
* **Authentication & Permissions:** Public (token-protected on `/confirm`).
* **Rate Limiting:** `3 req / 15 min` per email/IP.
* **Audit Requirements:** Emits `auth.password_reset.requested` and `auth.password_reset.completed`.
* **Request Body (`/confirm`):** `{ "token": "rst_...", "new_password": "New!StrongPassphrase#99" }`
* **Response (`200 OK`):** `{ "data": { "message": "Password updated. All active sessions have been revoked." }, "meta": {...}, "error": null }`
* **Status & Error Codes:** `200`, `400 TOKEN_INVALID_OR_EXPIRED`, `422 WEAK_PASSWORD`.

---

### 12.3 Organisation & RBAC Endpoints (`/api/v1/organizations`)

#### 1. Create & Update Organisation
* **Method & Endpoint:** `POST /api/v1/organizations` and `PATCH /api/v1/organizations/{org_id}`
* **Description:** Provisions tenant workspace (assigning creator as `org_owner`) or updates retention/MFA/timezone settings.
* **Authentication & Permissions:** JWT Bearer; `POST` requires verified user; `PATCH` requires `org:update` (`org_owner`, `org_admin`).
* **Validation:** `slug` `^[a-z0-9-]{3,48}$`; `audit_retention_days >= 180`.
* **Rate Limiting:** `10 req / min`.
* **Audit Requirements:** Emits `org.created` / `org.settings.updated` with before/after diff.
* **Request Body (`POST`):**
```json
{
  "name": "FinTrust NBFC Ltd",
  "slug": "fintrust-nbfc",
  "industry_type": "nbfc",
  "default_timezone": "Asia/Kolkata",
  "seed_sandbox": true
}
```
* **Response (`201 Created`):**
```json
{
  "data": {
    "id": "a7f20e11-45ab-43b9-9a00-112233445566",
    "name": "FinTrust NBFC Ltd",
    "slug": "fintrust-nbfc",
    "plan_tier": "sandbox",
    "audit_retention_days": 365,
    "sandbox_seed_job_id": "job-9921"
  },
  "meta": { "request_id": "req-010", "timestamp": "2026-12-25T17:39:00Z" },
  "error": null
}
```
* **Status & Error Codes:** `201`, `200`, `403 FORBIDDEN`, `409 SLUG_EXISTS`, `422 VALIDATION_ERROR`.

#### 2. Manage Members & Roles
* **Method & Endpoint:** `GET/POST /api/v1/organizations/{org_id}/members`, `PATCH/DELETE /api/v1/organizations/{org_id}/members/{user_id}`, `GET /api/v1/organizations/{org_id}/roles`
* **Description:** Lists org members (paginated), sends signed role invitations, modifies assigned roles, suspends members, and returns available roles/permissions.
* **Authentication & Permissions:** JWT Bearer; `members:read` (`org_owner`, `org_admin`, `security_lead`, `auditor_readonly`), `members:write` (`org_owner`, `org_admin`).
* **Validation:** Prevents removing last `org_owner`; prevents `org_admin` assigning `org_owner`.
* **Rate Limiting:** `30 req / min`.
* **Audit Requirements:** Emits `org.member.invited`, `org.member.role_changed`, `org.member.revoked`.
* **Request Body (`POST /members`):**
```json
{
  "email": "meera.soc@fintrust-nbfc.in",
  "full_name": "Meera Nair",
  "role_names": ["security_lead"]
}
```
* **Response (`201 Created`):**
```json
{
  "data": {
    "membership_id": "mem-5512",
    "email": "meera.soc@fintrust-nbfc.in",
    "roles": ["security_lead"],
    "invite_status": "sent",
    "expires_at": "2026-12-28T17:39:00Z"
  },
  "meta": { "request_id": "req-011", "timestamp": "2026-12-25T17:39:10Z" },
  "error": null
}
```
* **Status & Error Codes:** `200`, `201`, `403 PRIVILEGE_ESCALATION_BLOCKED`, `409 LAST_OWNER_PROTECTED`, `422`.

---

### 12.4 BankShield Endpoints (`/api/v1/bankshield`)

#### 1. Ingest Security Events (Single or Batch)
* **Method & Endpoint:** `POST /api/v1/bankshield/events`
* **Description:** High-throughput ingestion of authentication and session telemetry events from authorised tenant systems. Enqueues onto Redis Streams for asynchronous normalization, rule evaluation, and Isolation Forest scoring.
* **Authentication & Permissions:** Scoped API Key (`bankshield:ingest`) or JWT (`bankshield:ingest`).
* **Validation:** Max 500 events/batch; rejects any payload containing `password`, `passwd`, `secret`, `raw_token`, `cvv`, `pan`.
* **Rate Limiting:** `500 req / min` (plan-tiered token bucket).
* **Audit Requirements:** Ingestion volume logged via metrics; prohibited-field rejections emit `security.pii_rejected` audit event.
* **Request Body:**
```json
{
  "events": [
    {
      "external_event_id": "auth-992817",
      "event_type": "login_success",
      "actor_ref": "acct_pseud_991a04",
      "asset_name": "retail-banking-portal",
      "source_ip": "198.51.100.44",
      "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
      "device_fingerprint_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "mfa_used": false,
      "occurred_at": "2026-12-25T17:40:00Z",
      "attributes": { "auth_method": "password_only", "session_id_hash": "ab91cf..." }
    }
  ]
}
```
* **Response (`202 Accepted`):**
```json
{
  "data": {
    "accepted_count": 1,
    "batch_id": "bs-batch-78123",
    "status": "queued_for_normalization"
  },
  "meta": { "request_id": "req-020", "timestamp": "2026-12-25T17:40:00Z" },
  "error": null
}
```
* **Status & Error Codes:** `202`, `401 INVALID_API_KEY`, `422 PROHIBITED_CREDENTIAL_FIELD`, `429 RATE_LIMITED`.

#### 2. Fetch Login Activity, Suspicious Activities, Risk Scores & Alerts
* **Method & Endpoints:**
  * `GET /api/v1/bankshield/logins` (`?actor_ref=&status=&from=&to=&cursor=&limit=50`)
  * `GET /api/v1/bankshield/suspicious-activities` (`?rule_code=&min_risk=65&cursor=&limit=25`)
  * `GET /api/v1/bankshield/risk-scores` (`?entity_ref=&engine_scope=bankshield`)
  * `GET /api/v1/bankshield/alerts` & `PATCH /api/v1/bankshield/alerts/{alert_id}`
* **Authentication & Permissions:** JWT Bearer; `bankshield:read` (`org_owner`, `security_lead`, `security_analyst`, `auditor_readonly`), `PATCH` requires `alerts:triage`.
* **Pagination & Rate Limiting:** Keyset cursor pagination (max `100`); `120 req / min`.
* **Audit Requirements:** Alert disposition updates (`acknowledge`, `suppress`, `escalate`) logged to `audit_logs`.
* **Response Example (`GET /api/v1/bankshield/alerts`):**
```json
{
  "data": [
    {
      "id": "alt-bs-4412",
      "rule_code": "BS_IMPOSSIBLE_TRAVEL",
      "title": "Impossible travel detected for acct_pseud_991a04",
      "severity": "high",
      "risk_score": 78.5,
      "confidence": 0.87,
      "status": "open",
      "occurrence_count": 1,
      "explanation": {
        "rule_hits": ["velocity_kmh_gt_900", "unseen_device_fingerprint"],
        "ml_anomaly_score": 0.87,
        "computed_velocity_kmh": 4120
      },
      "first_seen_at": "2026-12-25T17:40:02Z",
      "last_seen_at": "2026-12-25T17:40:02Z"
    }
  ],
  "meta": { "request_id": "req-021", "pagination": { "cursor": null, "has_more": false, "limit": 25 } },
  "error": null
}
```
* **Status & Error Codes:** `200`, `400 INVALID_FILTER`, `403 FORBIDDEN`, `404 ALERT_NOT_FOUND`.

---

### 12.5 LeakWatch Endpoints (`/api/v1/leakwatch`)

#### 1. Register & Verify Domain
* **Method & Endpoints:** `POST /api/v1/leakwatch/domains` and `POST /api/v1/leakwatch/domains/{domain_id}/verify`
* **Description:** Registers a corporate domain for monitoring and verifies ownership via DNS TXT (`cybershield-verify=<token>`) or HTTPS well-known challenge.
* **Authentication & Permissions:** JWT Bearer; `domains:manage` (`org_owner`, `org_admin`, `security_lead`).
* **Validation:** Valid FQDN; blocks public free-email domains (`gmail.com`, `outlook.com`, etc.) and internal/localhost domains.
* **Rate Limiting:** `10 req / min`.
* **Audit Requirements:** Emits `leakwatch.domain.registered` and `leakwatch.domain.verified`.
* **Request Body (`POST /domains`):**
```json
{
  "domain_name": "fintrust-nbfc.in",
  "verification_method": "dns_txt",
  "scan_frequency_hours": 24
}
```
* **Response (`201 Created`):**
```json
{
  "data": {
    "domain_id": "dom-3011",
    "domain_name": "fintrust-nbfc.in",
    "verification_status": "pending",
    "verification_method": "dns_txt",
    "txt_record_host": "_cybershield-verification.fintrust-nbfc.in",
    "txt_record_value": "cybershield-verify=9a8b7c6d5e4f3a2b1c0d"
  },
  "meta": { "request_id": "req-030", "timestamp": "2026-12-25T17:41:00Z" },
  "error": null
}
```
* **Status & Error Codes:** `201`, `400 DNS_CHALLENGE_MISMATCH`, `409 DOMAIN_ALREADY_REGISTERED`, `422 PUBLIC_EMAIL_DOMAIN_BLOCKED`.

#### 2. Retrieve Exposure Reports, Breach History & Config
* **Method & Endpoints:**
  * `GET /api/v1/leakwatch/exposures` (`?domain_id=&severity=&remediation_status=&cursor=`)
  * `GET /api/v1/leakwatch/breach-history` (`?domain_id=&from=&to=`)
  * `PATCH /api/v1/leakwatch/config` (`monitoring_enabled`, `scan_frequency_hours`)
* **Authentication & Permissions:** JWT Bearer; `leakwatch:read` (`GET`), `leakwatch:manage` (`PATCH`).
* **Security & Privacy Rule:** Responses contain strictly exposure metadata (`exposed_identifier`, `breach_name`, `exposed_data_classes`)—never credential secrets.
* **Response Example (`GET /exposures`):**
```json
{
  "data": [
    {
      "id": "exp-901",
      "domain_name": "fintrust-nbfc.in",
      "exposed_identifier": "devops-lead@fintrust-nbfc.in",
      "breach_name": "ThirdPartyVendor_2025_Leak",
      "breach_date": "2025-11-14",
      "source_provider": "hibp_domain_enterprise_adapter",
      "exposed_data_classes": ["email", "job_title"],
      "severity": "medium",
      "remediation_status": "open",
      "detected_at": "2026-12-25T08:00:00Z"
    }
  ],
  "meta": { "request_id": "req-031", "pagination": { "cursor": null, "has_more": false, "limit": 25 } },
  "error": null
}
```
* **Status & Error Codes:** `200`, `403 DOMAIN_UNVERIFIED`, `422`.

---

### 12.6 API Guardian Endpoints (`/api/v1/api-guardian`)

#### 1. Register API Assets & Import OpenAPI
* **Method & Endpoint:** `POST /api/v1/api-guardian/endpoints` (supports JSON batch or `multipart/form-data` OpenAPI 3.x upload) and `GET /api/v1/api-guardian/endpoints`
* **Authentication & Permissions:** JWT Bearer; `api_guardian:write` (`org_owner`, `org_admin`, `security_lead`, `security_analyst`).
* **Validation:** OpenAPI YAML parsed via `yaml.safe_load`; max 5 MB; remote `$ref` blocked; URLs checked against SSRF blocklist.
* **Rate Limiting:** `20 req / min`.
* **Audit Requirements:** Emits `api_guardian.endpoints.imported`.
* **Request Body (JSON registration):**
```json
{
  "asset_id": "ast-core-api-01",
  "base_url": "https://staging-api.fintrust-nbfc.in",
  "endpoints": [
    { "method": "GET", "path_pattern": "/v1/accounts/{account_id}", "auth_scheme": "bearer_jwt" }
  ]
}
```
* **Response (`201 Created`):** `{ "data": { "registered_count": 1, "endpoint_ids": ["ep-1102"] }, "meta": {...}, "error": null }`

#### 2. Create Authorised Scan Jobs & Retrieve Scan Results / Vulnerability Details
* **Method & Endpoints:**
  * `POST /api/v1/api-guardian/scans`
  * `GET /api/v1/api-guardian/scans/{scan_id}`
  * `GET /api/v1/api-guardian/vulnerabilities` (`?severity=&owasp_category=&status=&cursor=`)
  * `GET /api/v1/api-guardian/vulnerabilities/{vuln_id}`
* **Authentication & Permissions:** JWT Bearer; `api_guardian:scan` (`org_owner`, `org_admin`, `security_lead`, `security_analyst`).
* **Validation:** Requires `authorization_confirmed: true`, `base_url` matching verified `domains`, `rate_limit_rps <= 10`, non-private IP resolution.
* **Rate Limiting:** `5 scan launches / hour` per org (tier-configurable).
* **Audit Requirements:** Mandatory `audit_logs` record capturing `authorized_by`, target URL, and scan profile before job queuing.
* **Request Body (`POST /scans`):**
```json
{
  "asset_id": "ast-core-api-01",
  "base_url": "https://staging-api.fintrust-nbfc.in",
  "scan_profile": "full_owasp_authorised",
  "rate_limit_rps": 5,
  "authorization_confirmed": true
}
```
* **Response (`202 Accepted`):**
```json
{
  "data": {
    "scan_id": "scn-ag-7721",
    "status": "queued",
    "target_summary": "https://staging-api.fintrust-nbfc.in",
    "scan_profile": "full_owasp_authorised"
  },
  "meta": { "request_id": "req-040", "timestamp": "2026-12-25T17:42:00Z" },
  "error": null
}
```
* **Vulnerability Detail Response (`GET /vulnerabilities/vul-ag-118`):**
```json
{
  "data": {
    "id": "vul-ag-118",
    "owasp_category": "API1:2023 Broken Object Level Authorization",
    "severity": "high",
    "cvss_score": 8.1,
    "title": "Cross-user account object accessible via test Role B token",
    "endpoint": "GET /v1/accounts/{account_id}",
    "remediation_text": "Enforce ownership check verifying authenticated subject owns requested account_id before serialization.",
    "evidence_redacted": {
      "request_path": "/v1/accounts/test_user_a_01",
      "auth_header": "[REDACTED]",
      "response_status": 200
    },
    "status": "open"
  },
  "meta": { "request_id": "req-041" },
  "error": null
}
```
* **Status & Error Codes:** `202`, `200`, `403 DOMAIN_NOT_VERIFIED`, `422 SSRF_TARGET_BLOCKED`.

---

### 12.7 FraudSense AI Endpoints (`/api/v1/fraudsense`)

#### 1. Submit Authorised Transaction Metadata & Analyse Patterns
* **Method & Endpoints:**
  * `POST /api/v1/fraudsense/transactions` (ingests pseudonymized/synthetic batch)
  * `POST /api/v1/fraudsense/analyze` (triggers on-demand pattern/cohort evaluation window)
  * `GET /api/v1/fraudsense/scores` (`?account_pseudonym=&min_score=70&cursor=`)
  * `GET /api/v1/fraudsense/cases` & `POST /api/v1/fraudsense/cases/{case_id}/feedback`
* **Authentication & Permissions:** API Key (`fraudsense:ingest`) for `/transactions`; JWT (`fraudsense:read`, `fraudsense:review`) for `/analyze`, `/scores`, `/cases`, `/feedback`.
* **Validation:** `amount > 0`; ISO-4217 currency; **hard rejection** if keys/values match raw PAN/CVV/PIN patterns; `is_synthetic` flag explicit.
* **Rate Limiting:** `300 req / min` on `/transactions`; `60 req / min` on `/analyze`.
* **Audit Requirements:** Every analyst feedback submission (`confirmed_fraud_by_analyst`, `false_positive`, `legitimate_exception`) logged immutably to `audit_logs`.
* **Request Body (`POST /transactions`):**
```json
{
  "is_synthetic": true,
  "transactions": [
    {
      "external_tx_ref": "syn_tx_900182",
      "account_pseudonym": "acct_pseud_991a04",
      "beneficiary_pseudonym": "ben_pseud_new_771",
      "amount": 245000.00,
      "currency": "INR",
      "channel": "imps_api",
      "merchant_category": "p2p_transfer",
      "geo_country": "IN",
      "beneficiary_age_hours": 0.4,
      "occurred_at": "2026-12-25T17:43:00Z"
    }
  ]
}
```
* **Response (`202 Accepted`):**
```json
{
  "data": {
    "accepted_count": 1,
    "status": "queued_for_ml_scoring"
  },
  "meta": { "request_id": "req-050" },
  "error": null
}
```
* **Anomaly Score & Case Response (`GET /fraudsense/scores`):**
```json
{
  "data": [
    {
      "transaction_id": "tx-8821",
      "external_tx_ref": "syn_tx_900182",
      "account_pseudonym": "acct_pseud_991a04",
      "anomaly_risk_score": 84.2,
      "label": "high_risk_anomaly_requires_review",
      "confirmed_fraud": false,
      "model_version": "fraudsense-iforest-gbdt-v1.2.0",
      "explanation": {
        "top_features": [
          { "feature": "amount_zscore_30d", "value": 4.9, "contribution": "+31.4" },
          { "feature": "beneficiary_age_hours", "value": 0.4, "contribution": "+24.0" },
          { "feature": "bankshield_recent_auth_risk", "value": 78.5, "contribution": "+18.8" }
        ]
      }
    }
  ],
  "meta": { "request_id": "req-051", "pagination": { "cursor": null, "has_more": false, "limit": 25 } },
  "error": null
}
```
* **Feedback Request (`POST /cases/{case_id}/feedback`):**
```json
{
  "disposition": "false_positive",
  "rationale": "Verified scheduled quarterly vendor settlement via out-of-band treasury confirmation."
}
```

---

### 12.8 SecureBank Auditor Endpoints (`/api/v1/auditor`)

#### 1. Create Security Audit Jobs & Retrieve Findings / Dependency Reports
* **Method & Endpoints:**
  * `POST /api/v1/auditor/jobs` (multipart SBOM/lockfile upload OR JSON container image/domain TLS target)
  * `GET /api/v1/auditor/jobs/{job_id}`
  * `GET /api/v1/auditor/findings/cves` (`?severity=&kev_only=true&asset_id=&cursor=`)
  * `GET /api/v1/auditor/reports/dependencies` (`?asset_id=&job_id=`)
  * `GET /api/v1/auditor/findings/misconfigurations` (`?scanner=bandit|trivy_config|tls&cursor=`)
* **Authentication & Permissions:** JWT or CI/CD API Key (`auditor:scan`, `auditor:read`).
* **Validation:** File size ≤ 20 MB; OCI image ref validated (`^[a-z0-9./:_-]+$`); domain TLS checks require verified domain ownership.
* **Rate Limiting:** `20 audit jobs / hour` per org.
* **Audit Requirements:** Job trigger and artifact SHA-256 checksum recorded in `audit_logs`.
* **Request Body (`POST /jobs` JSON mode):**
```json
{
  "asset_id": "ast-core-api-01",
  "job_type": "container_image",
  "target_ref": "registry.fintrust-nbfc.in/core-banking/api:2026.12.1"
}
```
* **Response (`202 Accepted`):** `{ "data": { "job_id": "scn-sba-4012", "status": "queued", "scanners": ["trivy", "osv"] }, "meta": {...}, "error": null }`
* **CVE Findings Response (`GET /findings/cves`):**
```json
{
  "data": [
    {
      "id": "vul-sba-774",
      "cve_id": "CVE-2025-12345",
      "package_name": "cryptography",
      "installed_version": "41.0.1",
      "fixed_version": "42.0.5",
      "cvss_score": 8.6,
      "is_kev_listed": true,
      "severity": "critical",
      "priority_score": 94.0,
      "remediation_text": "Upgrade package cryptography to >= 42.0.5 and rebuild container base image."
    }
  ],
  "meta": { "request_id": "req-060", "pagination": { "cursor": null, "has_more": false, "limit": 25 } },
  "error": null
}
```

---

### 12.9 Central Intelligence Hub Endpoints (`/api/v1/intelligence`)

#### 1. Correlate Security Events, Retrieve Threat Intel, AI Summary & Posture
* **Method & Endpoints:**
  * `POST /api/v1/intelligence/correlate` (runs targeted correlation sweep for an asset/actor/window)
  * `GET /api/v1/intelligence/threat-intel` (`?ioc_type=ip|domain|cve&value=...`)
  * `GET /api/v1/intelligence/investigations/{incident_id}/summary`
  * `GET /api/v1/intelligence/risk-posture` (`?window=30d`)
* **Authentication & Permissions:** JWT Bearer; `intelligence:read` (`GET`), `intelligence:correlate` (`POST`).
* **Validation:** `window_hours` between `1` and `168`; strict IP/domain/CVE format check on `threat-intel`.
* **Rate Limiting:** `30 req / min` (`POST /correlate` limited to `5 req / min`).
* **Audit Requirements:** On-demand correlation and AI summary generation logged with model/template source tag.
* **Request Body (`POST /correlate`):**
```json
{
  "asset_id": "ast-core-api-01",
  "window_hours": 24,
  "auto_create_incident": false
}
```
* **Response (`200 OK` — `GET /investigations/{incident_id}/summary`):**
```json
{
  "data": {
    "incident_id": "inc-2026-0041",
    "summary_source": "grounded_llm_with_citations",
    "status_disclaimer": "Correlated signals indicate elevated risk requiring analyst verification; not an automated confirmation of breach.",
    "narrative": "Within a 24h window, LeakWatch flagged corporate email exposure (exp-901), BankShield detected impossible travel on linked test account acct_pseud_991a04 (alt-bs-4412), and API Guardian reported BOLA on /v1/accounts/{id} (vul-ag-118).",
    "cited_evidence_ids": ["exp-901", "alt-bs-4412", "vul-ag-118"],
    "recommended_next_steps": [
      "Revoke active sessions and force credential reset for acct_pseud_991a04",
      "Restrict staging API access and remediate API1:2023 ownership check",
      "Inspect FraudSense transactions for acct_pseud_991a04 over last 24h"
    ]
  },
  "meta": { "request_id": "req-070" },
  "error": null
}
```

---

### 12.10 Incident Response & Remediation Endpoints (`/api/v1/incidents` & `/api/v1/remediation-tasks`)

#### 1. Create, List, Assign, Update Status, Attach Evidence, and Close Incident
* **Method & Endpoints:**
  * `POST /api/v1/incidents`
  * `GET /api/v1/incidents` (`?status=&priority=&assigned_to=&cursor=`)
  * `GET /api/v1/incidents/{incident_id}`
  * `PATCH /api/v1/incidents/{incident_id}/assign`
  * `PATCH /api/v1/incidents/{incident_id}/status`
  * `POST /api/v1/incidents/{incident_id}/evidence` (JSON ref or multipart attachment ≤ 10 MB)
  * `POST /api/v1/incidents/{incident_id}/close`
  * `GET/POST/PATCH /api/v1/remediation-tasks`
* **Authentication & Permissions:** JWT Bearer; `incidents:read` (`GET`), `incidents:write` (`POST`, `PATCH /status`, `POST /evidence`), `incidents:assign` & `incidents:close` (`security_lead`, `org_owner`).
* **Validation:** Optimistic locking via `expected_version`; closing requires `closing_disposition` enum + `resolution_summary >= 20` chars.
* **Rate Limiting:** `60 req / min`.
* **Audit Requirements:** Every assignment, state change, evidence upload (with SHA-256), and closure emitted to `audit_logs`.
* **Request Body (`POST /incidents/{incident_id}/close`):**
```json
{
  "expected_version": 4,
  "closing_disposition": "true_positive_contained",
  "resolution_summary": "Confirmed test account token replay attempt; sessions revoked, password reset enforced, and BOLA authorization patch deployed to staging."
}
```
* **Response (`200 OK`):**
```json
{
  "data": {
    "id": "inc-2026-0041",
    "incident_number": "INC-2026-0041",
    "status": "closed",
    "closing_disposition": "true_positive_contained",
    "closed_at": "2026-12-25T18:10:00Z",
    "version": 5
  },
  "meta": { "request_id": "req-080" },
  "error": null
}
```
* **Status & Error Codes:** `200`, `201`, `400 INVALID_STATE_TRANSITION`, `409 VERSION_CONFLICT`, `422 MISSING_DISPOSITION`.

---

### 12.11 Reports, Notifications, Integrations, Assets, Admin & WebSockets

* **Reports (`/api/v1/reports`):**
  * `POST /api/v1/reports` (`report_type`, `format: pdf|json|csv`, `date_from`, `date_to`, `include_synthetic: false`) → `202 Accepted` with `report_id`.
  * `GET /api/v1/reports/{report_id}/export` → `200 OK` returning `{ "download_url": "https://s3.../presigned?...", "expires_in_seconds": 300, "sha256": "..." }` (logged to `audit_logs`).
  * `GET /api/v1/reports/history` → Paginated list of previously generated reports (`reports:read`).
* **Assets (`/api/v1/assets`):**
  * `GET/POST /api/v1/assets`, `GET/PATCH/DELETE /api/v1/assets/{asset_id}`, `GET /api/v1/assets/attack-surface` (`assets:read`, `assets:write`).
* **Notifications (`/api/v1/notifications`):**
  * `GET /api/v1/notifications`, `PATCH /api/v1/notifications/{id}/read`, `POST /api/v1/notifications/read-all`, `GET/PUT /api/v1/notifications/preferences`.
* **Integrations (`/api/v1/integrations`):**
  * `GET/POST /api/v1/integrations`, `PATCH/DELETE /api/v1/integrations/{id}`, `POST /api/v1/integrations/{id}/test` (write-only secrets; masked in responses).
* **Audit & Admin (`/api/v1/audit-logs`, `/api/v1/admin`):**
  * `GET /api/v1/audit-logs` (tenant-scoped immutable audit log export for `org_owner`/`auditor_readonly`).
  * `GET/PATCH /api/v1/admin/tenants`, `GET /api/v1/admin/system-health` (`platform_super_admin` ONLY; aggregate counts/health only).
* **WebSocket Live Stream (`/ws/v1/live-events`):**
  * Handshake via `POST /api/v1/auth/ws-ticket` (returns single-use 30s opaque ticket bound to `user_id + org_id`) → connect `wss://.../ws/v1/live-events?ticket=...`. Server pushes `{"type": "threat_alert" | "notification" | "scan_progress", "payload": {...}}`.

---

### 12.12 Proposed External Provider Integration Contracts

> [!WARNING]
> **Unverified External Contracts:** The integration payloads below represent **proposed adapter interfaces** inside CYBERSHIELD AI's backend connector layer. Exact upstream authentication headers, quotas, and response JSON structures of third-party vendors must be validated against official vendor documentation and sandbox keys during Phase 3 / Phase 6 implementation.

| External Adapter | Direction | Proposed Internal Contract Interface | Privacy & Error Guarantee |
|---|---|---|---|
| **Breach Metadata Provider (e.g., HIBP Enterprise Domain API)** *(Proposed Contract)* | Outbound Pull | `BreachFeedAdapter.fetch_domain_exposures(domain: str, since: date) -> list[SanitizedExposureDTO]` | Strips any password/hash attribute immediately in adapter before returning `SanitizedExposureDTO`. |
| **OSV Vulnerability API** *(Proposed Contract)* | Outbound Query | `VulnDBAdapter.query_package(ecosystem: str, name: str, version: str) -> list[CVEAdvisoryDTO]` | Local Redis cache (`TTL 6h`) + circuit breaker (`open` after 5 consecutive failures). |
| **NVD & CISA KEV Sync** *(Proposed Contract)* | Scheduled Sync | `KEVCatalogSync.sync_catalog() -> int` | Local mirror table in PostgreSQL/Redis so scan workers never depend synchronously on external NVD rate limits. |
| **IP Reputation Feed (e.g., AbuseIPDB / OTX)** *(Proposed Contract)* | Outbound Query | `ThreatIntelAdapter.lookup_ip(ip: IPv4Address) -> IPReputationDTO` | Cached in Redis `TTL 1h`; gracefully degrades (`confidence_score=null`) on upstream timeout `> 1.5s`. |
| **LLM Summarizer Adapter (Optional)** *(Proposed Contract)* | Outbound Inference | `BriefGenerator.summarize(sanitized_incident_json) -> GroundedBriefDTO` | Receives redacted IDs/summaries only; falls back automatically to deterministic Jinja2 template on disabled/timeout state. |

---

## 13. AI and Machine Learning Architecture

CYBERSHIELD AI embeds a production-grade, auditable machine learning subsystem supporting **BankShield** (authentication anomaly detection) and **FraudSense AI** (transaction anomaly detection), plus grounded LLM-assisted incident summarization in the **Central Intelligence Hub**.

### 13.1 Core Epistemic Principle: Anomaly Detection ≠ Confirmed Fraud
> [!IMPORTANT]
> **Critical Distinction:** Statistical and ML anomaly detectors measure **behavioral deviation from baseline distributions** ($P(x \mid \text{normal})$ is low). An unusual transaction—such as a legitimate corporate treasury transfer or an analyst traveling internationally—produces a high anomaly score without being fraud. Therefore:
> 1. ML models emit **Anomaly Scores (`0.00–1.00`)** and **Explainable Feature Drivers**, never "Confirmed Fraud".
> 2. **Confirmed Fraud / True Positive** status may ONLY be assigned by an authorised human analyst (`fraud_analyst`, `security_lead`, `org_owner`) after investigation and out-of-band verification.

---

### 13.2 Data Collection, Privacy & Synthetic Dataset Strategy

#### Data Collection & Preprocessing
* **Strict Metadata Boundary:** ML feature pipelines consume only pseudonymized identifiers (`actor_ref`, `account_pseudonym`, `beneficiary_pseudonym`), numeric amounts, ISO timestamps, channel categories, GeoIP ASN/country codes, and hashed device fingerprints—never plaintext passwords, raw PANs, or unmasked customer PII.
* **Preprocessing Pipeline (`scikit-learn` `ColumnTransformer`):**
  1. Missing value handling: Explicit missingness indicator flags (`beneficiary_age_missing = 1`) + median/mode imputation fit **strictly on training splits** (zero data leakage).
  2. Monetary normalization: Log1p transform (`log1p(amount_in_base_currency)`) + `RobustScaler` (resistant to extreme tail outliers).
  3. Cyclical time encoding: `sin(2π·hour/24)`, `cos(2π·hour/24)`, `is_weekend`, `is_local_night_hour`.
  4. Categorical encoding: Frequency encoding / smoothed target encoding (for supervised GBDT) with explicit `<UNK>` bucket for unseen ASNs/channels.

#### Synthetic Dataset Generation (Initial Development & Benchmarking)
Because real banking transaction datasets carry strict privacy/NDA barriers during initial product engineering, Phase 1–5 training and evaluation rely on a deterministic, seed-reproducible **Synthetic Telemetry Generator**:
* **Normal Baseline Cohort:** Generates multi-persona synthetic accounts (`retail_salaried`, `high_net_worth`, `merchant_payout`, `nbfc_treasury`) with realistic log-normal transaction amounts, diurnal rhythms, recurring beneficiaries, and consistent GeoIP/device bindings over 90 simulated days.
* **Injected Threat & Anomaly Scenarios (~1.5%–3.0% prevalence to model realistic class imbalance):**
  1. *Account Takeover Burst:* Unseen ASN/device + impossible travel followed within 15m by high-value transfer to newly added beneficiary.
  2. *Structuring / Smurfing:* Rapid repeated transfers just below regulatory reporting bands within 2h windows.
  3. *Dormant Reactivation:* Account silent > 45 days suddenly executing high-velocity outbound transfers.
  4. *Credential Stuffing:* Distributed low-success bursts across multiple `actor_ref` tokens from rotating datacenter ASNs.
* All generated rows carry `is_synthetic = true` and remain segregated from production customer baselines.

---

### 13.3 Feature Engineering Specification

| Engine | Feature Name | Computation Window | Intuition / Threat Signal |
|---|---|---|---|
| **BankShield** | `failed_logins_15m`, `failed_logins_24h` | Rolling `15m`, `24h` | Brute-force & credential stuffing bursts |
| **BankShield** | `geodesic_velocity_kmh` | Since last successful auth | Impossible travel (`> 900 km/h`) |
| **BankShield** | `is_unseen_device_30d`, `is_unseen_asn_30d` | `30d` entity history | New device / anomalous network egress |
| **BankShield** | `device_account_fanout_1h` | Rolling `1h` across org | Single device probing many accounts |
| **BankShield** | `ip_reputation_score` | Threat intel cache | Known proxy/Tor/botnet egress |
| **FraudSense** | `amount_zscore_user_30d`, `amount_mad_ratio_30d` | `30d` account baseline | Sudden abnormal amount spike vs. user habit |
| **FraudSense** | `tx_velocity_1h`, `tx_amount_sum_24h_ratio` | `1h`, `24h` vs. `30d` avg | Rapid draining / structuring burst |
| **FraudSense** | `beneficiary_age_hours` | Time since first seen | Transfer immediately to freshly added payee |
| **FraudSense** | `beneficiary_fan_in_24h` | `24h` across org accounts | Mule account receiving funds from multiple compromised accounts |
| **Cross-Engine** | `recent_bankshield_max_risk_6h` | `6h` prior to transaction | Links upstream login anomaly directly to financial transfer |

---

### 13.4 Model Evaluation & Comparative Selection

| Candidate Algorithm | Role & Target Use Case | Input Features | Output | Why Selected / Rejected | Key Advantages | Key Limitations | Primary Evaluation Metrics |
|---|---|---|---|---|---|---|---|
| **Isolation Forest** *(Scikit-learn)* | **Selected (Phase 2 & 5 Unsupervised Baseline)** for BankShield & FraudSense cold-start anomaly detection | Numeric & encoded behavioral features (12–20 dims) | Anomaly score `[-1, 1]` calibrated via percentile/sigmoid to `[0, 1]` | Works immediately on unlabeled/synthetic & early-tenant data without requiring verified fraud labels | Fast `O(n log ψ)` inference (`< 3ms`), low memory, handles high-dim outliers cleanly | Struggles with complex local density clusters; unsupervised score lacks direct probability calibration | `PR-AUC`, `ROC-AUC`, `Recall@FPR=1%`, `FPR` |
| **Local Outlier Factor (LOF)** *(Scikit-learn)* | **Evaluated (Benchmark Comparator)** for local cohort density anomalies | Scaled numeric behavioral vectors (≤ 15 dims) | Local density outlier factor | Rejected for real-time primary inference (`novelty=True` scales poorly `O(n)` distance scans on large baselines); kept optionally for offline batch cohort clustering | Captures multi-modal local clusters (e.g., distinct customer segments) missed by global splits | High inference latency & memory footprint at scale; sensitive to curse of dimensionality | `PR-AUC`, `F1@top-k`, Inference `p95 ms` |
| **Random Forest Classifier** *(Scikit-learn)* | **Evaluated (Supervised Benchmark)** once analyst feedback labels accumulate (`≥ 500` labeled anomalies) | Full engineered feature vector + missingness flags | Calibrated anomaly probability `[0, 1]` | Strong interpretable supervised baseline & sanity benchmark against GBDT | Resistant to overfitting, native feature importances, simple hyperparameter tuning | Larger model artifact size & slower inference than shallow boosted trees; poor extrapolation on extreme continuous ranges | `PR-AUC`, `F1`, `Precision`, `Recall`, `Brier Score` |
| **Gradient Boosting (XGBoost / LightGBM / HistGBDT)** | **Selected (Phase 5+ Supervised Champion)** when labeled analyst feedback + synthetic hard negatives exist | Tabular features + cross-engine risk signals | Calibrated probability `[0, 1]` + exact TreeSHAP values | Achieves highest `PR-AUC` on imbalanced tabular fraud/auth data with native missing-value routing | Superior accuracy on non-linear feature interactions, sub-5ms inference, exact `TreeSHAP` explainability | Requires representative labeled positives/negatives; vulnerable to label leakage or covariate shift if unmonitored | `PR-AUC` (primary), `F1`, `Recall@FPR<=2%`, `ROC-AUC` |
| **Autoencoder (PyTorch/MLP)** *(Justified Conditional)* | **Post-MVP / Conditional V2** for dense multi-step session sequence reconstruction | Normalized sequence/embedding features (`> 40 dims`) | Reconstruction MSE mapped to anomaly percentile | **Deferred from MVP** because tabular GBDT + Isolation Forest consistently outperform deep autoencoders on tabular financial metadata with far lower ops/explainability cost; justified only if long raw sequence telemetry is introduced in V2 | Captures subtle non-linear multi-feature manifold relationships | Harder to explain to regulators/analysts; higher training/tuning complexity and drift sensitivity | `PR-AUC`, `Reconstruction Error Percentile`, `FPR` |

#### Required Imbalanced-Dataset Metric Targets (Synthetic Benchmark & Pilot Gates)
Because real-world threats/fraud represent `< 1%–3%` of volume, raw **Accuracy is explicitly rejected** as misleading. Models must meet promotion gates on stratified time-ordered holdout sets:
* **PR-AUC (Area Under Precision-Recall Curve):** Primary ranking metric (`≥ 0.72` on synthetic validation benchmark).
* **Recall at Fixed `FPR ≤ 2%`:** Measures attack capture rate under acceptable analyst alert workload (`≥ 0.78`).
* **F1 Score & Precision at Operational Threshold (`score ≥ 70`):** Ensures surfaced High-tier alerts stay actionable (`Precision ≥ 0.70`).
* **ROC-AUC:** Secondary global separability check (`≥ 0.90`).

---

### 13.5 Hybrid Risk Engine (Deterministic Rules + ML Score) & Explainability

Pure ML models can miss obvious policy violations (e.g., login from a known malicious Tor exit node on day 1), while pure rule engines miss subtle multi-dimensional anomalies. CYBERSHIELD AI uses a **Bounded Hybrid Risk Formula**:

$$\text{RiskScore}_{\text{entity}} = \min\Big(100,\; \text{clip}\big(0.45 \cdot S_{\text{rules}} + 0.40 \cdot S_{\text{ML}} + 0.15 \cdot S_{\text{context}},\; 0,\; 100\big)\Big)$$

Where:
* $S_{\text{rules}} \in [0, 100]$: Maximum / capped additive weight of deterministic rules triggered (e.g., `BS_IMPOSSIBLE_TRAVEL = 75`, `BS_BRUTE_FORCE_BURST = 70`, `FS_NEW_BENEFICIARY_HIGH_RATIO = 65`).
* $S_{\text{ML}} \in [0, 100]$: Calibrated percentile/probability output of Isolation Forest or GBDT (`raw_score × 100`).
* $S_{\text{context}} \in [0, 100]$: Asset criticality (`Tier-1 = 100`, `Tier-2 = 70`, `Tier-3 = 40`) + prior cross-engine risk modifier (e.g., active LeakWatch exposure or recent BankShield alert).
* **Override Safety Guard:** Certain high-confidence deterministic rules (e.g., `>= 20` failed logins in 60s + active KEV exploit) enforce a minimum score floor (`floor = 75`) regardless of ML score so critical rule triggers are never diluted by missing ML history.

#### Explainability Implementation & Documented Limitations
* Every record in `model_predictions` persists `explanation_json` containing the top 5 contributing features computed via **TreeSHAP** (for GBDT/RF) or **Depth-Based Path Feature Attribution / Permutation Baseline Delta** (for Isolation Forest), translated into human-readable analyst badges (e.g., `"Transaction amount is 4.9σ above 30-day median (+31 pts)"`).
* **Documented Model Limitations:**
  1. *Cold-Start Blindness:* Newly onboarded accounts (`< 5` historical events) lack reliable personal baselines and fall back onto peer-group/cohort priors with wider uncertainty.
  2. *Synthetic Domain Gap:* Initial synthetic-trained models capture structural anomaly archetypes accurately but require tenant-specific threshold calibration during onboarding shadow mode before production alerting.
  3. *Adversarial Evasion:* Attackers splitting transfers below velocity thresholds ("low-and-slow") can evade single-event rules, requiring 24h–7d Hub correlation rules.

---

### 13.6 Training, Deployment, Versioning, Monitoring & Drift Pipeline
1. **Training & Validation:** Time-ordered split (70% train / 15% validation / 15% out-of-time test—never random K-fold on time-series telemetry to avoid temporal leakage). Artifacts exported via `joblib` + SHA-256 digest to S3 and registered in `model_versions` (`deployment_stage = 'staged'`).
2. **Shadow / Canary Rollout:** New models deploy in `shadow` mode alongside current champion (`deployment_stage = 'shadow'`), logging predictions without triggering user alerts until `FPR` and latency match gates (`inference_ms <= 25ms`).
3. **Drift & Performance Monitoring:** Daily scheduled worker computes **Population Stability Index (PSI)** across key input features and prediction score distributions against training baseline:
   * `PSI < 0.10`: Stable.
   * `0.10 ≤ PSI < 0.25`: Moderate shift — alert ML/Platform ops.
   * `PSI ≥ 0.25` OR analyst-labeled `FPR > 15%` over 7 days: Triggers automated **Retraining Recommendation** (`M-19` Platform Admin console), pulling verified `model_predictions.analyst_feedback` labels alongside synthetic anchors while preserving human promotion approval.

---

## 14. Security Architecture & Regulatory Alignment

Security is the foundational product requirement of CYBERSHIELD AI. The platform enforces defense-in-depth across identity, multi-tenancy, infrastructure, and operational processes, **strictly prohibited from executing offensive hacking, unauthorised access, credential harvesting, or live exploitation against real banking systems.**

### 14.1 Platform Security Controls

| Security Domain | Implemented Architectural Controls | Verification & Standard Alignment |
|---|---|---|
| **Authentication & Passwords** | **Argon2id** (`memory=64MB, iterations=3, parallelism=4`); min 12-char passphrases checked against offline breached-password list; constant-time verification; account lockout after 5 failures with exponential backoff. | OWASP ASVS V2.1 / V2.4 |
| **Multi-Factor Authentication** | Mandatory **TOTP (RFC 6238)** with KMS-encrypted shared secrets and 10 Argon2id-hashed single-use backup codes for privileged roles (`org_owner`, `org_admin`, `security_lead`, `platform_super_admin`). WebAuthn/FIDO2 slated for Post-MVP. | OWASP ASVS V2.8 |
| **JWT & Session Management** | Asymmetric **EdDSA / RS256** short-lived access JWT (`15 min`) in memory; opaque high-entropy refresh tokens (`7 days`) in `HttpOnly; Secure; SameSite=Strict` cookies tracked in `user_sessions` with **token-family reuse detection** (replay revokes entire family + emits critical alert). Instant revocation via Redis `token_version`. | OWASP ASVS V3.2 / V3.5 |
| **RBAC & Least Privilege** | Fine-grained `role -> permissions` evaluated on every endpoint dependency (`Depends(require_permission(...))`); zero privilege escalation (`org_admin` cannot grant `org_owner`); strict separation of `platform_super_admin` from tenant telemetry rows. | OWASP API5:2023 (BFLA) |
| **Multi-Tenant Isolation** | Dual-layer defense: (1) Application context binds `organization_id` exclusively from verified JWT/API-key claims (ignoring client org headers/body spoofing), (2) PostgreSQL `FORCE ROW LEVEL SECURITY` blocks cross-tenant queries even on developer query bugs, (3) S3 key prefixes + OpenSearch filtered aliases per tenant. | OWASP API1:2023 (BOLA) |
| **Encryption in Transit & At Rest** | External & internal service hops enforce **TLS 1.3** (min TLS 1.2) + HSTS (`max-age=63072000; includeSubDomains`). RDS, EBS, Redis, OpenSearch, and S3 encrypted at rest via **AWS KMS**. Connector credentials & TOTP secrets receive secondary **AES-256-GCM envelope encryption**. | NIST CSF PR.DS-01 / PR.DS-02 |
| **Secrets Management** | Zero secrets in Git, Dockerfiles, or env templates. Production secrets injected dynamically via **AWS Secrets Manager / IAM Task Roles**, rotated on 90-day policy. Scoped tenant ingestion keys stored strictly as SHA-256 digests (`key_prefix` displayed only). | NIST SSDF PW.4 |
| **API Rate Limiting & Abuse** | Redis sliding-window & token-bucket limiters tiered by IP (unauthenticated auth routes), user ID, and tenant ingestion quota; returns `429` + `Retry-After`. Request body size limits (`<= 2MB` JSON, `<= 20MB` multipart uploads). | OWASP API4:2023 |
| **Input Validation & Injection** | Strict **Pydantic v2** schemas with `extra="forbid"`, parameterized SQLAlchemy queries (zero string-interpolated SQL), safe YAML loading (`yaml.safe_load`), subprocess invocation strictly `shell=False` with regex-validated arguments. | OWASP A03:2021 Injection |
| **XSS, CSRF & Security Headers** | React automatic escaping + zero `dangerouslySetInnerHTML`; strict **CSP** (`default-src 'self'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`. Cookie refresh/state endpoints protected by `SameSite=Strict` + `X-CSRF-Token` validation. | OWASP ASVS V5 / V14 |
| **SSRF Protection (Critical)** | **API Guardian & Webhook Probes** enforce: (1) verified domain ownership gate, (2) pre-request DNS resolution pinning, (3) hard blocklist on loopback (`127.0.0.0/8`, `::1`), RFC1918 private (`10/8`, `172.16/12`, `192.168/16`), link-local/cloud metadata (`169.254.0.0/16`), and multicast ranges, (4) disabled HTTP redirects to unverified hosts, (5) isolated egress proxy subnet. | OWASP A10:2021 / API7:2023 |
| **Secure File Uploads** | SBOMs, OpenAPI specs, and Incident Evidence undergo size checks, extension allowlisting, magic-byte/MIME validation, remote `$ref` stripping, and storage inside non-executable S3 buckets served only via `Content-Disposition: attachment` signed URLs. | OWASP ASVS V12 |
| **Data Minimization & Privacy** | Ingestion gateway explicitly rejects raw `password`, `pan`, `cvv`, `pin` keys/patterns; LeakWatch stores exposure metadata indicators only; end-user identities pseudonymized via salted HMAC `actor_ref`. | DPDPA Data Minimization Principle |
| **Audit Logging & Backups** | Hash-chained append-only `audit_logs` (`prev_hash` → `entry_hash` SHA-256 chain) protected by PostgreSQL trigger rejecting `UPDATE`/`DELETE`. Encrypted WAL + cross-AZ backups tested quarterly. | NIST CSF DE.CM / PR.IP-4 |

---

### 14.2 Standards Alignment Matrix
* **OWASP Top 10 (2021):** Mitigates A01 Broken Access Control (RLS + RBAC), A02 Cryptographic Failures (TLS 1.3 + Argon2id + KMS), A03 Injection (ORM + Pydantic + `shell=False`), A04 Insecure Design (STRIDE + ownership gates), A05 Security Misconfiguration (hardened containers + headers), A07 Auth Failures (MFA + family rotation), A08 Integrity Failures (signed images + SBOM audit), A09 Logging Failures (hash-chained `audit_logs`), A10 SSRF (egress firewall + IP blocklist).
* **OWASP API Security Top 10 (2023):** Direct controls covering API1 (BOLA), API2 (Broken Auth), API3 (Broken Object Property Level Authorization via strict Pydantic response models), API4 (Unrestricted Resource Consumption), API5 (BFLA), API7 (SSRF), API8 (Security Misconfiguration), API9 (Improper Inventory), API10 (Unsafe Consumption of APIs via timeouts & circuit breakers).
* **NIST CSF 2.0 & NIST SSDF (SP 800-218):** Maps across Govern, Identify (`assets`), Protect (`auth/encryption`), Detect (`5 engines + Hub`), Respond (`incidents`), Recover (`backups/DR`), and SSDF CI/CD gates (`Bandit`, `Trivy`, signed artifacts).
* **CVSS v3.1 / v4.0:** Standardized severity calibration (`0.0–10.0`) combined with CISA KEV exploitability context.

---

### 14.3 Indian Legal & Regulatory Considerations (DPDPA 2023 & CERT-In Directions)

> [!CAUTION]
> **Legal Disclaimer & Verification Gate:** The guidance below summarizes engineering design alignment with Indian regulatory frameworks as understood at design time. It is **not legal advice**. Before commercial onboarding of Indian banks, NBFCs, or enterprise tenants, qualified Indian cybersecurity & privacy legal counsel must verify statutory applicability, exact Data Processing Agreements (DPAs), and breach reporting obligations.

| Regulatory Area | Statutory / Regulatory Context *(Requires Legal Verification)* | Engineering Capability Built into CYBERSHIELD AI *(Recommended Technical Practice)* |
|---|---|---|
| **Digital Personal Data Protection Act (DPDPA), 2023** | Distinguishes **Data Fiduciary** (enterprise customer deciding purpose/means of processing customer data) from **Data Processor** (CYBERSHIELD AI SaaS processing telemetry strictly on customer instructions). Mandates lawful purpose limitation, data minimization, reasonable security safeguards against personal data breaches, erasure upon purpose fulfillment, and breach intimation duties to the Data Protection Board & affected Data Principals (subject to notified Rules). | **Technical Safeguards:** (1) Pseudonymized `actor_ref` ingestion minimizing direct personal data exposure; (2) Rejection of unnecessary PII/PCI fields at API edge; (3) Tenant-configurable retention & hard cryptographic erasure workflow upon offboarding; (4) Encryption at rest/transit + RLS; (5) Incident Response workflow capturing exact timeline and evidence to support the customer (Data Fiduciary) if a statutory breach notification is triggered. *Legal Verification Needed:* Confirm exact SLA clauses in B2B DPA, cross-border transfer restrictions (if any external LLM/feed leaves India), and Data Principal erasure exemptions for security audit logs. |
| **CERT-In Directions (28 April 2022, under Sec 70B of IT Act, 2000)** | Directs covered entities (including service providers, data centers, intermediaries, financial/enterprise entities) to: (1) Synchronize all ICT system clocks to **NTP servers of NIC or NPL** (or traceable accurate time source), (2) Enable and securely retain ICT system logs for a **rolling period of 180 days within Indian jurisdiction** (or accessible as mandated), and (3) Report specified cyber incidents to CERT-In within **6 hours** of noticing or being brought to notice of such incidents. | **Technical Safeguards:** (1) Deploy infrastructure in AWS **`ap-south-1` (Mumbai)** with Chrony/NTP synchronized clocks (`UTC` storage, `IST` presentation); (2) Enforce minimum `180-day` default retention floor on `audit_logs` and configurable `>= 180-day` hot/warm retention on `security_events` inside Indian region storage; (3) Include a **"CERT-In 6-Hour Triage Timer & Export Pack"** indicator inside `M-12` Incident Response Center for P1 confirmed incidents to help customer SOC teams meet reporting windows rapidly. *Legal Verification Needed:* Verify whether CYBERSHIELD AI itself qualifies as a covered "service provider" requiring direct entity registration/POC designation with CERT-In and verify exact NIC/NPL NTP peering requirements for cloud VPCs. |
| **Sectoral Financial Guidance (RBI / SEBI Baseline Awareness — Assumption)** | Regulated Indian banks/NBFCs/payment aggregators operate under RBI IT Governance, Cyber Security Framework, and Payment Data Localization guidelines. | **Technical Safeguards:** Regional residency in `ap-south-1`, immutable audit trails, non-intrusive read/webhook ingestion, and compliance evidence exports. *Legal Verification Needed:* Customer-specific RBI audit/VAPT & data localization sign-offs prior to bank production integration. |

---

## 15. Threat Modelling (STRIDE)

The STRIDE analysis below evaluates threats against the **CYBERSHIELD AI platform itself** to guarantee the defensive product cannot become an attack pivot into customer environments.

| Threat ID | STRIDE Category | Threat Scenario | Attack Surface | Impact | Likelihood | Mitigation Controls | Residual Risk |
|---|---|---|---|---|---|---|---|
| **TM-01** | **Spoofing** | Attacker replays stolen refresh token or forges JWT to impersonate an `org_owner` | `/api/v1/auth/*`, WebSocket handshake | Critical | Medium | EdDSA/RS256 signature validation, 15m access JWT TTL, rotating `HttpOnly` refresh cookies with family reuse detection revoking entire session tree, mandatory TOTP MFA for privileged roles, opaque 30s WS tickets. | Low |
| **TM-02** | **Spoofing / Elevation** | Compromised ingestion API key used to inject fake alerts or access read endpoints | `/api/v1/bankshield/events`, `/fraudsense/transactions` | High | Medium | Scoped API keys (`bankshield:ingest` cannot read incidents or modify org settings), SHA-256 hashed key storage, per-key rate limits, quick key revocation in `M-18`. | Low |
| **TM-03** | **Tampering / Info Disclosure** | Cross-tenant data leak via missing `WHERE organization_id = ...` query bug (BOLA) | All REST `GET/PATCH` endpoints, PostgreSQL | Critical | Medium | Defense-in-depth: `organization_id` derived solely from verified token + mandatory PostgreSQL `FORCE ROW LEVEL SECURITY` policies + automated cross-tenant CI test suite. | Very Low |
| **TM-04** | **Tampering (SSRF)** | Malicious user registers `http://169.254.169.254` or internal VPC IP as an API Guardian scan target or Webhook URL to steal cloud IAM credentials | API Guardian (`M-08`), Integrations (`M-16`) | Critical | High | Verified domain ownership gate, DNS resolution pinning rejecting private/loopback/link-local CIDRs, isolated scanner subnet with no IAM metadata route (`IMDSv2 hop limit = 1` + blocked metadata IP), no HTTP redirects. | Low |
| **TM-05** | **Tampering / RCE** | Crafted malicious OpenAPI YAML, SBOM JSON, or container tag triggers RCE in SecureBank Auditor (`trivy` / `bandit` subprocess) | Auditor Upload (`M-10`), API Guardian Importer | Critical | Medium | `yaml.safe_load`, strict OCI tag regex, `subprocess.run(..., shell=False)`, non-root read-only container workers with resource ulimits and ephemeral scratch disk. | Low |
| **TM-06** | **Repudiation** | Rogue admin deletes `audit_logs` or alters incident evidence after unauthorized scan or data export | PostgreSQL `audit_logs`, S3 Evidence | High | Low | PostgreSQL `BEFORE UPDATE OR DELETE` trigger blocking modifications, SHA-256 hash chaining (`prev_hash` → `entry_hash`), S3 Object Lock (`COMPLIANCE` / `GOVERNANCE`) on evidence artifacts. | Very Low |
| **TM-07** | **Information Disclosure** | Prompt injection hidden inside ingested User-Agent or URL string tricks LLM Summarizer into leaking system prompt or cross-context instructions | Central Intelligence AI Summarizer (`M-11`) | Medium | Medium | Sanitized JSON input wrapping, length truncation, strict output schema validation verifying cited evidence IDs exist in current incident, optional deterministic template-only mode. | Low |
| **TM-08** | **Information Disclosure** | Sensitive end-customer passwords or card PANs accidentally forwarded to BankShield/LeakWatch/FraudSense and stored in logs/DB | Ingestion APIs, LeakWatch adapter, Application logs | Critical | Medium | Edge Pydantic privacy filter dropping/rejecting prohibited keys (`password`, `pan`, `cvv`) and Luhn-matched 13–19 digit strings; log scrubber middleware masking bearer tokens & PII before stdout. | Low |
| **TM-09** | **Denial of Service** | Flood of telemetry events from one noisy tenant exhausts database connections or worker queues, starving other tenants | Ingestion Gateway, Redis Streams, PostgreSQL | High | High | Per-tenant Redis token-bucket rate limits, API `202 Accepted` async buffering, separate worker queues per workload (`ingest` vs. `scans` vs. `notifications`), PgBouncer connection pooling, `statement_timeout`. | Medium-Low |
| **TM-10** | **Elevation of Privilege** | Platform operator (`platform_super_admin`) abuses admin portal to inspect sensitive tenant incident details or transaction patterns | Platform Admin (`M-19`) | High | Low | Dedicated `/admin/*` endpoints query only aggregate telemetry/health tables; tenant payload tables remain RLS-protected from admin role; all admin mutations require hardware/TOTP MFA + IP restriction + audit logging. | Low |

---

## 16. Threat Detection Workflows

All 11 operational detection and response workflows follow a strict pipeline: **Boundary Sanitization → Canonical Normalization → Deterministic + ML Scoring → Deduplication → Human-in-the-Loop Triage**.

### 16.1 Sequence Diagrams for Core Workflows

#### Sequence 1: Suspicious Login & Unusual Device Detection (BankShield)
```mermaid
sequenceDiagram
    autonumber
    participant Client as Tenant App / IdP
    participant API as FastAPI Gateway
    participant Stream as Redis Streams
    participant Norm as Normalizer Worker
    participant ML as BankShield ML + Rules
    participant DB as PostgreSQL (RLS)
    participant WS as Redis Pub/Sub & WS

    Client->>API: POST /api/v1/bankshield/events (X-API-Key)
    API->>API: Validate schema & strip/reject raw passwords
    API->>Stream: XADD stream:events:ingest
    API-->>Client: 202 Accepted (<= 80ms)
    Stream->>Norm: Consume batch (cg:normalizers)
    Norm->>Norm: Map OCSF schema, GeoIP/ASN, IP Threat Intel cache
    Norm->>DB: Batch INSERT security_events + asset lookup
    Norm->>ML: Dispatch normalized auth event
    ML->>DB: Fetch 30d actor_ref baseline (known devices, last geo)
    ML->>ML: Compute geodesic velocity, unseen device, Isolation Forest score
    alt Composite Risk >= 65
        ML->>DB: Upsert threat_alerts (dedup_key) & risk_scores
        ML->>WS: Publish alert event to org:{org_id}:live_stream
        WS-->>Client: Real-time WebSocket toast + email queue
    else Risk < 65
        ML->>DB: Update risk_scores baseline only
    end
```

#### Sequence 2: Authorised API Security Assessment (API Guardian)
```mermaid
sequenceDiagram
    autonumber
    participant Analyst as Security Analyst
    participant API as FastAPI Monolith
    participant Authz as Domain & SSRF Guard
    participant Worker as Sandboxed Scan Worker
    participant Target as Authorised Tenant API
    participant DB as PostgreSQL & Audit Logs

    Analyst->>API: POST /api/v1/api-guardian/scans (authorization_confirmed=true)
    API->>Authz: Verify RBAC + Domain Ownership == verified
    Authz->>Authz: Resolve DNS & block private/metadata CIDRs
    alt Unverified Domain or Private IP
        Authz->>DB: Write SSRF/Unauthorized audit_log
        API-->>Analyst: 403 / 422 Blocked
    else Authorised Target
        API->>DB: Insert scan_jobs (status=queued) + audit_log
        API-->>Analyst: 202 Accepted (scan_id)
        Worker->>Target: Bounded HTTPS requests (<= configured RPS, no redirects)
        Target-->>Worker: Headers, CORS, auth/BOLA test responses
        Worker->>Worker: Redact tokens & map findings to OWASP API Top 10
        Worker->>DB: Persist vulnerabilities & mark scan_jobs=completed
        Worker-->>Analyst: WebSocket completion + notification
    end
```

#### Sequence 3: FraudSense Transaction Anomaly Detection & Analyst Loop
```mermaid
sequenceDiagram
    autonumber
    participant Feed as Authorised / Synthetic Ledger
    participant API as FastAPI FraudSense
    participant Worker as Feature + ML Worker
    participant DB as PostgreSQL (RLS)
    participant Analyst as Fraud Ops Analyst

    Feed->>API: POST /api/v1/fraudsense/transactions
    API->>API: Reject raw PAN/CVV regex & validate fields
    API-->>Feed: 202 Accepted
    Worker->>DB: Insert transactions_metadata (status=pending_scoring)
    Worker->>DB: Query 30d account baseline + BankShield 6h max risk
    Worker->>Worker: Run Rules + Isolation Forest/GBDT + SHAP extractor
    Worker->>DB: Insert model_predictions (explanation_json) & risk_scores
    alt Anomaly Risk >= 70
        Worker->>DB: Create threat_alert ("High Risk Anomaly - Requires Review")
    end
    Analyst->>API: POST /api/v1/fraudsense/cases/{id}/feedback (false_positive / true_fraud)
    API->>DB: Update model_predictions.analyst_feedback + audit_log
```

#### Sequence 4: Cross-Module Correlation & Incident Lifecycle
```mermaid
sequenceDiagram
    autonumber
    participant Engines as Engines (LW, BS, AG, FS, SBA)
    participant Hub as Correlation Worker
    participant AI as AI Brief Generator
    participant DB as PostgreSQL & S3
    participant SOC as SOC Lead / Analyst

    Engines->>DB: Emit normalized threat_alerts & vulnerabilities
    Hub->>DB: Periodic / triggered 24h sliding-window graph join on asset_id/actor_ref
    Hub->>Hub: Match CORR-001 (>= 2 distinct engines, confidence >= 0.75)
    Hub->>DB: Create Incident (status=open, NOT auto-marked confirmed breach)
    Hub->>AI: Send sanitized evidence IDs & timeline metadata
    AI-->>DB: Store grounded ai_investigation_brief (or deterministic fallback)
    SOC->>DB: Claim & transition Open -> Triaging -> Investigating -> Contained
    SOC->>DB: Upload S3 Object-Lock evidence + assign remediation_tasks
    SOC->>DB: Close Incident (mandatory closing_disposition + summary)
```

---

### 16.2 Detailed Specifications for All 11 Workflows

#### Workflow 1: Suspicious Login Detection (`BankShield`)
* **Trigger:** Real-time arrival of `login_success` or `session_created` event on `/api/v1/bankshield/events`.
* **Input Data:** `actor_ref`, `source_ip`, `user_agent`, `device_fingerprint_hash`, `mfa_used`, `occurred_at`, `asset_id`.
* **Processing:** Normalizer resolves GeoIP `(lat, lon, country, asn)` and checks `source_ip` against cached threat intel feeds (`AbuseIPDB`, Tor exit list). Queries Redis/PostgreSQL for prior successful login within 24h.
* **Detection Logic:** Evaluates: (a) Great-circle geodesic velocity (`distance_km / delta_hours > 900 km/h`), (b) known malicious/Tor/anonymizer ASN, (c) login without MFA on privileged asset, and (d) BankShield Isolation Forest vector score.
* **Risk Calculation:** `0.45 * S_rules + 0.40 * S_ML + 0.15 * S_asset_criticality` (example: Impossible travel `75` + ML `87` + Tier-1 asset `100` → `83.6` High).
* **Output:** Enriched `security_events` row, updated `risk_scores`, and `threat_alerts` record with `rule_code = BS_SUSPICIOUS_LOGIN`.
* **Alert Conditions:** Emits `High` alert if `risk_score >= 65`; `Critical` if `>= 85` or impossible travel + malicious IP simultaneously.
* **Failure Scenarios:** Missing GeoIP lookup defaults `geo_velocity = null` and falls back to ASN/device rules without throwing; Redis baseline timeout falls back to PostgreSQL query (`timeout 500ms`).
* **Human Review Requirements:** SOC analyst validates whether user traveled or used corporate VPN before recommending session revocation.

#### Workflow 2: Repeated Failed Login Attempts (`BankShield`)
* **Trigger:** Arrival of `login_failed` event.
* **Input Data:** `actor_ref`, `source_ip`, `asset_id`, `failure_reason`, `occurred_at`.
* **Processing:** Increments sliding-window Redis sorted sets (`ZADD` timestamped events, `ZREMRANGEBYSCORE` older than 15m) keyed by `(org_id, actor_ref)` and `(org_id, source_ip)`.
* **Detection Logic:** Triggers `BS_BRUTE_FORCE_ACCOUNT` if `actor_ref` fails `>= 5` times in `5m` or `>= 10` in `15m`; triggers `BS_CREDENTIAL_STUFFING_IP` if one `source_ip` fails across `>= 8` distinct `actor_ref`s in `10m`.
* **Risk Calculation:** Base rule score `65` scaling up to `95` with volume and subsequent `login_success` following failures (`post_burst_success = +20`).
* **Output:** Deduplicated `threat_alerts` (`dedup_key = sha256(org_id + rule + target + 15m_bucket)`), incrementing `occurrence_count` on continued burst.
* **Alert Conditions:** Threshold breach emits alert + optional webhook notification; suppressed duplicates update counter rather than flooding emails.
* **Failure Scenarios:** Clock skew from client systems handled by bounding event window against `ingested_at` if `occurred_at` drifts `> 5m`.
* **Human Review Requirements:** Analyst verifies automated rate-limit/WAF blocks on offending IP and checks if any `login_success` followed the burst.

#### Workflow 3: Unusual Device Access (`BankShield`)
* **Trigger:** Arrival of authentication or sensitive profile-change event containing `device_fingerprint_hash` or `user_agent`.
* **Input Data:** `actor_ref`, `device_fingerprint_hash`, `user_agent`, `source_ip`, `occurred_at`.
* **Processing:** Queries 30-day distinct set of `device_fingerprint_hash` values seen for `(org_id, actor_ref)` and checks `device_account_fanout_1h` (how many accounts used this device hash in 1h).
* **Detection Logic:** Flags `BS_UNSEEN_DEVICE_HIGH_RISK` when a previously unseen device authenticates without MFA or from a new ASN/country, OR `BS_DEVICE_FANOUT` when 1 device hash accesses `>= 5` accounts in 1h.
* **Risk Calculation:** Unseen device alone (`35` Low/Info — avoids noisy alerts on browser updates) + new ASN (`+20`) + no MFA (`+20`) + Isolation Forest (`*0.40`).
* **Output:** `threat_alerts` record + feature attribution (`is_unseen_device_30d = true`, `is_unseen_asn_30d = true`).
* **Alert Conditions:** Alert raised only when combined risk `>= 60` (unseen device alone only logs baseline enrichment to prevent false-positive fatigue).
* **Failure Scenarios:** Client fails to send `device_fingerprint_hash` → falls back to normalized `(user_agent_family, os, asn)` composite fingerprint.
* **Human Review Requirements:** Analyst confirms device enrollment or flags potential session token theft/emulator spoofing.

#### Workflow 4: Public Data Breach Exposure (`LeakWatch`)
* **Trigger:** Scheduled 24h cron sweep OR manual "Refresh Exposures" click for a `verified` domain in `domains`.
* **Input Data:** `domain_name`, `verification_status == 'verified'`, `last_checked_at`.
* **Processing:** Worker queries authorised breach metadata provider adapter (`BreachFeedAdapter`), strips any field outside allowed metadata whitelist (`identifier`, `breach_name`, `breach_date`, `data_classes`), hashes identifier (`sha256`), and checks `exposed_assets` for new occurrences.
* **Detection Logic:** Matches newly disclosed breaches affecting `@domain_name` accounts; cross-references `assets` / `users` to detect whether exposed email maps to a privileged admin/engineering account.
* **Risk Calculation:** Base severity from `exposed_data_classes` (password indicator `65`, email/phone only `35`) + recency (`< 90 days: +15`) + privileged internal owner (`+20`).
* **Output:** New rows in `exposed_assets`, `threat_alerts` for High/Critical exposures, and notification to `security_lead`.
* **Alert Conditions:** Any newly detected exposure affecting a verified domain triggers notification (`High` if privileged or password-class breach disclosed; `Medium` otherwise).
* **Failure Scenarios:** Domain unverified → workflow aborts `403`. External breach API rate limit `429` → respects `Retry-After`, retries with backoff, preserves existing exposure data.
* **Human Review Requirements:** Security analyst verifies user identity, initiates password rotation & MFA verification via corporate IdP, and updates `remediation_status`.

#### Workflow 5: API Security Assessment (`API Guardian`)
* **Trigger:** Authorised user triggers `POST /api/v1/api-guardian/scans` targeting registered `api_endpoints` or `base_url`.
* **Input Data:** `base_url`, `scan_profile`, `endpoints[]`, optional encrypted non-prod test role tokens, `rate_limit_rps`.
* **Processing:** Pre-flight guard verifies `domains.verification_status == 'verified'`, confirms `authorization_confirmed == true`, pins DNS and blocks all private/loopback/metadata IPs. Worker executes bounded HTTP requests strictly within `rate_limit_rps` (`<= 10`).
* **Detection Logic:** Checks TLS version/headers (`HSTS`, `CSP`, `X-Content-Type-Options`), CORS reflection/wildcard+credentials, unauthenticated endpoint access, BOLA cross-role access (if dual test tokens supplied), stack-trace/SQL error leakage on malformed JSON types, and burst rate-limit enforcement (`429` presence).
* **Risk Calculation:** Mapped to CVSS v3.1 base severity (`BOLA/Auth Bypass = High/Critical 7.5–9.1`, `Wildcard Credentialed CORS = High 7.4`, `Missing Security Headers = Low/Medium 3.1–5.3`).
* **Output:** `vulnerabilities` rows linked to `api_endpoints` & `scan_jobs`, redacted HTTP evidence snippets, remediation tasks.
* **Alert Conditions:** Any `Critical` or `High` OWASP API finding emits immediate notification and contributes to Asset Risk Score.
* **Failure Scenarios:** Target returns consecutive `5xx`/timeouts (`>= 10`) → circuit breaker halts scan cleanly (`status = partial_failed`) to avoid destabilizing customer staging environment.
* **Human Review Requirements:** AppSec engineer validates finding exploitability in target codebase and assigns `remediation_tasks` to API owner.

#### Workflow 6: Transaction Anomaly Detection (`FraudSense AI`)
* **Trigger:** Ingestion of pseudonymized/synthetic transaction batch on `/api/v1/fraudsense/transactions` or `/analyze`.
* **Input Data:** `external_tx_ref`, `account_pseudonym`, `beneficiary_pseudonym`, `amount`, `currency`, `channel`, `beneficiary_age_hours`, `occurred_at`.
* **Processing:** Rejects raw PCI patterns at edge; extracts 30d rolling account amount median/MAD, 1h/24h velocity, beneficiary fan-in across org, and queries `risk_scores` for recent BankShield auth alerts on `account_pseudonym`.
* **Detection Logic:** Deterministic rules (`amount_zscore > 4.0`, `beneficiary_age < 1h AND amount > 2x_median`, `structuring_3_tx_under_limit_2h`) + `Isolation Forest` / `GBDT` model inference + TreeSHAP attribution.
* **Risk Calculation:** Hybrid bounded score `0–100`; explicitly labeled `high_risk_anomaly_requires_review` when `>= 70`, **never** labeled "confirmed fraud".
* **Output:** Scored `transactions_metadata`, `model_predictions` with `explanation_json`, and `threat_alerts` queue item for `fraud_analyst`.
* **Alert Conditions:** Score `>= 70` raises High anomaly alert; `>= 85` (especially paired with BankShield alert) raises Critical investigation alert.
* **Failure Scenarios:** ML worker model load failure falls back cleanly to deterministic rule scoring (`scoring_mode = "rules_fallback"`); malformed currency rejected `422`.
* **Human Review Requirements:** Mandatory Fraud Analyst review (`fraud_analyst`) to verify with customer/ops and record disposition (`confirmed_fraud_by_analyst` or `false_positive`).

#### Workflow 7: Vulnerability Detection (`SecureBank Auditor`)
* **Trigger:** Upload of SBOM/lockfile, container image scan submission, or scheduled domain TLS check via `POST /api/v1/auditor/jobs`.
* **Input Data:** `job_type`, artifact file (`cyclonedx.json`, `requirements.txt`, `package-lock.json`) or `target_ref`.
* **Processing:** Sandboxed worker executes `trivy` / `bandit` / `osv` client with `shell=False` in non-root container; normalizes package/CVE/IaC outputs; enriches against local `NVD + CISA KEV` database mirror; checks asset internet exposure in `assets`.
* **Detection Logic:** Matches installed package versions against vulnerable CVE ranges, identifies insecure Python/IaC patterns (e.g., hardcoded secrets, weak hashes `MD5/SHA1` for passwords, `verify=False` TLS calls), and detects TLS `< 1.2` or expiring certs (`< 14 days`).
* **Risk Calculation:** `Priority Score = min(100, CVSS*7 + (25 if CISA_KEV else 0) + (15 if Internet_Facing else 0))`.
* **Output:** Deduplicated `vulnerabilities` rows, prioritized patch list, and auto-suggested `remediation_tasks` for `priority_score >= 80`.
* **Alert Conditions:** New `CISA KEV` critical CVE on internet-facing production asset emits High/Critical notification.
* **Failure Scenarios:** Corrupt SBOM JSON fails gracefully with line diagnostic; external OSV outage falls back to cached local Trivy vulnerability DB.
* **Human Review Requirements:** DevSecOps engineer confirms dependency reachability/upgrade path and schedules patch PR.

#### Workflow 8: Cross-Module Threat Correlation (`Central Intelligence Hub`)
* **Trigger:** Real-time emission of any alert/finding `severity >= Medium` OR scheduled 5-minute sliding-window correlation sweep.
* **Input Data:** `threat_alerts`, `exposed_assets`, `vulnerabilities`, `transactions_metadata`, joined across `assets` graph (`asset_id`, `parent_asset_id`, `domain_id`, `actor_ref`).
* **Processing:** Executes declarative correlation catalog rules (e.g., `CORR-001: LeakWatch + BankShield + API Guardian`, `CORR-002: BankShield Impossible Travel + FraudSense High-Amount Transfer within 6h`, `CORR-003: Internet-Facing KEV CVE + Unusual Auth Spike on Asset`).
* **Detection Logic:** Requires `>= 2` distinct engines firing on linked entities within a configured lookback window (`6h–72h`), computing weighted confidence based on temporal proximity and graph distance.
* **Risk Calculation:** `Correlation Confidence = min(0.99, base_engine_conf + cross_engine_synergy_bonus * distinct_engines)` and elevates composite severity one tier above highest child signal when `>= 3` engines converge.
* **Output:** Linked correlation cluster and automatic **Investigation Case** creation (`incidents` row) marked *"Elevated Multi-Signal Correlation — Pending Investigation"* (never auto-confirmed breach).
* **Alert Conditions:** Any correlation rule yielding `confidence >= 0.75` creates or appends to an open `incidents` record and triggers Critical/High notification.
* **Failure Scenarios:** Missing `asset_id` mapping on raw telemetry gracefully degrades correlation matching to `actor_ref` or `domain_name` fallback keys.
* **Human Review Requirements:** SOC Lead reviews correlated evidence timeline in `M-11`/`M-12` and decides containment actions.

#### Workflow 9: Incident Creation (`Incident Response Center`)
* **Trigger:** Automatic Hub correlation escalation (`Workflow 8`) OR manual "Escalate to Incident" action by analyst on alert/vulnerability/exposure.
* **Input Data:** Linked `threat_alert_ids[]`, `title`, `severity`, `asset_id`, `correlation_confidence`.
* **Processing:** Assigns monotonic tenant-scoped `incident_number` (`INC-YYYY-XXXX`), links child `threat_alerts.incident_id`, snapshots initial evidence references into `incident_evidence`, triggers Grounded AI Investigation Brief worker, and evaluates auto-assignment / escalation rules.
* **Detection Logic:** Prevents duplicate open incidents for the exact same `(org_id, correlation_rule, primary_entity)` within 24h by appending new alerts to the existing active incident instead of spawning duplicate tickets.
* **Risk Calculation:** Maps incident severity + asset Tier criticality → SLA Priority (`P1` 15m triage, `P2` 1h, `P3` 4h, `P4` 24h).
* **Output:** Persisted `incidents` record (`status = 'open'`), AI Investigation Brief, WebSocket + Email notifications, `audit_logs` entry.
* **Alert Conditions:** `P1`/`P2` triggers immediate multi-channel alerting and starts SLA escalation countdown clock.
* **Failure Scenarios:** LLM summarizer timeout does not block incident creation; deterministic structured template brief populates immediately and updates async if LLM completes later.
* **Human Review Requirements:** On-duty `security_analyst` or `security_lead` must acknowledge (`status → triaging`) within SLA window.

#### Workflow 10: Incident Investigation (`Incident Response Center`)
* **Trigger:** Analyst opens incident and transitions status `open → triaging → investigating`.
* **Input Data:** Analyst notes, evidence queries, cross-engine timeline logs, optional uploaded log/screenshot attachments.
* **Processing:** Renders unified chronological timeline across `security_events`, `threat_alerts`, `exposed_assets`, `transactions_metadata`, and `vulnerabilities`; locks optimistic version integer on edits; hashes uploaded evidence files with SHA-256 into S3 Object Lock.
* **Detection Logic:** Surfaces AI-recommended pivot queries (e.g., "Check all transactions for `acct_pseud_991a04` in ±24h") and highlights CERT-In 6-hour assessment indicator if `severity == 'critical'` and confirmed indicators emerge.
* **Risk Calculation:** Dynamic severity re-evaluation if analyst links additional high-risk findings or marks linked alerts as benign.
* **Output:** Enriched `incident_evidence` trail, assigned `remediation_tasks` (e.g., revoke sessions, rotate leaked credential, patch API BOLA), immutable `audit_logs`.
* **Alert Conditions:** Re-assigning incident or elevating severity to `P1` notifies new assignee and `security_lead` immediately.
* **Failure Scenarios:** Concurrent analyst status updates caught via optimistic locking (`version` mismatch returns `409 Conflict` prompting refresh); oversized/disallowed attachment MIME rejected `422`.
* **Human Review Requirements:** Continuous analyst verification; containment actions (like external IdP session revocation) are tracked explicitly via human-executed tasks in MVP.

#### Workflow 11: Incident Resolution & Post-Incident Closure (`Incident Response Center`)
* **Trigger:** Containment actions verified (`investigating → contained → resolved → closed`).
* **Input Data:** `expected_version`, `closing_disposition` (`true_positive_contained`, `false_positive`, `benign_activity`, `duplicate`), `resolution_summary`, verification of open `remediation_tasks`.
* **Processing:** Validates all mandatory closure fields, propagates disposition feedback back to linked `threat_alerts` and `model_predictions.analyst_feedback` (feeding ML precision/FPR tracking), records `closed_at`, and updates audit log.
* **Detection Logic:** If `closing_disposition == 'false_positive'`, prompts analyst optionally to create a scoped suppression rule (time-bounded) or feedback note so detection engineers refine thresholds.
* **Risk Calculation:** Closing a true positive incident with resolved remediation tasks recalculates parent `asset` and `organization` risk scores downward.
* **Output:** Immutable closed incident record, updated ML feedback labels, downloadable Incident Closure Report (`M-14`).
* **Alert Conditions:** Notifies `org_owner` / watchers on `P1` incident closure; records SLA compliance metric (`resolved_at - created_at`).
* **Failure Scenarios:** Attempting to close without `closing_disposition` or `< 20` char resolution summary blocked `422`; attempting to close with incomplete `Critical` remediation tasks requires explicit `security_lead` override justification.
* **Human Review Requirements:** Only `security_lead` or `org_owner` (or authorised senior `security_analyst` per org policy) can execute final `closed` transition.

---

## 17. Frontend UI/UX Specification

### 17.1 Visual Direction & Design Tokens
* **Aesthetic Direction:** Precision Dark-Navy Enterprise Security Operations Center (SOC) SaaS—high signal-to-noise ratio, crisp hairline card boundaries, monospace telemetry typography, zero flashy consumer gradients or clutter.
* **Color Palette & WCAG 2.2 AA Contrast Tokens:**
  * `--bg-canvas`: `#070B14` (Deep Midnight Navy)
  * `--bg-surface`: `#0D1424` (Primary Card & Panel Surface)
  * `--bg-elevated`: `#131C31` (Modals, Drawers, Hover Rows)
  * `--border-subtle`: `#1E293B` (1px hairline structure)
  * `--text-primary`: `#F8FAFC` (Contrast vs `--bg-surface`: ~16.8:1)
  * `--text-secondary`: `#94A3B8` (Contrast vs `--bg-surface`: ~6.4:1 — WCAG AA compliant)
  * `--accent-primary`: `#38BDF8` (Cyan Security Accent for interactive focus & primary actions)
  * **Semantic Risk & Severity Colors (Always paired with Icon + Text Label):**
    * `Critical / P1`: `#F43F5E` text/border on `rgba(244, 63, 94, 0.14)` fill (Flame Icon)
    * `High / P2`: `#FB923C` on `rgba(251, 146, 60, 0.14)` fill (AlertTriangle Icon)
    * `Medium / P3`: `#FBBF24` on `rgba(251, 191, 36, 0.14)` fill (AlertCircle Icon)
    * `Low / P4`: `#38BDF8` on `rgba(56, 189, 248, 0.14)` fill (Info Icon)
    * `Safe / Verified / Contained`: `#34D399` on `rgba(52, 211, 153, 0.14)` fill (CheckCircle Icon)
* **Typography & Spacing:**
  * UI Sans: `Inter` (`14px` base, `12px` captions/badges, `20px–28px` KPI numerals with `tabular-nums`).
  * Telemetry Monospace: `JetBrains Mono` (IP addresses, CVE IDs, hashes, JSON diffs, API paths).
  * Spacing Scale: `4px` base unit (`4, 8, 12, 16, 24, 32px`), `8px` card radius, `6px` button/input radius.

### 17.2 Global Application Shell & Reusable Component Library
* **Sidebar Navigation (`240px` expanded / `68px` collapsed):** Grouped cleanly into: *Command* (`Overview`, `Live Monitor`), *Security Engines* (`BankShield`, `LeakWatch`, `API Guardian`, `FraudSense AI`, `SecureBank Auditor`), *Intelligence & Response* (`Intelligence Hub`, `Incidents`, `Assets & ASM`), *Governance* (`Reports`, `Notifications`, `Integrations`, `Users & RBAC`, `Org Settings`), plus conditional `Platform Admin` section visible only to `platform_super_admin`.
* **Top Header (`56px` fixed):** Organization Switcher pill, Global `Cmd+K` Command & IOC Search input, Live WebSocket Status dot (`Connected` / `Reconnecting`), Notification Bell with unread count badge, User Profile & MFA status menu.
* **Reusable UI Component Catalog:**
  1. `<KpiStatCard />`: Numeric metric (`tabular-nums`), delta trend pill, sparkline mini-chart, clickable drill-down.
  2. `<RiskBadge />`: Color + icon + explicit text (`Critical · 92`) ensuring zero color-only ambiguity.
  3. `<TelemetryTable />`: Virtualized TanStack Table with sticky header, column sort, cursor pagination, row selection, monospace IP/CVE columns.
  4. `<FilterToolbar />`: Multi-facet dropdowns (`Severity`, `Engine`, `Environment`, `Time Range`, `Exclude Synthetic` chip) synchronized to URL query params for shareable analyst links.
  5. `<TimeSeriesChart />` & `<SeverityDonut />`: Accessible Recharts wrappers with custom dark tooltips, tabular data fallback view toggle, and `aria-label`.
  6. `<IncidentTimeline />`: Vertical chronological feed displaying cross-engine nodes (`BankShield`, `LeakWatch`, `FraudSense`, `Human Note`, `Evidence`) with clickable payload drawers.
  7. `<JsonEvidenceDrawer />`: Slide-over drawer showing syntax-highlighted redacted JSON with one-click copy and SHA-256 checksum badge.
  8. `<EmptyState />`, `<SkeletonBlock />`, `<ErrorRetryCard />`: Dedicated states for zero-data onboarding guidance, non-jumping loading skeletons, and graceful partial API recovery.

### 17.3 Screen-by-Screen UI/UX Specification (All 19 Screens)

| Screen | Layout & Primary Content Regions | Key User Interactions |
|---|---|---|
| **M-01 Landing Page** | Hero with tagline & CTA, Interactive 5-Engine Tab Showcase, Architecture & Security Trust Strip, Plan Comparison, Demo Request Modal | Switch engine previews, request sandbox, jump to `/login` or `/register` |
| **M-02 Authentication** | Centered glass-bordered card on `#070B14`: Login/Register tabs, MFA QR & 6-digit OTP stepper, Reset Password view | Toggle password reveal, scan QR, copy backup codes, switch org after auth |
| **M-03 Org Onboarding** | 4-step horizontal progress stepper: Org Details → DNS TXT Domain Challenge → Team Invite → Synthetic Sandbox Toggle & API Key Reveal | Copy TXT record, click "Verify Now", trigger synthetic data seed, copy one-time API key |
| **M-04 Main Overview** | Top 4 KPI Cards (Enterprise Risk, Open Incidents, KEV Vulns, Alerts 24h), 5 Engine Health Cards grid, 30d Risk Trend Chart, Top Incidents & Risky Assets split | Change time window (`24h/7d/30d`), click any engine card or incident row to drill down |
| **M-05 Live Threat Monitor** | Sticky Live Stream Control Bar (`Pause/Resume`, EPS counter, severity filter), Scrolling Event Feed Table, Slide-over JSON Inspector | Pause stream without losing events, click row to inspect OCSF JSON, click "Create Incident" |
| **M-06 BankShield** | Auth Velocity Chart (Success vs Failed), Geo/Impossible-Travel Alert Panel, Flagged IPs & Devices table, Account Risk Leaderboard | Filter by rule (`impossible_travel`), inspect ML feature drivers, acknowledge or escalate alert |
| **M-07 LeakWatch** | Verified Domains Header strip, Exposure Severity Summary, Sanitized Breach Indicators Table, Breach Timeline bar chart | Add/verify domain modal, trigger refresh check, update exposure remediation status (`reset_verified`) |
| **M-08 API Guardian** | Endpoint Inventory Table + "Import OpenAPI" button, Authorised Scan Job Runner & Progress Bar, OWASP Top 10 Breakdown, Vulnerability Findings Table | Upload OpenAPI YAML/JSON, confirm domain auth checkbox & launch scan, inspect redacted HTTP evidence |
| **M-09 FraudSense AI** | Anomaly Queue Table (clearly badged `"Requires Human Review — Not Confirmed Fraud"`), Score Distribution Histogram, Explainable SHAP Contributor Panel, Synthetic Tx Simulator | Inspect top 5 SHAP feature drivers, view linked BankShield auth score, submit analyst disposition (`False Positive` / `Escalated`) |
| **M-10 SecureBank Auditor** | "New Audit Job" Dropzone (SBOM/Lockfile/Container/TLS), KEV-Prioritized Vulnerability Matrix, TLS Grade Cards, Dependency & Misconfig Tabs | Upload SBOM, filter `KEV=true`, create & assign `remediation_task` |
| **M-11 Central Intelligence** | Interactive Entity Correlation Graph (Asset ↔ Domain ↔ Account ↔ Alerts), Cross-Module Correlation Cases, Threat Intel IOC Search bar, AI Investigation Brief Card | Click graph node to highlight blast radius, run manual correlation sweep, search IP/CVE intel |
| **M-12 Incident Response** | Split-Pane Queue + Case Detail: Header (Status/Severity/Assignee/CERT-In Assessment Indicator), Tabbed Chronological Timeline, Evidence Vault, Linked Remediation Tasks, Closure Modal | Claim/assign case, advance status, attach evidence, generate AI Brief, close with required disposition |
| **M-13 Asset & ASM** | Attack Surface KPI bar, Hierarchical Asset Tree / Table (Apps → Domains → APIs → Containers), Asset Detail Drawer showing cross-engine posture | Register asset, link parent/child, tag criticality (`Tier-1`–`Tier-4`), verify domain |
| **M-14 Reports & Compliance** | Report Generator Builder (Template, Date Range, Format `PDF/JSON/CSV`, `Exclude Synthetic` toggle), Scheduled Reports, History Table with SHA-256 & Download action | Generate async report, monitor spinner, click "Download" (pre-signed 5m link) |
| **M-15 User & Role Mgmt** | Member Table (MFA status badge, Role pill, Last active), "Invite Member" Modal, Read-only Role-Permission Matrix Drawer | Invite analyst, update roles, suspend user & revoke active sessions |
| **M-16 Integrations** | Connector Grid Cards (OSV, NVD, KEV, AbuseIPDB, HIBP, Slack, SIEM), Write-Only Secret Modal, Health & Last Error Indicator | Configure connector, click "Test Connection", rotate secret key |
| **M-17 Notification Center** | Inbox Feed (`Unread` / `All` tabs), Per-Channel Severity Matrix Preferences (`In-App`, `WebSocket`, `Email Digest/Immediate`), Escalation SLA display | Mark read/all read, jump to linked incident, customize email digest thresholds |
| **M-18 Org Settings** | Vertical Tabs: General Profile, Retention & CERT-In Alignment Floor (`>=180d`), Security Policies (Org MFA, Idle Timeout, Admin IP Allowlist), Scoped Ingestion Keys | Generate/revoke scoped `X-API-Key`, enforce org-wide MFA, adjust retention |
| **M-19 Platform Admin** | Multi-Tenant Health & Quota Table (aggregate telemetry counts only—no raw payloads), Worker Queue Depth gauges, Threat Feed Sync Status, ML Model Registry & Drift PSI panel | Suspend/reactivate tenant, adjust EPS quota, promote/rollback ML `model_versions` |

### 17.4 Responsive Layout & Accessibility Standards
* **Breakpoints:** Desktop (`≥ 1280px` full sidebar + multi-column grids), Laptop (`1024–1279px` collapsed icon sidebar + 2-col grids), Tablet (`768–1023px` drawer sidebar + horizontal-scroll virtualized tables), Mobile (`< 768px` incident triage cards & stacked KPIs, prioritizing read/acknowledge triage workflows).
* **WCAG 2.2 AA Enforcement:** Full `Tab` keyboard navigation + visible `#38BDF8` focus rings; `aria-live="polite"` region for incoming WebSocket Critical alerts; colorblind-safe severity icons + labels; `prefers-reduced-motion` disables chart/toast animations.

---

## 18. Integration Strategy

CYBERSHIELD AI integrates established open-source scanners, public vulnerability catalogs, and optional external threat intelligence/SIEM/email services through pluggable adapter classes.

> [!NOTE]
> **Verified Capabilities vs. Proposed Integration Contracts:**  
> - **Verified Open-Source Tool / Public Feed Capabilities:** Locally executed OSS scanners (`Trivy`, `Bandit`, `OWASP Dependency-Check`, `OWASP ZAP` baseline/API scan), OpenSearch, and public feeds (`OSV`, `NVD`, `CISA KEV`) are documented based on standard public distribution formats, while exact version flags and API rate rules must be pinned during implementation testing.  
> - **Proposed External SaaS Integration Contracts:** Commercial/external provider adapters (`HIBP Enterprise`, `AbuseIPDB`, `AlienVault OTX`, `Splunk HEC`, `AWS Security Hub`, `AWS SES / Postmark`) are defined as **Proposed Integration Contracts** requiring valid sandbox credentials and contract validation during Phase 3–8.

### 18.1 Comprehensive Integration Matrix

| Category & Technology | Contract Status | Purpose & Engine | Data Exchanged | Authentication | Rate Limits & Caching | Error Handling & Fallback | Licensing Considerations | Priority |
|---|---|---|---|---|---|---|---|---|
| **OSV (Open Source Vulnerabilities)** | Verified Public Feed / Proposed Adapter | Package CVE matching (`SecureBank Auditor`) | Package ecosystem, name, version → CVE/GHSA advisories & fixed versions | None (Public HTTPS API / GCS bucket mirror) | Batch API (`<= 1,000` queries/req); Redis cache `TTL 6h` | Circuit breaker opens after 5 failures; falls back to local Trivy offline DB | Open-source CC-BY 4.0 data | **P0** |
| **NVD (NIST National Vulnerability Database)** | Verified Public Feed / Proposed Adapter | CVSS v3.1/v4.0 & CPE metadata enrichment (`SecureBank Auditor`) | CVE IDs → CVSS vectors, CWEs, descriptions | Optional NVD API Key (strongly recommended for higher quota) | Without key: ~5 req/30s; With key: ~50 req/30s. Scheduled incremental sync to local DB mirror | Sync runs async nightly/hourly; scans query local PostgreSQL mirror so NVD outages never block audits | Public domain / US Govt open data | **P0** |
| **CISA KEV (Known Exploited Vulnerabilities)** | Verified Public JSON/CSV Feed | Patch prioritization flag (`is_kev_listed`) (`SecureBank Auditor` & `Hub`) | Full catalog JSON (~1,200+ CVEs) synced daily to local table | None (Public HTTPS feed) | Daily scheduled pull (`1 req / 24h`) | Retains last valid local KEV snapshot on transient HTTP errors | Public domain | **P0** |
| **Trivy (Aqua Security)** | Verified OSS CLI / Container Tool | SBOM, dependency lockfile, container image & IaC misconfig scans (`SecureBank Auditor`) | Input: SBOM/manifest/OCI tag → Output: JSON findings | Registry creds (if private ECR/DockerHub) via KMS | Local worker execution (`concurrency=2` per worker); cached offline vuln DB updated every 6h | Subprocess timeout `300s`, non-root `shell=False`; logs error summary to `scan_jobs` | Apache-2.0 License (commercial SaaS embedding permitted; verify DB redistribution terms) | **P0** |
| **OWASP Dependency-Check** *(Optional JVM/CLI Adapter)* | Verified OSS SCA Tool | Deep JAR/Java/Maven & multi-ecosystem CPE matching supplementing Trivy/OSV (`SecureBank Auditor`) | Input: Artifact/SBOM/dependency manifest → Output: JSON/SARIF CVE report | Optional NVD API Key for local H2 DB sync | Worker container isolated (`concurrency=1`, high memory JVM cap) | Falls back to Trivy/OSV if JVM scan times out (`300s`) | Apache-2.0 License | **P2** |
| **Bandit (PyCQA)** | Verified OSS Python SAST | Static security misconfiguration checks on Python snippets/repos (`SecureBank Auditor`) | Input: Python source archive → Output: JSON CWE issues | Local execution (no external auth) | Worker execution cap (`max 20MB` archive, `timeout 120s`) | Non-zero exit codes handled cleanly (`0/1` parsed JSON vs `>1` crash error) | Apache-2.0 License | **P1** |
| **OWASP ZAP (or Python Safe API Checker)** | Verified OSS Scanner *(Optional Worker Engine)* | Authorised API DAST checks (`API Guardian`) | Input: OpenAPI spec + authorised base URL → Output: Alert JSON | Ephemeral test tokens passed in memory only | Strictly capped `<= 10 RPS` via ZAP/worker throttle | Target `5xx` circuit breaker aborts scan cleanly; SSRF proxy restricts egress | Apache-2.0 License | **P1** |
| **Domain Breach Metadata (e.g., HIBP Enterprise Domain API)** | **Proposed Integration Contract** | Corporate domain exposure indicators (`LeakWatch`) | Input: Verified domain → Output: Breach name, date, email indicator, exposed data classes (zero passwords) | Tenant-configured or platform API key (`hibp-api-key`) via Secrets Manager / KMS | Provider-tiered RPM; respects `Retry-After` on `429` | Exponential backoff + graceful `"Feed degraded"` banner; never fabricates breach data | Commercial API subscription required for commercial SaaS multi-tenant usage | **P0/P1** |
| **Threat Intel Feeds (AbuseIPDB, AlienVault OTX, MISP)** | **Proposed Integration Contract** | IP/Domain reputation enrichment (`BankShield`, `Hub`) | Input: Public IPv4/IPv6 or domain → Output: Confidence score, tags, ASN | Tenant/Platform API Key header | AbuseIPDB free/commercial daily cap; Redis cache `TTL 1–6h` | Timeout `1.5s` soft-fails to `intel_verdict=unknown` so auth pipeline never blocks | Check free vs. commercial SaaS licensing (AbuseIPDB/OTX terms prohibit raw feed resale) | **P1** |
| **OpenSearch 2.x** | Verified OSS Engine | High-volume searchable telemetry & log analytics (`Live Monitor`, `Hub`) | Bulk JSON normalized `security_events` → DSL search aggregations | Internal TLS + IAM/Basic Auth | Bulk batches (`500 docs` or `5s` flush interval) | Failed bulk items routed to Redis retry queue; PostgreSQL remains authoritative store | Apache-2.0 License | **P1** |
| **Cloud Security (AWS Security Hub / CloudTrail / GuardDuty)** | **Proposed Integration Contract** | Ingest cloud IAM/VPC threat findings into `Hub` | AWS OCSF/ASFF findings via EventBridge/SQS or ReadOnly IAM Role (`ExternalId`) | Cross-account IAM Role AssumeRole with `sts:ExternalId` (never static root keys) | AWS SQS/EventBridge push or `15m` polling | DLQ on malformed ASFF mapping; invalid IAM trust updates connector status to `auth_failed` | Customer AWS account billing applies | **P2** |
| **SIEM Export & ChatOps (Splunk HEC, Elastic, Slack, Teams)** | **Proposed Integration Contract** | Push correlated `incidents` & `threat_alerts` to customer SOC tools | Signed JSON webhook / HEC event | Bearer HEC token or Webhook URL + `HMAC-SHA256` signature | `60 req/min` per tenant sink with batching | Exponential retry `4` attempts → DLQ + UI warning badge | Customer destination licenses apply | **P1** |
| **Email & Logging (AWS SES / Postmark, OpenTelemetry)** | Verified Standard / **Proposed Provider** | Transactional alerts, MFA/reset emails, distributed OTel logs/traces | Redacted email payloads; JSON structured logs (`stdout` → Fluent Bit) | IAM Task Role (SES) / API Key | SES sandbox vs prod quota; OTel sampling `10%` normal / `100%` errors | Email retry `4x`; OTel collector drops tail spans rather than crashing app | AWS usage pricing | **P0** |

---

## 19. Testing & Quality Assurance Strategy

### 19.1 Testing Pyramid & Specialized Verification Domains

| Test Layer | Primary Tools | Scope & Cadence | Mandatory CI Gate |
|---|---|---|---|
| **Backend Unit Tests** | `pytest`, `pytest-asyncio`, `hypothesis` | Domain services, risk formulas, hybrid ML+rule calculators, OCSF normalizers, SSRF IP validator, privacy filters | Every PR (`Coverage >= 85%` on `service.py` & `core/`) |
| **Frontend Unit & Component** | `Vitest`, React Testing Library, `@testing-library/user-event` | Reusable UI components, filter state hooks, XSS escaping, accessibility (`vitest-axe`) | Every PR (`Coverage >= 80%`) |
| **Integration & API Contract** | `pytest` + Testcontainers (PostgreSQL 16 + Redis 7 + MinIO) | Full REST endpoint lifecycle, cursor pagination, OpenAPI schema conformance, Redis stream ingestion, Alembic upgrade/downgrade | Every PR |
| **Tenant Isolation (RLS) Tests** | `pytest` dedicated security suite | Multi-tenant fixture (Org A & Org B): verifies JWT, API key, WebSocket, and direct SQL repository queries **never** leak Org A rows to Org B | **Hard Blocker Gate** on every PR |
| **Auth, MFA & RBAC Matrix Tests** | `pytest` parameterized role matrix | Tests every endpoint against all 7 canonical roles (`platform_super_admin`..`auditor_readonly`), refresh token replay detection, TOTP expiry, lockout thresholds | **Hard Blocker Gate** on every PR |
| **End-to-End (E2E) Browser Tests** | `Playwright` (Chromium + Firefox) | Onboarding → Synthetic Seed → BankShield Alert → Cross-Module Correlation → Incident Investigation → Closure → Report Export | Nightly & Release Candidate |
| **Authorised Security Testing** | `Bandit` (Python SAST), `Trivy` (FS/Image SCA), `Semgrep`, `OWASP ZAP` (against Staging) | Static vulnerability scanning on codebase/dependencies + baseline DAST scan against live Staging environment (strictly authorised) | SAST/SCA every PR; ZAP on Staging deploy |
| **Performance & Load Testing** | `Locust` | Ingestion burst `500 EPS`, 100 concurrent dashboard users (`GET P95 <= 300ms`, `POST /events P95 <= 80ms`), WebSocket fan-out stability | Weekly & Pre-Release |
| **ML Model Evaluation Suite** | `pytest` + `scikit-learn` evaluation runner | Stratified time-split holdout evaluation (`PR-AUC >= 0.72`, `Recall@FPR<=2% >= 0.78`), inference latency (`<= 25ms`), missing-value edge cases, SHAP sanity | On every ML pipeline/model PR |
| **Backup & PITR Restoration Drill** | Automated Terraform/AWS RDS snapshot & WAL restore script | Restores snapshot to isolated sandbox, validates `audit_logs` hash chain continuity and RLS policies post-restore | Quarterly operational drill |

---

### 19.2 Module-Wise Test Cases, Edge Cases & Acceptance Criteria

| Module / Engine | Key Test Cases | Edge Cases Tested | Expected Outcome & Acceptance Criteria |
|---|---|---|---|
| **Authentication (`M-02`)** | Register, login, TOTP enroll/verify, refresh rotation, password reset | Replaying a rotated refresh token; clock drift ±30s on TOTP; 6th failed login attempt | Replay revokes entire `token_family_id` & emits critical audit event; 6th fail returns `423 Locked` |
| **Tenancy & RBAC (`M-15`)** | Org A analyst queries Org B `incident_id`, `asset_id`, `report_id`; `org_admin` assigns `org_owner` | Spoofing `X-Organization-ID` header or `organization_id` JSON body different from JWT claim | Server ignores spoofed IDs; RLS returns `404/403`; `org_admin` escalation fails `403` |
| **BankShield (`M-06`)** | Ingest normal vs. brute-force burst (12 fails/2m) vs. impossible travel (`4,000 km/h`) | Payload containing `"password": "123"`; missing GeoIP lookup; out-of-order timestamps | Payload with `password` rejected `422`; brute force deduplicates into 1 alert with `occurrence_count=12` |
| **LeakWatch (`M-07`)** | Register domain → verify DNS TXT → run exposure sync | Registering `gmail.com`; running lookup on `pending` domain; upstream feed returning secret hash | `gmail.com` rejected `422`; unverified lookup rejected `403`; secret fields stripped pre-persistence |
| **API Guardian (`M-08`)** | Import OpenAPI 3.0 YAML; scan authorised staging target; detect missing HSTS & BOLA | Scan targeting `http://169.254.169.254/latest/meta-data` or `127.0.0.1`; YAML billion-laughs / remote `$ref` | Metadata/private targets blocked pre-DNS egress (`SSRF_TARGET_BLOCKED` + audit log); safe YAML parser rejects remote refs |
| **FraudSense AI (`M-09`)** | Score synthetic normal vs. 5σ transfer to 0.5h-old beneficiary; submit analyst `false_positive` feedback | Transaction payload containing 16-digit Luhn card PAN; `amount = -50`; ML worker offline | Raw PAN rejected `422`; negative amount rejected `422`; ML offline triggers `"rules_fallback"` mode; never labels "confirmed fraud" |
| **SecureBank Auditor (`M-10`)** | Upload CycloneDX SBOM & `requirements.txt` with known CVEs; run Bandit & TLS check | Container tag injection `nginx:latest; rm -rf /`; malformed JSON > 20 MB | Shell injection blocked by OCI regex & `shell=False`; known KEV CVE receives elevated `priority_score` |
| **Intelligence Hub & Incidents (`M-11`, `M-12`)** | Correlate LW + BS + AG alerts within 24h → auto-create Incident → transition & close | Two analysts simultaneously closing same incident (`version` conflict); closing without disposition; LLM API timeout | Second analyst gets `409 Conflict`; closure without disposition returns `422`; LLM timeout falls back to deterministic brief |
| **Reports & Notifications (`M-14`, `M-17`)** | Generate PDF/CSV report; P1 alert triggers WebSocket + Email + 15m escalation | CSV cell starting with `=CMD(...)`; user disables email for Low alerts; SMTP transient error | CSV cell neutralized (`'=CMD(...)`); Low alert skips email; SMTP error retries 4x with backoff |

---

### 19.3 Bug Classification & Resolution SLA System

| Severity Tier | Definition & Examples | Triage SLA | Target Fix / Mitigation SLA | Release Gate Impact |
|---|---|---|---|---|
| **Critical (`P0`)** | Cross-tenant data leak (RLS bypass), auth/MFA bypass, SSRF/RCE vulnerability, data loss/corruption, ingestion pipeline complete outage | `< 15 min` | `< 4 hours` (Hotfix) | **Blocks all releases immediately** |
| **High (`P1`)** | Single security engine down, broken RBAC permission on sensitive endpoint, ML scoring failure causing missed High alerts, >10% API `5xx` error rate | `< 1 hour` | `< 24 hours` | **Blocks production promotion** |
| **Medium (`P2`)** | Non-blocking UI layout glitch, minor false-positive threshold tuning bug, delayed email digest, secondary filter sort error | `< 1 business day` | Next sprint / `< 5 business days` | Documented known issue if waived |
| **Low (`P3`)** | Cosmetic copy typo, minor tooltip alignment, non-critical accessibility enhancement | `< 3 business days` | Scheduled backlog | Does not block release |

---

## 20. DevOps & Deployment Architecture

### 20.1 Local Development Environment (Docker Compose)
Developers boot the entire stack locally via `docker compose up -d`:
* `frontend`: Vite React + TypeScript dev server (`:5173`) with HMR proxying `/api` and `/ws` to `api`.
* `api`: FastAPI + Uvicorn (`--reload`, `:8000`).
* `worker-ingest`, `worker-ml`, `worker-scanner`: Python worker containers consuming Redis Streams/Queues (with `trivy` & `bandit` installed in `worker-scanner` image).
* `postgres`: PostgreSQL 16 (`:5432`) initialized with RLS extension & Alembic migrations.
* `redis`: Redis 7 (`:6379`) with AOF persistence enabled.
* `minio`: S3-compatible object storage (`:9000` API, `:9001` Console) pre-seeded with `cybershield-evidence` and `cybershield-reports` buckets.
* `mailpit`: Local SMTP capture server (`:1025` SMTP, `:8025` Web UI) to test notification emails safely offline.
* `opensearch` *(optional compose `--profile search`)*: Single-node OpenSearch (`:9200`, security disabled only in local dev profile) for search integration tests.

### 20.2 Environment Variable Management (`.env.example` Blueprint)
> [!CAUTION]
> Never commit real passwords, signing keys, or cloud credentials into `.env`, Git history, or Docker images. Production injects values dynamically via **AWS Secrets Manager** and **IAM Task Roles**.

```ini
# Application Core
APP_ENV=development # development | staging | production
LOG_LEVEL=INFO
API_BASE_URL=http://localhost:8000
FRONTEND_ORIGIN=http://localhost:5173

# PostgreSQL (App role NEVER uses superuser / BYPASSRLS in runtime)
DATABASE_URL=postgresql+asyncpg://cybershield_app:CHANGE_ME_LOCAL@postgres:5432/cybershield
DATABASE_MIGRATION_URL=postgresql+asyncpg://cybershield_migrator:CHANGE_ME_LOCAL@postgres:5432/cybershield

# Redis & Event Bus
REDIS_URL=redis://redis:6379/0
EVENT_BUS_BACKEND=redis_streams # redis_streams | kafka
KAFKA_BOOTSTRAP_SERVERS=

# Auth & Crypto (Dev test keys only; Prod uses KMS / Secrets Manager)
JWT_ALGORITHM=EdDSA
JWT_PRIVATE_KEY_PEM_PATH=/run/secrets/jwt_private.pem
JWT_PUBLIC_KEY_PEM_PATH=/run/secrets/jwt_public.pem
ACCESS_TOKEN_EXPIRE_MINUTES=15
REFRESH_TOKEN_EXPIRE_DAYS=7
KMS_ENVELOPE_KEY_ID=local-dev-fernet-or-aws-kms-arn

# Object Storage (MinIO dev / S3 prod)
S3_ENDPOINT_URL=http://minio:9000
S3_REGION=ap-south-1
S3_BUCKET_EVIDENCE=cybershield-evidence
S3_BUCKET_REPORTS=cybershield-reports
S3_BUCKET_ML_MODELS=cybershield-ml-models

# Optional Search & External Adapters
OPENSEARCH_ENABLED=false
OPENSEARCH_URL=http://opensearch:9200
SMTP_HOST=mailpit
SMTP_PORT=1025
LLM_SUMMARIZER_ENABLED=false # Falls back to deterministic brief generator when false
```

*(Critical Security Rule: `cybershield_app` PostgreSQL role MUST NOT have `SUPERUSER` or `BYPASSRLS` privileges so PostgreSQL `FORCE ROW LEVEL SECURITY` cannot be bypassed by application code!)*

### 20.3 CI/CD Pipeline & Staging / Production Promotion
```mermaid
flowchart LR
    PR["Pull Request"] --> Lint["Ruff + Mypy + ESLint + TypeCheck"]
    Lint --> Tests["Pytest (Unit + RLS + RBAC) & Vitest"]
    Tests --> SecGate["Bandit SAST + Trivy FS/SCA + Migration RLS Check"]
    SecGate --> Build["Multi-Stage Non-Root Docker Build + Cosign Sign + SBOM"]
    Build --> Staging["Auto Deploy Staging (ECS) + Alembic Migrate"]
    Staging --> E2E["Playwright E2E + OWASP ZAP Baseline + Locust Smoke"]
    E2E --> Gate["Manual Security/Release Approval"]
    Gate --> Prod["Production Blue/Green Deploy (ECS Fargate) + Smoke Verify"]
```

* **Database Migration Execution:** Before rolling new ECS API tasks, a dedicated one-off ECS **Migration Job** executes `alembic upgrade head` using `cybershield_migrator`, failing the deployment cleanly if any lock timeout (`lock_timeout = '5s'`) or migration check aborts.
* **Rollback Strategy:** ECS Blue/Green deployment shifts ALB target weights back to Blue (`< 60s` rollback). Because schema migrations follow **Expand-Contract**, previous application versions remain backward-compatible with expanded columns/tables.

### 20.4 Observability, Scaling, Backup & Disaster Recovery
* **Centralised Logging:** Structured JSON logs emitted to `stdout` with mandatory `timestamp_utc`, `level`, `service`, `correlation_id`, `organization_id`, and `event` (with automated PII/Bearer-token regex scrubber) shipped via **Fluent Bit** to **CloudWatch Logs / OpenSearch**.
* **Metrics & Alerting:** FastAPI & workers expose `/metrics` (Prometheus / CloudWatch EMF): HTTP latency histograms, EPS ingestion throughput, Redis Stream consumer lag (`XPENDING`), scan queue depth, ML inference latency, and `5xx` error rates. Ops alerts trigger PagerDuty/Slack if `5xx > 1%` for 5m, Redis stream lag `> 10,000` msgs, or RDS CPU `> 80%`.
* **Infrastructure Scaling:**
  * *API & WebSocket Pods:* Horizontal auto-scaling on CPU (`65%`) and ALB request count (`min 2` across 2 AZs in prod).
  * *Workers:* Independently scaled on **Redis queue depth / stream lag** (`worker-ingest` scales rapidly on EPS spikes without scaling `worker-scanner`).
  * *Database:* Vertical scaling + Read Replica offload for `M-04` Overview & `M-14` Heavy Reports; monthly partition pruning keeps primary working tables fast.
* **Backup & Disaster Recovery:** Multi-AZ RDS automated backups + continuous WAL to cross-region S3 (`ap-south-1` → secondary region e.g. `ap-southeast-1` if compliant with customer data residency agreements—*verify DPDPA/RBI cross-border constraints before enabling cross-region replication!*). Targets: **`RPO <= 15 minutes`**, **`RTO <= 60 minutes`**.

---

## 21. Project Directory Structure

CYBERSHIELD AI uses a clean, single-repository (**monorepo**) layout separating backend services/workers, the React/TypeScript SPA, ML training notebooks/pipelines, and Infrastructure-as-Code.

### 21.1 Full Repository Tree

```text
cybershield-ai/
├── .github/
│   └── workflows/
│       ├── ci-backend.yml                  # Ruff, Mypy, Pytest (unit + RLS + RBAC), Bandit, Trivy FS
│       ├── ci-frontend.yml                 # ESLint, TypeScript check, Vitest, Playwright smoke
│       └── cd-deploy.yml                   # Signed Docker build, Staging deploy, ZAP baseline, Blue/Green Prod
├── backend/
│   ├── pyproject.toml                      # Python 3.12+, FastAPI, SQLAlchemy, Pydantic v2, Scikit-learn, Ruff/Mypy
│   ├── alembic.ini                         # Alembic migration configuration
│   ├── Dockerfile                          # Multi-stage non-root image for API & core workers
│   ├── Dockerfile.scanner                  # Hardened non-root worker image bundling Trivy & Bandit
│   ├── alembic/
│   │   ├── env.py                          # Async Alembic runner using cybershield_migrator URL
│   │   └── versions/                       # Sequential timestamped DDL & RLS migrations
│   ├── app/
│   │   ├── main.py                         # FastAPI factory, lifespan hooks, router mounting, OTel setup
│   │   ├── core/
│   │   │   ├── config.py                   # Pydantic BaseSettings validation for env variables
│   │   │   ├── security.py                 # Argon2id hashing, EdDSA/RS256 JWT, TOTP, KMS envelope crypto
│   │   │   ├── ssrf_guard.py               # DNS pinning & private/metadata CIDR egress blocker
│   │   │   ├── privacy_filter.py           # Boundary scrubber rejecting raw passwords & card PAN regexes
│   │   │   ├── rate_limit.py               # Redis sliding-window & token-bucket dependencies
│   │   │   ├── event_bus.py                # Abstract EventBus interface + RedisStreamsBus (+ Kafka swap stub)
│   │   │   ├── storage.py                  # S3/MinIO client wrapper & short-lived pre-signed URL signer
│   │   │   ├── audit.py                    # Hash-chained append-only audit_logs emitter
│   │   │   └── exceptions.py               # Standardized RFC 9457 error shapes & exception handlers
│   │   ├── db/
│   │   │   ├── base.py                     # SQLAlchemy DeclarativeBase + common UUID/Timestamp mixins
│   │   │   ├── session.py                  # AsyncEngine, PgBouncer settings, RLS SET LOCAL session context
│   │   │   └── seed_synthetic.py           # Safe synthetic telemetry & demo tenant generator
│   │   ├── modules/
│   │   │   ├── auth/                       # router.py, schemas.py, service.py, repository.py, models.py
│   │   │   ├── organizations/              # Org onboarding, settings, ingestion keys, member RBAC
│   │   │   ├── assets/                     # Asset DAG, domain verification, attack surface metrics
│   │   │   ├── bankshield/                 # Auth ingestion, impossible travel, brute-force rules, alerts
│   │   │   ├── leakwatch/                  # Domain breach metadata adapters, exposure sanitization
│   │   │   ├── api_guardian/               # OpenAPI parser, authorised non-destructive OWASP API checks
│   │   │   ├── fraudsense/                 # Transaction metadata features, ML scoring facade, feedback loop
│   │   │   ├── securebank_auditor/         # SBOM/Trivy/Bandit/TLS orchestrator, OSV/KEV enrichment
│   │   │   ├── intelligence_hub/           # Canonical normalizer, cross-engine correlator, grounded AI brief
│   │   │   ├── incidents/                  # Case lifecycle state machine, S3 evidence vault, remediation tasks
│   │   │   ├── notifications/              # WS fan-out, email templates, deduplicator, escalation scheduler
│   │   │   ├── reports/                    # Async PDF (WeasyPrint), CSV (injection-safe), JSON exporters
│   │   │   ├── integrations/               # External feed/SIEM/webhook management & health checks
│   │   │   └── admin/                      # Platform SuperAdmin aggregate telemetry & ML registry routes
│   │   ├── ml/
│   │   │   ├── feature_extractor.py        # Shared online/offline rolling window behavioral features
│   │   │   ├── inference.py                # Thread-safe model loader, scorer, SHAP explanation mapper
│   │   │   ├── rules_hybrid.py             # Bounded hybrid risk score formula (Rules + ML + Context)
│   │   │   └── drift.py                    # PSI & KS-test distribution drift computation
│   │   └── workers/
│   │       ├── celery_app.py               # Worker queues: ingest, ml, scans, correlator, notifications
│   │       ├── tasks_ingest.py             # Stream consumer -> OCSF normalization -> PG + OpenSearch write
│   │       ├── tasks_scans.py              # API Guardian, LeakWatch, SecureBank Auditor async jobs
│   │       ├── tasks_correlator.py         # Cross-module correlation & SLA escalation sweeps
│   │       └── tasks_reports_notif.py      # Async PDF rendering & email retry dispatcher
│   └── tests/
│       ├── conftest.py                     # Testcontainers (PG16, Redis, MinIO) & multi-tenant org fixtures
│       ├── security/                       # test_rls_isolation.py, test_rbac_matrix.py, test_ssrf_guard.py
│       ├── unit/                           # Pure logic tests mirroring app/modules & app/ml
│       ├── integration/                    # End-to-end API + DB + Worker pipeline tests
│       └── load/                           # locustfile.py ingestion & dashboard benchmarks
├── ml_training/
│   ├── pyproject.toml                      # Offline training dependencies (optuna, xgboost, shap, faker)
│   ├── synthetic_generator/                # Deterministic synthetic auth & financial anomaly generators
│   ├── pipelines/
│   │   ├── train_bankshield.py             # Isolation Forest training + threshold calibration
│   │   └── train_fraudsense.py             # Isolation Forest + GBDT/XGBoost + PR-AUC gate verification
│   └── evaluations/                        # Holdout validation reports & model card JSON outputs
├── frontend/
│   ├── package.json                        # React 18, TypeScript, Tailwind CSS, TanStack Query, Zustand, Recharts
│   ├── tsconfig.json                       # Strict TS config (`strict: true`, `@/` path alias)
│   ├── vite.config.ts
│   ├── tailwind.config.ts                  # Dark Navy design tokens (`#070B14`, `#0D1424`, semantic badges)
│   ├── Dockerfile                          # Multi-stage Vite build -> Nginx static non-root serving
│   ├── src/
│   │   ├── main.tsx
│   │   ├── app/
│   │   │   ├── router.tsx                  # Route tree + Auth/Role RouteGuards (`M-01` to `M-19`)
│   │   │   └── providers.tsx               # QueryClient, WebSocketProvider, ErrorBoundary, ToastContainer
│   │   ├── components/
│   │   │   ├── layout/                     # AppShell, SidebarNav, TopHeader, OrgSwitcher, CommandSearch
│   │   │   └── ui/                         # KpiStatCard, RiskBadge, TelemetryTable, FilterToolbar, JsonDrawer, Timeline
│   │   ├── features/                       # Feature folders mapping 1:1 to modules (`auth`, `bankshield`, etc.)
│   │   ├── hooks/                          # useWebSocketStream, useTenantQuery, usePermissions
│   │   ├── services/                       # Typed Axios/Fetch API client + automatic token refresh interceptor
│   │   ├── stores/                         # Zustand client-only UI stores
│   │   └── types/                          # TypeScript DTO interfaces aligned with FastAPI OpenAPI schema
│   └── tests/
│       ├── unit/                           # Vitest component & hook tests
│       └── e2e/                            # Playwright end-to-end analyst & onboarding specs
├── infra/
│   ├── docker-compose.yml                  # Local full-stack environment (PG, Redis, MinIO, Mailpit, API, Workers)
│   ├── .env.example                        # Safe placeholder environment variables
│   └── terraform/
│       ├── modules/                        # vpc, ecs_fargate, rds_postgres, redis, opensearch, s3_kms, waf
│       └── environments/                   # staging/ & production/ tfvars & state configs
└── docs/
    └── CYBERSHIELD_AI_MASTER_BLUEPRINT.md  # Master architectural truth (linked/placed at project root)
```

### 21.2 Architecture Rules, Naming Conventions & Boundaries
1. **Strict Module Boundary Rule:** Module `A` (e.g., `incidents`) MUST NEVER import SQLAlchemy models directly from Module `B` (e.g., `bankshield/models.py`) to run ad-hoc cross-domain queries except through exposed `service.py` or `intelligence_hub` read views. This guarantees clean future extraction if any engine ever warrants its own microservice.
2. **File & Symbol Naming:**
   * Python: `snake_case` files/functions, `PascalCase` classes/Pydantic schemas, `UPPER_SNAKE_CASE` constants. Every module repeats identical internal structure (`router.py`, `schemas.py`, `service.py`, `repository.py`, `models.py`).
   * TypeScript/React: `PascalCase.tsx` for React components, `camelCase.ts` for hooks (`useAlerts.ts`), services (`incidentsApi.ts`), and utilities; feature folders match module IDs cleanly.
3. **Dependency Management:** Python dependencies pinned via `uv.lock` / `poetry.lock` (`pyproject.toml` separates runtime deps from `dev` test/lint deps); Node dependencies pinned via `package-lock.json`; Renovate/Dependabot + Trivy monitor lockfiles continuously.
4. **Configuration Management:** Zero hardcoded secrets or URLs; `backend/app/core/config.py` validates every required variable at startup and refuses to boot in `APP_ENV=production` if debug flags or insecure dev secrets are detected.

---

## 22. Development Roadmap & Prioritised Backlog

Execution spans **10 sequential phases**, ordered strictly by technical dependency so foundational security, multi-tenancy, and canonical telemetry precede downstream correlation and compliance automation.

### Phase 1: Project Foundation and Authentication
* **Objectives:** Establish monorepo, Docker Compose dev environment, PostgreSQL RLS tenancy core, RBAC, Authentication (`M-02`), Onboarding (`M-03`), Org Management (`M-15`, `M-18`), and Dark Navy UI Shell.
* **Features:** User registration, Argon2id login, TOTP MFA, JWT + refresh token rotation, Org creation, RBAC matrix, Landing Page (`M-01`), Asset/Domain base models (`M-13`).
* **Dependencies:** None (greenfield baseline).
* **Development Tasks:** Configure FastAPI core middleware, RLS context setter (`SET LOCAL`), hash-chained `audit_logs`, React + Tailwind design tokens, AppShell navigation.
* **Database Work:** Create `organizations`, `users`, `roles`, `permissions`, `role_permissions`, `user_roles`, `user_sessions`, `assets`, `domains`, `audit_logs`, `integrations` (for ingestion keys).
* **API Work:** Implement `/auth/*`, `/organizations/*`, `/assets/*`, `/audit-logs`.
* **Frontend Work:** Build `M-01`, `M-02`, `M-03`, `M-13` (basic inventory), `M-15`, `M-18`, and shared `<TelemetryTable />`/`<RiskBadge />` library.
* **Testing Requirements:** Mandatory Pytest **RLS Cross-Tenant Isolation Suite**, RBAC permission matrix suite, token reuse detection test, Vitest shell tests.
* **Deliverables:** Running local Compose stack + authenticated multi-tenant SaaS skeleton with CI security gates.
* **Definition of Done (DoD):** 0 RLS isolation failures; MFA enforced on privileged roles; `audit_logs` immutability trigger verified; CI green.
* **Risks:** Incomplete RLS coverage on new tables → Mitigated via CI Alembic RLS assertion check.

### Phase 2: Central Event Pipeline and BankShield
* **Objectives:** Build the canonical ingestion/normalization pipeline, WebSocket live stream (`M-05`), Notification foundations (`M-17`), and Engine 1 **BankShield (`M-06`)**.
* **Features:** Ingestion API (`202 Accepted`), privacy scrubber, Redis Streams consumer, GeoIP/ASN enrichment, brute-force & impossible-travel rules, Isolation Forest cold-start baseline, Live Threat Monitor, WebSocket push.
* **Dependencies:** Phase 1 (Auth, Tenancy, Assets, API keys).
* **Development Tasks:** Implement `EventBus` (`RedisStreamsBus`), OCSF normalizer worker, `worker-ml` Isolation Forest baseline, Redis Pub/Sub WS broker, synthetic auth generator.
* **Database Work:** Partitioned `security_events`, `threat_alerts` (deduplication), `risk_scores`, `model_versions`, `model_predictions`, `notifications`, `notification_preferences`.
* **API Work:** `/bankshield/events`, `/logins`, `/suspicious-activities`, `/risk-scores`, `/alerts`, `/ws/v1/live-events`, `/notifications/*`.
* **Frontend Work:** `M-05` Live Threat Monitor, `M-06` BankShield Dashboard, `M-17` Notification Drawer & Preferences.
* **Testing Requirements:** Latency benchmark (`POST /events P95 <= 80ms`), brute-force deduplication test, prohibited `password` field rejection test, WS multi-tenant subscription guard test.
* **Deliverables:** End-to-end streaming BankShield detection + live browser alerts.
* **DoD:** Simulated credential-stuffing/impossible-travel stream raises deduplicated alerts in UI `< 5s`.
* **Risks:** High alert noise on default rules → Mitigated via sliding-window deduplication & tunable thresholds.

### Phase 3: LeakWatch
* **Objectives:** Implement Engine 2 **LeakWatch (`M-07`)** with mandatory domain ownership verification and metadata-only breach intelligence.
* **Features:** DNS TXT / HTTPS `.well-known` verification worker, external breach metadata adapter interface + sandbox mock/feed, severity classification, exposure remediation tracker.
* **Dependencies:** Phase 1 (`domains`, `assets`), Phase 2 (`threat_alerts`, `notifications`).
* **Development Tasks:** Build `dnspython` verifier, `BreachFeedAdapter` with strict credential-stripping sanitizer, scheduled domain polling beat task.
* **Database Work:** `exposed_assets` table + RLS policies + unique hash constraint.
* **API Work:** `/leakwatch/domains`, `/verify`, `/exposures`, `/breach-history`, `/config`.
* **Frontend Work:** `M-07` LeakWatch Dashboard + domain verification wizard inside `M-03` & `M-13`.
* **Testing Requirements:** Public email domain rejection (`gmail.com`), unverified domain scan block (`403`), verification that password keys in upstream mock responses are never persisted.
* **Deliverables:** Working domain verification & breach exposure tracking workspace.
* **DoD:** Only cryptographically verified corporate domains execute checks; 0 credential secrets stored anywhere in DB/logs.
* **Risks:** External breach API pricing/quota limits during dev → Mitigated via clean mockable adapter + explicit Proposed Contract boundary.

### Phase 4: API Guardian
* **Objectives:** Build Engine 3 **API Guardian (`M-08`)** with strict authorization controls and SSRF-hardened scanning workers.
* **Features:** OpenAPI 3.x YAML/JSON importer, endpoint inventory, non-destructive checks (TLS, security headers, CORS, error leakage, bounded rate limit, test-token BOLA), OWASP API Top 10 mapping.
* **Dependencies:** Phase 1 (`domains`, `assets`), Phase 2 (`scan` notifications).
* **Development Tasks:** Build `ssrf_guard.py` DNS-pinning HTTP client, safe `yaml.safe_load` OpenAPI parser, isolated scan worker tasks, token redaction in evidence.
* **Database Work:** `api_endpoints`, `scan_jobs`, `vulnerabilities`, `remediation_tasks`.
* **API Work:** `/api-guardian/endpoints`, `/scans`, `/scans/{id}`, `/vulnerabilities/*`.
* **Frontend Work:** `M-08` API Guardian Dashboard, OpenAPI upload modal, OWASP breakdown charts, redacted HTTP evidence drawer.
* **Testing Requirements:** SSRF unit/integration suite targeting `169.254.169.254`, `127.0.0.1`, `10.0.0.1`, HTTP redirect traps; BOLA test against intentionally vulnerable local mock API fixture.
* **Deliverables:** Authorised API inventory & vulnerability scanner.
* **DoD:** SSRF guard blocks 100% of private/metadata IPs; scan evidence redacts all auth headers.
* **Risks:** Active scans overloading fragile staging APIs → Mitigated via hard `<= 10 RPS` cap & 5xx circuit breaker.

### Phase 5: FraudSense AI
* **Objectives:** Build Engine 4 **FraudSense AI (`M-09`)** combining behavioral rules, synthetic dataset pipelines, Isolation Forest + GBDT models, and explainable SHAP reviews.
* **Features:** Pseudonymized transaction ingestion, synthetic financial simulator, 30d rolling feature extraction, hybrid ML scoring, SHAP driver explanation, human feedback disposition loop.
* **Dependencies:** Phase 2 (ML inference infra, BankShield auth risk scores for cross-engine features).
* **Development Tasks:** Build `synthetic_generator`, train benchmark models (`PR-AUC >= 0.72`), build PCI/PAN Luhn regex blocker, implement feedback-to-`model_predictions` pipeline.
* **Database Work:** `transactions_metadata` table + RLS + `model_predictions` links.
* **API Work:** `/fraudsense/transactions`, `/analyze`, `/scores`, `/cases`, `/cases/{id}/feedback`.
* **Frontend Work:** `M-09` FraudSense Dashboard (explicitly separating Anomaly Queue from Confirmed Fraud), SHAP bar breakdown, Synthetic Simulator panel.
* **Testing Requirements:** Raw PAN/CVV rejection (`422`), offline ML model holdout evaluation gates, rules-fallback test when ML worker unavailable.
* **Deliverables:** Explainable transaction anomaly scoring engine & synthetic benchmark suite.
* **DoD:** Models meet `PR-AUC` & `FPR` targets on synthetic validation; UI never claims automated fraud confirmation.
* **Risks:** High false-positive rate in cold-start accounts → Mitigated via peer-group baselines & explicit analyst tuning feedback.

### Phase 6: SecureBank Auditor
* **Objectives:** Build Engine 5 **SecureBank Auditor (`M-10`)** integrating Trivy, OSV, NVD, CISA KEV, Bandit, and TLS auditing.
* **Features:** SBOM/lockfile upload, container tag auditing, Python Bandit SAST, passive SSL/TLS grading, CISA KEV patch prioritization, audit drift history.
* **Dependencies:** Phase 4 (`scan_jobs`, `vulnerabilities`, `remediation_tasks` schemas).
* **Development Tasks:** Build hardened `Dockerfile.scanner` (`trivy` + `bandit` non-root), implement NVD/OSV/KEV local sync jobs, implement TLS socket grader.
* **Database Work:** Extend/index `vulnerabilities` for `cve_id`, `is_kev_listed`, `priority_score`, `package_name`.
* **API Work:** `/auditor/jobs`, `/findings/cves`, `/reports/dependencies`, `/findings/misconfigurations`.
* **Frontend Work:** `M-10` SecureBank Auditor Dashboard, KEV prioritization matrix, TLS scorecard, remediation assignment modal.
* **Testing Requirements:** Subprocess command injection test on OCI tags, Trivy/Bandit fixture parsing tests, corrupted SBOM handling.
* **Deliverables:** Automated SCA/container/TLS/SAST audit engine with KEV prioritization.
* **DoD:** Vulnerable sample SBOM/container detects expected CVEs, boosts KEV priority score, and spawns remediation tasks cleanly.
* **Risks:** External NVD rate limits → Mitigated via local async catalog mirror.

### Phase 7: Central Intelligence Hub
* **Objectives:** Connect all 5 engines via cross-module correlation, attack surface visualization (`M-04`, `M-11`), threat intel IOC lookups, and grounded AI investigation briefs.
* **Features:** Main Overview Dashboard (`M-04`), Central Intelligence Center (`M-11`), sliding-window cross-engine correlation rules (`CORR-001`..`CORR-010`), entity correlation graph, threat intel lookup, AI investigation summarizer + deterministic fallback.
* **Dependencies:** Phases 2–6 (All 5 engines emitting normalized alerts/findings).
* **Development Tasks:** Build `tasks_correlator.py` graph join engine, prompt-injection-hardened `BriefGenerator`, enterprise risk posture aggregator, Integration Management (`M-16`).
* **Database Work:** Cross-engine index tuning on `threat_alerts` & `assets`; materialized summary views/Redis caches.
* **API Work:** `/intelligence/correlate`, `/threat-intel`, `/investigations/{id}/summary`, `/risk-posture`, `/integrations/*`.
* **Frontend Work:** `M-04` Main Overview Dashboard, `M-11` Central Intelligence Center (interactive entity graph), `M-16` Integration Management.
* **Testing Requirements:** End-to-end 3-engine correlation scenario test (`LW + BS + AG` → 1 Investigation Case without `"confirmed_breach"` label); prompt injection defense test; LLM disabled fallback test.
* **Deliverables:** Unified cross-engine intelligence and posture plane.
* **DoD:** Cross-engine correlation creates prioritized incident case with accurate evidence citations in `< 60s`.
* **Risks:** Slow graph queries across large alert tables → Mitigated via asset-indexed sliding window queries & Redis caching.

### Phase 8: Incident Response, Reporting & Platform Admin
* **Objectives:** Complete Incident Response Center (`M-12`), Compliance Reports (`M-14`), Email Escalation SLA (`6.20`), and Platform Administration (`M-19`).
* **Features:** Full incident state machine, S3 Object Lock evidence vault, optimistic locking, CERT-In 6h assessment indicator, PDF/CSV/JSON async reports, escalation cron, Platform Admin health/ML drift console.
* **Dependencies:** Phase 7 (Correlated alerts & briefs).
* **Development Tasks:** Implement S3 Object Lock evidence uploader, sandboxed WeasyPrint PDF renderer, CSV formula-injection sanitizer, email retry/DLQ + escalation sweep, `/admin/*` aggregate queries.
* **Database Work:** Finalize `incidents`, `incident_evidence`, `remediation_tasks` constraints & indexes.
* **API Work:** `/incidents/*`, `/remediation-tasks/*`, `/reports/*`, `/admin/*`.
* **Frontend Work:** `M-12` Incident Response Center, `M-14` Reports & Compliance, `M-19` Platform Admin Console.
* **Testing Requirements:** Incident concurrent edit `409 Conflict`, closure without disposition `422`, CSV `=CMD()` sanitization test, escalation timer test, super-admin zero-tenant-payload verification.
* **Deliverables:** Complete enterprise SOC workflow & audit-ready reporting suite.
* **DoD:** Analysts can triage, attach hashed evidence, track remediation, close incidents, and export watermarked/verified PDFs.
* **Risks:** WeasyPrint memory spikes on huge reports → Mitigated via separate worker concurrency cap & row streaming for CSV/JSON.

### Phase 9: Security Hardening and QA
* **Objectives:** Execute exhaustive security validation, load benchmarking, accessibility audit, ML drift testing, and bug burn-down across all 19 modules.
* **Features:** Zero new features—pure hardening, tuning, and verification.
* **Dependencies:** Phases 1–8 feature complete.
* **Development Tasks:** Run OWASP ZAP full baseline/API scan on Staging, Locust `500 EPS` load test, Playwright full regression suite, Axe-core WCAG 2.2 AA audit, third-party dependency cleanup.
* **Database Work:** Query plan (`EXPLAIN ANALYZE`) tuning across all high-volume queries, partition automation verification.
* **API Work:** Rate-limit calibration, header/CSP tightening, security error message audit (zero stack-trace leakage).
* **Frontend Work:** Fix all Axe-core accessibility violations, responsive tablet checks, empty/error state polish.
* **Testing Requirements:** 0 open Critical (`P0`) or High (`P1`) bugs; verified PITR backup restore drill.
* **Deliverables:** Hardened Release Candidate (`v1.0.0-rc1`) + Security & Performance Test Sign-Off Report.
* **DoD:** All release acceptance gates (Section 25) passed and signed off.
* **Risks:** Performance bottlenecks under `500 EPS` sustained load → Mitigated early via Locust benchmarks & OpenSearch offload tuning.

### Phase 10: Deployment and Production Readiness
* **Objectives:** Provision production AWS infrastructure via Terraform, complete legal/regulatory verification gates, activate observability/alerting, and execute controlled launch.
* **Features:** Multi-AZ RDS, ECS Fargate Blue/Green, WAF, KMS/Secrets Manager, Chrony NTP sync, Fluent Bit + Prometheus/Grafana alerts, Customer Sandbox Onboarding launch.
* **Dependencies:** Phase 9 QA/Security sign-off + Legal review of DPDPA/CERT-In requirements.
* **Development Tasks:** Terraform apply prod VPC/ECS/RDS, verify automated WAL backups, configure PagerDuty/Slack ops alerts, run production smoke suite.
* **Database Work:** Provision RDS PostgreSQL 16 Multi-AZ (`ap-south-1`), non-superuser app role, automated partition job.
* **API / Frontend Work:** CloudFront + WAF + ALB production routing, TLS 1.3 + HSTS verification.
* **Testing Requirements:** Post-deploy non-destructive smoke tests, failover/rollback dry run in staging mirror, synthetic tenant canary verification.
* **Deliverables:** Live Production CYBERSHIELD AI SaaS + Runbooks + Operational On-Call Playbooks.
* **DoD:** Production health green; RPO/RTO backup verified; 0 P0/P1 alerts during 48h soak test.
* **Risks:** Cloud cost drift or misconfigured IAM roles → Mitigated via Terraform IAM least-privilege review & AWS Budget alerts.

---

### 22.1 Prioritised Master Backlog (`P0` / `P1` / `P2`)

| Priority | Backlog ID | Epic / Capability | Target Phase |
|---|---|---|---|
| **P0** | `BL-01` | Multi-tenant Auth, Argon2id, EdDSA JWT, Refresh Rotation, TOTP MFA & PostgreSQL FORCE RLS | Phase 1 |
| **P0** | `BL-02` | RBAC Matrix, Hash-Chained Append-Only `audit_logs`, Asset Inventory & Domain Verification | Phase 1 |
| **P0** | `BL-03` | Redis Streams Canonical Event Ingestion, Privacy Filter & WebSocket Live Stream | Phase 2 |
| **P0** | `BL-04` | BankShield Rules (Brute Force, Impossible Travel, Device) + Isolation Forest Baseline | Phase 2 |
| **P0** | `BL-05` | LeakWatch Verified Domain Monitoring & Metadata-Only Exposure Storage | Phase 3 |
| **P0** | `BL-06` | API Guardian OpenAPI Importer, SSRF Guard & Authorised OWASP API Top 10 Checks | Phase 4 |
| **P0** | `BL-07` | FraudSense Synthetic Generator, Hybrid ML + SHAP Explainability & Feedback Loop | Phase 5 |
| **P0** | `BL-08` | SecureBank Auditor Trivy/OSV/KEV CVE Scanning & Priority Scoring | Phase 6 |
| **P0** | `BL-09` | Central Intelligence Hub Cross-Engine Correlation & Deduplication | Phase 7 |
| **P0** | `BL-10` | Incident Response State Machine, S3 Evidence Vault & Notification Escalation | Phase 2 / 8 |
| **P1** | `BL-11` | SecureBank Auditor Bandit Python SAST & Passive TLS Configuration Grader | Phase 6 |
| **P1** | `BL-12` | Grounded AI Investigation Brief Summarizer (with Deterministic Fallback) | Phase 7 |
| **P1** | `BL-13` | Async PDF/CSV/JSON Executive & Compliance Report Exports (`M-14`) | Phase 8 |
| **P1** | `BL-14` | External Integrations (`AbuseIPDB`, `Slack/Teams`, `Splunk HEC`, `OpenSearch` Cluster) | Phase 7 / 8 |
| **P1** | `BL-15` | Platform SuperAdmin Health, Quota & ML Drift (`PSI`) Console (`M-19`) | Phase 8 |
| **P2** | `BL-16` | Apache Kafka EventBus Adapter for `> 5,000 EPS` Enterprise Ingestion | Post-MVP |
| **P2** | `BL-17` | AWS Security Hub / GuardDuty Cross-Account IAM Connector | Post-MVP |
| **P2** | `BL-18` | Enterprise SAML 2.0 / OIDC SSO & WebAuthn / FIDO2 Hardware Keys | Post-MVP |
| **P2** | `BL-19` | Bi-directional SOAR Playbooks (Approval-Gated IdP Session Revocation) | Post-MVP |

---

## 23. Product Business Model

> [!WARNING]
> **Commercial Assumptions Requiring Market Validation:**  
> No commercial unit prices are fabricated in this blueprint. All tier structures, entitlement bounds, and pricing dimensions below are **proposed hypotheses** that must be validated through structured pricing interviews with target CISOs, NBFCs, fintech founders, and SaaS buyers prior to commercial launch.

### 23.1 Target Customer Segments
* **Primary ICP (Ideal Customer Profile):** Growth-stage fintechs, NBFCs, payment aggregators, digital lending platforms, and regulated B2B SaaS providers (`50–1,000` employees) lacking a 24/7 internal SOC + custom ML fraud engineering team.
* **Secondary ICP:** Mid-market commercial banks seeking unified cyber-fraud correlation or supplementary API/leak intelligence alongside existing core banking SIEMs.

### 23.2 Proposed SaaS Packaging Tiers *(Hypotheses)*

| Plan Tier | Target Buyer | Included Engines & Capabilities | Proposed Packaging Bounds *(Unvalidated Assumptions)* | Support & SLA |
|---|---|---|---|---|
| **Free Demo / Sandbox** | Evaluators, Security Engineers, Technical Buyers | Full 5-engine UI exploration using seeded synthetic data, up to 1 verified domain (passive LeakWatch demo), limited SBOM/OpenAPI uploads | Time-boxed (`14–30 days`) or volume-capped sandbox; **zero SLA**, synthetic/non-production telemetry only | Community / Self-serve docs |
| **Starter Plan** | Early-stage SaaS & Seed/Series-A Fintechs | BankShield + LeakWatch + API Guardian (passive/basic) + SecureBank Auditor (SBOM/Deps) + Standard Dashboards | Small verified domain count, capped monthly event volume, `90-day` hot retention (up to `180d` audit logs) | Business-hours email support |
| **Professional Plan** | Scaling Fintechs, Payment Apps, Mid-Market SaaS | All 5 Engines (`BankShield`, `LeakWatch`, `API Guardian`, `FraudSense AI`, `SecureBank Auditor`) + Central Intelligence Hub correlation + SIEM/ChatOps webhooks + Compliance Reports | Mid-tier monthly event & transaction scoring allowance, `180-day` hot retention (`365d` audit logs), OpenSearch enabled | Priority support + dedicated onboarding workshop |
| **Enterprise Plan** | Regulated Banks, Large NBFCs, Multi-Entity Enterprises | Full platform + Custom ML threshold calibration + Kafka scale ingestion (`> 5,000 EPS`) + Multi-workspace RBAC + Dedicated VPC/BYOK KMS option (Post-MVP) | Custom contracted volume, `365d+` retention with multi-year cold S3 archive, custom regulatory audit support packs | 24/7 P1 SLA + Dedicated Solutions Engineer / TAM |

### 23.3 Possible Pricing Dimensions *(Requiring Validation)*
1. **Monthly Ingested Security Events & Scored Transactions (Usage-Based Tier):** Aligns infrastructure OpenSearch/worker cost directly with customer volume.
2. **Monitored Digital Assets:** Verified domains, active API endpoint count, and container/repository audit seats.
3. **Data Retention Window:** Extending hot searchable storage beyond base `180 days` (`365d` / `3y` / `7y` regulatory archives).
4. **Compliance & Deployment Add-Ons:** Dedicated single-tenant VPC / India-localised KMS BYOK option.

### 23.4 Customer Onboarding, Support, Adoption & Expansion
* **Guided Onboarding:** Self-serve 4-step wizard (`M-03`) seeds realistic synthetic attacks in `< 5 minutes` so buyers experience value before configuring production webhooks; Professional/Enterprise tiers receive white-glove integration pairing for IdP/SIEM ingestion keys and domain TXT setup.
* **Product Adoption Strategy:** "Time-to-First-Correlated-Insight" metric—encourage uploading 1 OpenAPI spec + 1 SBOM + verifying 1 domain in week 1, immediately generating an executive posture score.
* **Future Expansion Vectors:** Cloud Security Posture Management (CSPM), mobile banking SDK telemetry integrity checks, automated SOAR containment playbooks, and partner MSSP multi-tenant management console.

---

## 24. Risks and Limitations Register

| Risk ID | Risk Category | Description & Operational Impact | Likelihood | Impact | Mitigation Strategy | Residual Risk | Risk Owner |
|---|---|---|---|---|---|---|---|
| **RSK-01** | **False Positives** | Over-sensitive rules/ML thresholds flood analysts with benign alerts (e.g., legitimate VPNs or large treasury payouts), causing alert fatigue. | High | High | Sliding-window deduplication, shadow-mode threshold calibration during onboarding, hybrid rules + ML weighting, analyst suppression/feedback loop (`M-09`, `M-12`). | Medium | ML Lead & SOC Product |
| **RSK-02** | **False Negatives** | Sophisticated low-and-slow attackers split probes/transfers below thresholds or exploit novel zero-day API logic missed by static signatures. | Medium | Critical | Combine unsupervised Isolation Forest (novelty) with multi-day Hub correlation rules, continuous KEV updates, and clear expectation setting (defense-in-depth, never 100% guarantee). | Medium | Security Architecture & ML Lead |
| **RSK-03** | **Incomplete Threat Intelligence** | External feeds (AbuseIPDB, HIBP, NVD) may lag newly emerging threat actors or newly disclosed breaches. | High | Medium | Fuse multiple public feeds (`OSV + NVD + CISA KEV`), emphasize behavioral/anomaly signals independent of known IOCs, display explicit feed freshness timestamps. | Medium | Threat Intel / Integrations Lead |
| **RSK-04** | **Data Privacy Risks** | Accidental ingestion of plaintext passwords, raw PANs/CVVs, or unmasked customer PII creates DPDPA/PCI exposure. | Medium | Critical | Strict API boundary privacy filter (`422` reject on prohibited keys/Luhn PAN patterns), salted pseudonymous `actor_ref` tokens, LeakWatch metadata-only persistence, log scrubbers. | Low | Security Architect & Legal |
| **RSK-05** | **Integration Failures** | Upstream APIs (breach feeds, OSV, SMTP, customer Slack webhooks) experience downtime, rate limits (`429`), or schema drift. | High | Medium | Local PostgreSQL/Redis mirrors for NVD/KEV/OSV, circuit breakers, exponential retries with DLQ, graceful UI staleness indicators without blocking core ingestion. | Low | Backend & Integrations Eng |
| **RSK-06** | **Model Drift** | Seasonal spending shifts (e.g., festive sale surges), new product channels, or synthetic-to-real distribution shift degrade ML `PR-AUC`. | High | High | Daily PSI & KS-test drift monitors (`M-19`), analyst feedback precision tracking, scheduled retraining pipelines with shadow-canary evaluation gates. | Medium | AI/ML Engineer |
| **RSK-07** | **Performance Limitations** | Unbounded alert bursts, expensive OpenSearch/JSONB queries, or concurrent Trivy/ZAP scans degrade dashboard responsiveness. | Medium | High | `202 Accepted` async ingestion, separate Redis worker queues per workload, monthly PostgreSQL partitioning, read replica offload, scan RPS & concurrency caps. | Low | Principal Architect |
| **RSK-08** | **Cost of Infrastructure** | High telemetry volume inflates OpenSearch EBS, RDS IOPS, and LLM API token bills, eroding SaaS margins. | Medium | Medium | Tiered retention lifecycle (hot PG/OS → warm → S3 Parquet), alert deduplication before storage bloat, deterministic brief fallback minimizing paid LLM calls, tenant EPS quotas. | Medium | DevOps & FinOps |
| **RSK-09** | **Multi-Tenant Security** | A developer query omission or broken cache key exposes Tenant A incidents/vulnerabilities to Tenant B. | Low | Critical | Dual isolation: JWT-derived `org_id` + PostgreSQL `FORCE ROW LEVEL SECURITY` (`non-superuser` app role) + org-prefixed Redis/S3/OpenSearch keys + mandatory CI RLS bypass tests. | Very Low | Security Architect |
| **RSK-10** | **Regulatory Requirements** | Misinterpreting DPDPA 2023 obligations, CERT-In 6h reporting / 180d India log retention rules, or RBI localization mandates. | Medium | High | Default deployment in `ap-south-1`, `>= 180d` audit retention floor, NTP sync, pseudonymization, plus mandatory pre-launch legal counsel review gate (`Section 28`). | Medium | Legal & Compliance |
| **RSK-11** | **External API Dependency & Licensing** | Commercial breach feeds or LLM providers change licensing terms restricting multi-tenant SaaS use or raise prices sharply. | Medium | Medium | Pluggable adapter abstractions (`BreachFeedAdapter`, `BriefGenerator`), deterministic offline template fallback for summaries, licensing verification checklist prior to vendor lock-in. | Low | Product & Legal |
| **RSK-12** | **Operational Complexity** | Maintaining 5 engines, ML models, OSS scanners, PostgreSQL partitions, Redis, and OpenSearch strains a lean ops team. | Medium | High | Modular Monolith (avoiding microservices sprawl), OpenSearch optional for minimal starter setups, Terraform IaC automation, automated partition/backup scripts, centralized observability. | Low-Medium | DevOps Lead |

---

## 25. Acceptance Criteria & Traceability Matrix

### 25.1 System-Wide Release Acceptance Criteria (Production Readiness Gates)
1. **Functional Completeness:** All `P0` requirements (`FR-*` across Phases 1–8) verified end-to-end via automated tests and Playwright E2E flows.
2. **Zero Cross-Tenant Leakage:** 100% pass rate on automated PostgreSQL RLS, API BOLA, and WebSocket channel isolation tests across multi-tenant fixtures.
3. **Security & Privacy Compliance:** `Bandit` and `Trivy` report 0 unresolved Critical/High vulnerabilities in application code/images; `OWASP ZAP` staging scan clears 0 Critical/High alerts; SSRF test suite blocks 100% of private/metadata targets; prohibited credential/PAN edge-rejection verified.
4. **Performance Benchmarks:** `Locust` load test sustains `500 EPS` burst with `POST /events P95 <= 80ms`, `GET dashboard P95 <= 300ms`, and E2E streaming alert latency `P95 <= 5s`.
5. **ML Quality Gate:** Synthetic holdout validation achieves `PR-AUC >= 0.72`, `Recall@FPR<=2% >= 0.78`, inference latency `<= 25ms`, and verified fallback to rules mode.
6. **Accessibility & DR:** `Axe-core` audit confirms 0 WCAG 2.2 AA violations; quarterly RDS PITR backup restoration verified (`RPO <= 15m`, `RTO <= 60m`).

### 25.2 Requirements Traceability Matrix (RTM)

| Requirement ID | Application Module(s) | Primary API Endpoint(s) | Primary Database Table(s) | Verification / Test Scope | Target Phase |
|---|---|---|---|---|---|
| `FR-AUTH-001..002` | `M-02` Auth | `/api/v1/auth/{register,login,logout,refresh,mfa/*,password-reset/*}` | `users`, `user_sessions`, `audit_logs` | Auth unit, token replay, lockout, TOTP tests | Phase 1 |
| `FR-AUTH-003..004` | `M-15` RBAC, Platform-wide | All `/api/v1/*` | `roles`, `permissions`, `role_permissions`, `user_roles` + All RLS tables | Parameterized RBAC matrix + Cross-tenant RLS suite | Phase 1 |
| `FR-ORG-001..002` | `M-03`, `M-18` Org Settings | `/api/v1/organizations`, `/onboarding`, `/ingestion-keys` | `organizations`, `integrations`, `audit_logs` | Onboarding E2E, API key hash/revocation test | Phase 1 |
| `FR-ASM-001..002` | `M-13` Assets & ASM | `/api/v1/assets/*`, `/api/v1/leakwatch/domains/{id}/verify` | `assets`, `domains` | DAG cycle test, DNS TXT verification gate test | Phase 1 / 3 |
| `FR-BS-001..003` | `M-05`, `M-06` BankShield | `/api/v1/bankshield/*`, `/ws/v1/live-events` | `security_events`, `threat_alerts`, `risk_scores`, `model_predictions` | Brute-force dedup, impossible travel, `password` reject `422`, WS test | Phase 2 |
| `FR-LW-001..003` | `M-07` LeakWatch | `/api/v1/leakwatch/*` | `domains`, `exposed_assets`, `threat_alerts` | Unverified block `403`, public domain reject, secret-strip check | Phase 3 |
| `FR-AG-001..003` | `M-08` API Guardian | `/api/v1/api-guardian/*` | `api_endpoints`, `scan_jobs`, `vulnerabilities`, `remediation_tasks` | OpenAPI import, SSRF metadata IP block, BOLA fixture scan | Phase 4 |
| `FR-FS-001..003` | `M-09` FraudSense AI | `/api/v1/fraudsense/*` | `transactions_metadata`, `model_versions`, `model_predictions`, `threat_alerts` | Raw PAN reject `422`, ML PR-AUC gate, rules fallback, analyst feedback | Phase 5 |
| `FR-SBA-001..003` | `M-10` SecureBank Auditor | `/api/v1/auditor/*` | `scan_jobs`, `vulnerabilities`, `remediation_tasks`, `assets` | Trivy/OSV/KEV SBOM test, OCI shell-injection block, TLS grader | Phase 6 |
| `FR-HUB-001..004` | `M-04`, `M-11` Intelligence Hub | `/api/v1/intelligence/*` | `security_events`, `threat_alerts`, `assets`, `incidents` | 3-engine correlation test, prompt injection test, LLM fallback test | Phase 7 |
| `FR-INC-001..003` | `M-12` Incident Response | `/api/v1/incidents/*`, `/api/v1/remediation-tasks` | `incidents`, `incident_evidence`, `remediation_tasks`, `audit_logs` | State transitions, `409` concurrency, `422` closure check, S3 SHA-256 | Phase 8 |
| `FR-RPT-001` | `M-14` Reports | `/api/v1/reports/*` | All finding/incident tables + `audit_logs` | PDF/JSON/CSV async export, CSV formula injection test | Phase 8 |
| `FR-NOTIF-001` | `M-17` Notifications | `/api/v1/notifications/*`, `/ws/v1/live-events` | `notifications`, `notification_preferences` | Deduplication window, SMTP retry/DLQ, 15m P1 escalation test | Phase 2 / 8 |
| `FR-INT-001` | `M-16` Integrations | `/api/v1/integrations/*` | `integrations`, `audit_logs` | Secret masking on GET, SSRF check on webhook test, KMS roundtrip | Phase 7 |
| `FR-ADM-001` | `M-19` Platform Admin | `/api/v1/admin/*` | `organizations`, `model_versions`, `audit_logs` | SuperAdmin `403` isolation for tenant roles; zero tenant payload check | Phase 8 |
| `NFR-PERF/SCAL` | All Platform | `/events`, `/dashboard`, `/ws` | Partitioned `security_events`, OpenSearch, Redis | Locust `500 EPS` & `100` concurrent users (`<= 80ms / 300ms`) | Phase 9 |
| `NFR-SEC/REL/ACC` | All Platform | All Endpoints & UI | All Tables + Backups | ZAP staging DAST, PITR restore drill, Axe-core WCAG 2.2 AA | Phase 9 / 10 |

---

## 26. Glossary

* **Anomaly Detection:** Statistical or machine-learning identification of observations deviating significantly from historical baseline behavior; **not** equivalent to confirmed malicious intent or fraud without human validation.
* **ASM (Attack Surface Management):** Continuous discovery, inventory, classification, and risk scoring of exposed organizational digital assets (domains, APIs, containers, accounts).
* **BOLA / IDOR (Broken Object Level Authorization):** OWASP API1:2023 vulnerability occurring when an API endpoint fails to verify that the authenticated subject owns or has rights to the requested object ID.
* **CERT-In:** Indian Computer Emergency Response Team, national nodal agency under Section 70B of the Information Technology Act, 2000.
* **CISA KEV:** Cybersecurity and Infrastructure Security Agency Known Exploited Vulnerabilities catalog—authoritative list of CVEs observed under active real-world exploitation.
* **CVSS:** Common Vulnerability Scoring System (`0.0–10.0`), standardized severity scoring framework maintained by FIRST.
* **DPDPA (2023):** India's Digital Personal Data Protection Act, 2023 governing lawful processing and protection of digital personal data.
* **Isolation Forest:** Unsupervised ensemble tree algorithm isolating anomalies via shorter average random partition path lengths.
* **OCSF (Open Cybersecurity Schema Framework):** Open standard taxonomy used to normalize heterogeneous security logs into consistent event categories and attributes.
* **OSV (Open Source Vulnerabilities):** Distributed open-source vulnerability database and query API aggregating advisories across Python, npm, Go, Linux, and container ecosystems.
* **PR-AUC:** Area Under the Precision-Recall Curve—preferred evaluation metric over ROC-AUC or Accuracy on heavily imbalanced threat/fraud datasets.
* **PSI (Population Stability Index):** Statistical metric measuring distribution shift between model training features/scores and live production inputs (`>= 0.25` signals major drift).
* **RLS (Row-Level Security):** PostgreSQL kernel-enforced policy filtering table rows dynamically per connection/transaction tenant context (`app.current_organization_id`).
* **SBOM (Software Bill of Materials):** Machine-readable dependency inventory (`CycloneDX` or `SPDX`) used for deterministic vulnerability auditing.
* **SHAP (SHapley Additive exPlanations):** Game-theoretic explainability method quantifying each input feature's positive or negative contribution to a specific ML prediction.
* **SSRF (Server-Side Request Forgery):** Attack tricking a server-side HTTP client into querying unintended internal VPC endpoints, loopback services, or cloud metadata IPs (`169.254.169.254`).
* **STRIDE:** Threat modeling methodology categorizing risks across Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, and Elevation of Privilege.

---

## 27. References and Technical Resources

1. **OWASP Top 10 (2021):** [https://owasp.org/Top10/](https://owasp.org/Top10/)
2. **OWASP API Security Top 10 (2023):** [https://owasp.org/API-Security/](https://owasp.org/API-Security/)
3. **OWASP Application Security Verification Standard (ASVS):** [https://owasp.org/www-project-application-security-verification-standard/](https://owasp.org/www-project-application-security-verification-standard/)
4. **NIST Cybersecurity Framework (CSF 2.0):** [https://www.nist.gov/cyberframework](https://www.nist.gov/cyberframework)
5. **NIST Secure Software Development Framework (SP 800-218):** [https://csrc.nist.gov/publications/detail/sp/800-218/final](https://csrc.nist.gov/publications/detail/sp/800-218/final)
6. **NIST Computer Security Incident Handling Guide (SP 800-61):** [https://csrc.nist.gov/publications/detail/sp/800-61/rev-2/final](https://csrc.nist.gov/publications/detail/sp/800-61/rev-2/final)
7. **FIRST CVSS Specification:** [https://www.first.org/cvss/](https://www.first.org/cvss/)
8. **OSV Vulnerability Database & Schema:** [https://osv.dev/](https://osv.dev/)
9. **NIST National Vulnerability Database (NVD):** [https://nvd.nist.gov/](https://nvd.nist.gov/)
10. **CISA Known Exploited Vulnerabilities (KEV) Catalog:** [https://www.cisa.gov/known-exploited-vulnerabilities-catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
11. **Aqua Security Trivy Documentation:** [https://aquasecurity.github.io/trivy/](https://aquasecurity.github.io/trivy/)
12. **PyCQA Bandit Python SAST:** [https://bandit.readthedocs.io/](https://bandit.readthedocs.io/)
13. **OWASP ZAP Documentation:** [https://www.zaproxy.org/docs/](https://www.zaproxy.org/docs/)
14. **PostgreSQL Row Security Policies:** [https://www.postgresql.org/docs/16/ddl-rowsecurity.html](https://www.postgresql.org/docs/16/ddl-rowsecurity.html)
15. **FastAPI & Pydantic v2 Documentation:** [https://fastapi.tiangolo.com/](https://fastapi.tiangolo.com/)
16. **Scikit-learn Anomaly Detection & Ensemble Docs:** [https://scikit-learn.org/stable/modules/outlier_detection.html](https://scikit-learn.org/stable/modules/outlier_detection.html)
17. **WCAG 2.2 Accessibility Guidelines:** [https://www.w3.org/TR/WCAG22/](https://www.w3.org/TR/WCAG22/)
18. **India Digital Personal Data Protection Act (DPDPA), 2023 & MeitY Notifications:** Official Gazette of India / MeitY Portal *(Requires Legal Counsel Verification)*
19. **CERT-In Cyber Security Directions (28 April 2022):** [https://www.cert-in.org.in/](https://www.cert-in.org.in/) *(Requires Legal Counsel Verification)*

---

## 28. Open Decisions and Assumptions

### 28.1 Explicit Product & Technical Assumptions
1. **ASSUMP-01 (Ingestion Integration Mode):** Enterprise tenants will emit authentication (`BankShield`) and pseudonymized transaction (`FraudSense`) telemetry via REST webhooks or lightweight log shippers rather than requiring CYBERSHIELD AI to connect directly to live core banking databases.
2. **ASSUMP-02 (Synthetic Training First):** Initial ML development and QA rely on deterministic synthetic datasets; supervised GBDT tuning on production patterns occurs strictly after customer DPAs and anonymised pilot telemetry exist.
3. **ASSUMP-03 (OpenSearch Optionality):** Local development and Starter tier deployments may run with `OPENSEARCH_ENABLED=false` (querying partitioned PostgreSQL directly) to minimize RAM/cost footprint, enabling OpenSearch in Professional/Enterprise high-volume tiers.
4. **ASSUMP-04 (Pricing & Packaging):** All SaaS plan tiers and entitlement limits in Section 23 are unvalidated hypotheses pending customer discovery.

### 28.2 Unresolved Architectural, Vendor & Legal Decisions

| Decision ID | Topic | Available Options | Tradeoffs | Recommended Default | Owner & Target Resolution |
|---|---|---|---|---|---|
| **DEC-01** | **Async Task Queue Library (`ARQ` vs. `Celery`)** | `ARQ` (native Python `asyncio` over Redis) vs. `Celery` (mature ecosystem, sync/async bridge, Beat scheduler) | `ARQ` fits FastAPI `asyncpg` natively with tiny footprint; `Celery` offers richer retry routing, Flower monitoring, and mature CPU-bound subprocess pools (`Trivy`, `Scikit-learn`). | **Celery + Redis** (for CPU/subprocess-heavy scan & ML workers) or **ARQ for IO + Celery for ML/Scans** — standardize on one before Phase 2. | Principal Architect — Before Phase 2 Kickoff |
| **DEC-02** | **API Guardian Active Scanner Engine (`Custom Python httpx` vs. `OWASP ZAP Daemon`)** | Custom async Python safe-check engine vs. containerized `OWASP ZAP` API daemon | Custom Python engine gives deterministic SSRF pinning, low RAM (~80MB vs ~1.5GB JVM), and clean OpenAPI checks; `ZAP` covers broader fuzzing payloads if heavy DAST is desired. | **Custom SSRF-Hardened Python Engine for MVP** (lightweight, predictable), optional `ZAP` worker profile for deep staging scans in Phase 4/V2. | AppSec Lead — Before Phase 4 Kickoff |
| **DEC-03** | **AI Investigation Brief Provider (`Self-Hosted/VPC LLM` vs. `Cloud LLM API` vs. `Template-Only`)** | Managed LLM API (e.g., AWS Bedrock `ap-south-1` / Gemini API) vs. local open-weights LLM vs. deterministic template only | Cloud APIs inside `ap-south-1` simplify ops; external non-Indian API endpoints trigger cross-border DPDPA/RBI review risks. | **Deterministic Template Engine + Optional In-Region `ap-south-1` LLM Toggle** (off by default in strict compliance mode). | Security Architect & Legal — Before Phase 7 |
| **DEC-04** | **Commercial Breach Feed Licensing (`LeakWatch`)** | HIBP Enterprise Domain API vs. commercial threat-intel breach provider vs. partner feed | HIBP Enterprise requires paid commercial multi-tenant licensing agreement; free public queries violate SLA/rate terms for SaaS multi-tenancy. | Abstract behind `BreachFeedAdapter`; validate commercial multi-tenant licensing terms prior to Phase 3 prod launch. | Product & Legal — Before Phase 3 Prod |
| **DEC-05** | **Legal Verification of DPDPA 2023 & CERT-In 2022 Applicability** | Confirm Data Processor DPA terms, cross-region disaster recovery restrictions, NIC/NPL NTP peering, and direct vs. customer CERT-In reporting obligations | Cannot finalize Indian banking enterprise contracts or cross-region S3 replication without formal legal opinion. | Keep all production data + WAL backups strictly inside **`ap-south-1` (Mumbai)** until legal counsel signs off on DR replication regions. | Legal Counsel — Before Phase 10 Production |
| **DEC-06** | **Internal Private Staging Scanning Agent** | Require tenant staging APIs to expose allowlisted public TLS edge vs. deploying an outbound-pull lightweight tenant Docker runner | Internal corporate APIs unreachable from SaaS cloud cannot be scanned by API Guardian unless an outbound-only tenant agent is offered. | Public verified HTTPS targets only in Phase 4 MVP; evaluate outbound-only Tenant Runner Agent for Post-MVP (`P2`). | Principal Architect — Post-MVP Roadmap |
