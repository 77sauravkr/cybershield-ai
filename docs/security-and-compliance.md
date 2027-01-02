# Security and compliance

## How the platform protects itself

| Risk | Control | Proof |
|---|---|---|
| One customer sees another's data | Every tenant table has forced row-level security in PostgreSQL. The application's login cannot bypass it. The organisation comes only from the signed token | `test_tenancy.py` tries every tenant table and address; `scripts/check_migrations.py` blocks a merge that adds a table without it |
| Stolen password | Argon2id, lockout after 5 failures, breached-password list, authenticator codes or passkeys. Required for privileged roles | `test_auth.py` |
| Stolen session | 15-minute access token in memory; refresh token works once, and a second use ends the whole session family | `test_auth.py` |
| Someone uses an unlocked computer or a stolen session for lasting harm | Approving containment, making or changing keys, sign-in settings, model promotion and raw data exports need a second step from the last 15 minutes. A token refresh does not renew it | `test_hardening.py` |
| Stolen ingestion key | End date, network list, optional client certificate and signed requests with replay protection. Refused uses are in the audit log | `test_hardening.py` |
| A master key leaks | Every stored secret names its key; `rewrap-secrets` moves them all to a new one without downtime | `test_hardening.py`, [runbook](runbooks/key-rotation.md) |
| Too much power for one role | Every address checks a permission; an admin cannot make an owner; containment needs two people | Role matrix in `test_tenancy.py` |
| Our scanner used against someone | Proof of domain ownership, written confirmation, private and cloud-metadata addresses blocked, DNS answer pinned, 10 requests a second at most | `test_core.py`, `test_engines.py` with a deliberately weak API |
| Card numbers or passwords reach us | Refused at the edge with `422`, and scrubbed from logs twice | `test_engines.py`, `test_core.py` |
| Someone edits history | Audit entries are chained by hash; the database refuses changes. Evidence files are locked in S3 | `python -m app.cli verify-audit` |
| A caller steers a customer's phone | Signals from the bank's app hold the payment, even after a correct code | `test_lab.py` |
| An intruder looks around unnoticed | Decoy keys and addresses; each use opens a P1 case | `test_lab.py` |
| An alarm stopped working and nobody knows | 30 known attacks can be played at any time; a missed one is shown as missed | `test_lab.py` |
| Script injection | React escaping, no raw HTML, strict content policy without inline scripts or styles, integrity hashes on the start files. Spreadsheet formulas in exports are neutralised | Browser and unit tests with hostile text |
| Hostile text aimed at the language model | Evidence is passed as data, answers must cite real evidence ids, no actions are possible, off by default | `test_hub.py` |
| Unsafe release | Bandit, Semgrep, Trivy, signed images with a contents list, human approval, automatic rollback | `.github/workflows` |

Results on 2026-12-26: Bandit, no medium or higher finding. Trivy, no high or critical finding with a fix in the backend and agent images. In the web image 16 packages from the
base image had fixes; the build now installs them, and CI will confirm it. The scanner image carries 6 high findings inside the Trivy program itself, which only its makers can fix.
OWASP ZAP, no failure on the web app or on 187 API addresses. An independent penetration test has **not** been done; get one before the first bank goes live.

## Known limits

- The platform has no certification (ISO 27001, SOC 2, PCI DSS). Do not send it card data.
- Erasing a customer removes database rows. Locked evidence and backups expire later on their own schedule.
- Model accuracy is measured on synthetic data only ([models](models.md)).

## Checklist for Indian legal counsel (TASK-062)

**This is engineering information, not legal advice.** The code supports these rules but does not make anyone compliant. No real customer data before counsel has signed each line.

| # | Question for counsel | What the platform does today | Counsel's answer, name, date |
|---|---|---|---|
| 1 | DPDP Act 2023: are we a Data Processor for customers and a Data Fiduciary for their staff's accounts? What must the contract say? | Processes on customer instruction; no other use | |
| 2 | DPDP Rules 2025 were notified on 14 November 2025, and most duties start eighteen months later. Which dates bind us and our customers? | | |
| 3 | The Rules ask for logs to be kept at least one year. Does that cover security events too? | Audit log 365 days and application logs 400 days by default; **security events 180 days**, adjustable up to 7 years | |
| 4 | Breach notice to the Data Protection Board and to the people affected: who sends it, when, with what? | Case timeline, evidence and export to support it | |
| 5 | Erasure against log retention and the 180-day evidence lock: which wins? | Lock length is a setting, fixed after the first production upload | |
| 6 | CERT-In Directions of 28 April 2022: do they bind us directly? Who is our contact point? | 6-hour timer and export on every P1 case. It never files a report by itself | |
| 7 | Logs for 180 days inside India | All data, logs and backups in Mumbai; at least 180 days enforced | |
| 8 | Clock synchronisation with NIC or NPL time servers | AWS Fargate uses Amazon's own time service, which we cannot repoint. Is it acceptable as traceable time? | |
| 9 | RBI and SEBI rules on outsourcing, audits and data localisation, for each customer | Data stays in Mumbai; audit trail; read-only connection | |
| 10 | Backups in a second region | Off | |
| 11 | Language model for briefs | Off. If used, where may it run? | |
| 12 | Breach data licence (Have I Been Pwned or other) for use on behalf of many customers | No licence; demo data only | |
| 13 | Open-source licences of what we ship, and the redistribution terms of vulnerability feeds | Contents list (SBOM) made for each image | |

Reading: [DPDP Rules 2025, SCC Online summary](https://www.scconline.com/blog/post/2025/12/26/digital-personal-data-protection-rules-2025-key-highlights/),
[PIB announcement](https://pib.gov.in/PressReleasePage.aspx?PRID=2190655),
[CERT-In Directions, KPMG summary](https://assets.kpmg.com/content/dam/kpmg/in/pdf/2022/07/cyber-security-incident-response.pdf). Counsel should work from the Gazette text.
