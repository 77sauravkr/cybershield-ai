# Decisions

Choices made while building, where the blueprint left a question open or contradicted itself. Each can be changed; the last column says how hard that is.

| # | Decision | Why | To change it |
|---|---|---|---|
| 1 | Celery with Redis for background jobs and schedules (DEC-01). A separate asyncio consumer reads the event stream | Scans and models are CPU and subprocess work, which Celery handles well. Events need batches, not one job each | Large |
| 2 | Our own API scanner, no OWASP ZAP inside the product (DEC-02) | It pins DNS answers, sends only safe requests and needs little memory. ZAP is used to test this product | Medium |
| 3 | Investigation briefs come from fixed templates. A language model is optional and off (DEC-03) | No customer data leaves India by default. Any OpenAI-compatible address works; every cited evidence id is checked either way | Setting |
| 4 | Breach feeds sit behind an adapter: Have I Been Pwned v3, or synthetic data (DEC-04) | The paid licence for multi-tenant use is a business step. Without a key the product says so and shows demo data only | Setting |
| 5 | All data and backups stay in ap-south-1 (DEC-05) | Copies outside India wait for legal advice. `backup_copy_region` turns them on | Setting |
| 6 | A private-network scanner agent that only makes outbound calls (DEC-06) | Internal APIs can be tested without opening a firewall port | Medium |
| 7 | Sign-in tokens use EdDSA. RS256 also works | The blueprint names both. EdDSA is smaller and faster | Setting |
| 8 | Domain ownership is proved in Phase 1, with the first asset | The blueprint and tracker disagreed (Phase 1 and Phase 3). No scan may run without it, so earlier is safer | None needed |
| 9 | The incidents table is created before the correlator | The tracker had TASK-044 write to a table that TASK-050 makes later | None needed |
| 10 | Passkeys are an extra second step, not a replacement for the password | Keeps one recovery path. Authenticator codes stay available | Medium |
| 11 | Containment actions need a second person and expire after 4 hours | One stolen analyst account must not be able to lock customers out | Setting in code |
| 12 | A single sign-on session is tied to its organisation. Platform admins cannot use single sign-on | One customer's identity provider must not open another customer, or the platform console | Medium |
| 13 | Dashboards update through one Redis subscription per API process | One per browser ran out of connections at about 100 open dashboards | None needed |
| 14 | Repeats of one alert in a batch are written once | An attack storm wrote the same row thousands of times and slowed detection from 533 to 150 events a second | None needed |
| 15 | If the database or Redis is down, workers wait and retry. Only events that fail for their own reasons go to the dead-letter stream | A short database failover would otherwise have thrown events away | None needed |
| 16 | Amazon ECS's own blue/green deployment, 10 minutes of watching, automatic return on errors | No extra deployment service to run | Medium |
| 17 | Terraform creates passwords as write-only values | They never appear in the state file or a plan | None needed |
| 18 | Evidence files are locked: 180 days, and in production not even an administrator can delete them | CERT-In asks for 180 days of logs. Check this with counsel, because it also delays erasure | Setting, before the first upload |
| 19 | Docker Compose keeps files in a volume; MinIO is optional | MinIO no longer offers free images, so a fresh clone could not start. `docker-compose.minio.yml` adds it with your own `MINIO_IMAGE`. AWS uses S3 | Setting |
| 20 | mypy runs with some checks switched off (see `backend/pyproject.toml`) | Full strict mode would need type stubs that some libraries lack. Tighten over time | Small steps |
| 21 | Critical actions need a second step from the last 15 minutes. Backup codes count | A stolen session must not be enough. Refusing backup codes would lock out a person who lost their phone, because privileged roles cannot switch two-step sign-in off. Each code works once and its use is in the audit log | Setting in code |
| 22 | CSV and JSON reports and the audit export need it; PDF reports do not | The first two carry raw rows. A PDF is a summary, and analysts make them all day | Small |
| 23 | Signed requests use their own secret, not the API key | We keep only a hash of the key, which cannot check a signature | Large |
| 24 | Signatures, network lists and certificates are optional for each key; an end date is not | Running customer feeds must not stop. Keys from before this release have no end date and are marked | Small |
| 25 | If Redis is down, signed requests are refused with 503 | Without it a replay cannot be noticed. The sender retries and nothing is lost | Small |
| 26 | The owner login may read and update encrypted rows of every tenant | Key rotation must reach all of them. That login already owns the tables; the running application sees no more than before | Medium |

Tables beyond the blueprint's 26: user_tokens, audit_chain_heads, suppression_rules, report_schedules, kev_catalog, vuln_advisories, threat_indicators,
feed_status, demo_inquiries, sso_connections, webauthn_credentials, soar_actions, scan_agents.

Sources for the AWS choices: [ECS blue/green with a load balancer](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/alb-resources-for-blue-green.html),
[Fluent Bit configuration from S3](https://github.com/aws/aws-for-fluent-bit/blob/mainline/use_cases/init-process-for-fluent-bit/README.md).
