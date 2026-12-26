# CYBERSHIELD AI

A multi-tenant security platform for banks, NBFCs and fintechs. Five engines watch sign-ins, leaked credentials, APIs, payments and
software; the Intelligence Hub joins their findings into one case that a team can investigate, contain, close and report.

**[Open the live demo](https://cybershield-ai-x30g.onrender.com)** (made-up data) · [What is built and what is not](docs/status.md)

| Engine | What it does |
|---|---|
| BankShield | Scores sign-ins: brute force, password spraying, impossible travel, session hijack |
| LeakWatch | Finds company accounts in known breaches. Stores metadata only, never passwords |
| API Guardian | Safe, read-only checks of your own verified APIs against the OWASP API Top 10 |
| FraudSense AI | Scores transactions and explains each score |
| SecureBank Auditor | Finds vulnerable packages, unsafe code and weak TLS, with CISA known-exploited priority |

It only defends. It does not attack, exploit or scan anything that the customer has not proved to own.

## Run it on your computer

You need Docker with about 8 GB of memory.

```bash
cd infra
cp .env.example .env
docker compose up -d --build
```

Open <http://localhost:8080>, create an account, and tick "Load a synthetic demo workspace" in the last setup step. Emails, including the sign-up
link, arrive at <http://localhost:8025>. Stop with `docker compose down`; add `-v` to delete the data too.

Uploaded files and reports are kept in a Docker volume. To keep them in MinIO over the S3 protocol, as on AWS, see
[docker-compose.minio.yml](infra/docker-compose.minio.yml); you need a MinIO image, because MinIO no longer offers free ones.

Optional extras: `--profile search` starts OpenSearch (also set `OPENSEARCH_ENABLED=true`), `--profile monitoring` starts Prometheus on
<http://localhost:9090>.

A platform admin can only be made from the command line: `docker compose run --rm migrate python -m app.cli make-admin you@example.com`.

## Public demo

`infra/demo` holds the whole platform in one container of about 200 MB of memory, filled with made-up data. Anyone can enter with one click;
sign-up, uploads, scans, integrations and settings are switched off. It keeps nothing: every start is fresh. It is for showing the product, not for real data.

It runs at <https://cybershield-ai-x30g.onrender.com> on Render's free plan, which sleeps after 15 quiet minutes. The first visit after that takes a minute or two.

```bash
docker build -f infra/demo/Dockerfile -t cybershield-demo .
docker run --rm -p 10000:10000 cybershield-demo      # http://localhost:10000
```

## Develop without Docker

You need PostgreSQL 16, Redis 7, Python 3.13 with [uv](https://docs.astral.sh/uv/), and Node 22.

```bash
psql -U postgres -f infra/postgres-init.sql   # two logins and the database, once
scripts/dev_up.sh                             # API on :8000 and the workers
cd frontend && npm ci && npm run dev          # web app on :5173
uvx pre-commit install                        # quick checks before each commit
```

The API describes itself at <http://localhost:8000/docs> (development only). `scripts/demo_data.py` makes a workspace with one person per role.

## Where things are

| Folder | Contents |
|---|---|
| `backend/app/core` | Sign-in keys, permissions, rate limits, SSRF guard, audit chain, event bus |
| `backend/app/modules` | One folder per product area |
| `backend/app/ml` | Features, scoring and the trained models that ship with the product |
| `backend/app/workers` | Event stream consumer, background jobs and schedules |
| `backend/alembic` | Database migrations, including row-level security |
| `frontend/src` | React web app; one folder per screen under `features` |
| `ml_training` | Synthetic data and training scripts |
| `agent` | Small scanner that runs inside a private network |
| `infra` | Docker Compose, Prometheus rules and Terraform for AWS Mumbai |

## Documents

- [Master blueprint](docs/CYBERSHIELD_AI_MASTER_BLUEPRINT.md): the original specification
- [What is built and what is not](docs/status.md): every requirement with its proof
- [Decisions](docs/decisions.md): choices made while building, and why
- [Connect your systems](docs/integration-guide.md): sending events, webhooks, single sign-on, AWS, private scanning
- [Security and compliance](docs/security-and-compliance.md): controls, and the checklist for legal counsel
- [Testing](docs/testing.md) and [machine learning models](docs/models.md)
- Runbooks: [first deployment](docs/runbooks/first-deploy.md), [roll back](docs/runbooks/rollback.md), [API errors](docs/runbooks/api-errors.md),
  [slow or stuck events](docs/runbooks/ingest-lag.md), [database](docs/runbooks/database.md), [key rotation](docs/runbooks/key-rotation.md),
  [security incident](docs/runbooks/security-incident.md), [disaster recovery](docs/runbooks/disaster-recovery.md)
