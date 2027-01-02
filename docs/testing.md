# Testing

| What | Command | Time |
|---|---|---|
| Backend tests | `cd backend && ../scripts/test_databases.sh && uv run pytest -q -n 4 --dist loadfile` | 30 s |
| With Kafka and OpenSearch | set `KAFKA_BOOTSTRAP_SERVERS` and `OPENSEARCH_TEST_URL`, then `uv run pytest tests/test_services.py`. The containers are in `ci-backend.yml` | 10 s |
| Migrations and tenant isolation | `PYTHONPATH=. uv run python ../scripts/check_migrations.py` | 3 s |
| Web app unit tests | `cd frontend && npx vitest run --coverage` | 5 s |
| Browser tests | start the stack, make a workspace with `scripts/demo_data.py`, then `npx playwright test` | 1 min |
| Load: 500 events a second, 100 people | `uv run locust -f tests/load/locustfile.py --headless -u 100 -r 20 -t 1m --host http://localhost:8000` | 1 min |
| Live updates in 100 browsers | `uv run python tests/load/live_updates.py` | 20 s |
| Backup and restore | `scripts/dr_drill.sh` | 20 s |
| AWS rules without an account | `cd infra/terraform/modules/platform && terraform init -backend=false && terraform test` | 20 s |

## Results on 2026-12-26 (4 CPU, 15 GB machine; synthetic data)

| Target | Result |
|---|---|
| Sending events, 95th percentile 80 ms or less | 31 ms at 502 events a second |
| Dashboards 300 ms or less with 100 people | 32 ms |
| Payment check within 50 ms | 7.7 ms (95%), 3.6 ms (median), 600 payments one after another over HTTP on a laptop, 2 January 2027. One of them took 281 ms. Not yet run with parallel load or on AWS |
| Alert on screen within 5 s | 0.03 s from the API to 100 browsers |
| Detection speed of one worker | 625 events a second; 532 in an attack storm |
| Kafka path over 5,000 a second | 42,000 published and 116,000 read a second. This is the queue alone; detection at that rate needs about ten workers |
| Backend core coverage 85% | 86% |
| Web app coverage 80% | 97% |
| WCAG 2.2 AA | No violation that axe can find, on every screen at three sizes. The main screens also pass a keyboard-only test. Axe cannot find everything; a person with a screen reader should also try it |
| Restore | Correct to the moment, on a small local database |

Semgrep and Firefox run in the GitHub workflows. **Not run anywhere yet:** MinIO and anything on AWS.
