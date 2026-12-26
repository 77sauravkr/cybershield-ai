#!/usr/bin/env bash
# Restart only the API of the local stack started by dev_up.sh.
set -euo pipefail
cd "$(dirname "$0")/../backend"
export APP_ENV=development COOKIE_SECURE=false SSRF_TEST_ALLOW_HOSTS="${SSRF_TEST_ALLOW_HOSTS:-127.0.0.1:8099}"
kill -- "-$(cat var/log/api.pid)" 2>/dev/null || true; sleep 2
nohup setsid uv run uvicorn app.main:app --port 8000 --no-access-log >var/log/api.log 2>&1 & echo $! >var/log/api.pid
for _ in $(seq 40); do curl -fs localhost:8000/api/v1/live >/dev/null && break; sleep 0.5; done
