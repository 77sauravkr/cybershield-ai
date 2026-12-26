#!/usr/bin/env bash
# Local stack without Docker: needs PostgreSQL 16 and Redis 7 already running. `scripts/dev_up.sh [--reset]`
# --reset drops and rebuilds the DEVELOPMENT database only.
set -euo pipefail
cd "$(dirname "$0")/../backend"
export APP_ENV=development COOKIE_SECURE=false DATABASE_URL="${DATABASE_URL:-postgresql+asyncpg://cybershield_app:CHANGE_ME_LOCAL@localhost:5432/cybershield}"
export DATABASE_MIGRATION_URL="${DATABASE_MIGRATION_URL:-postgresql+asyncpg://cybershield_migrator:CHANGE_ME_LOCAL@localhost:5432/cybershield}"
export REDIS_URL="${REDIS_URL:-redis://localhost:6379/0}" SSRF_TEST_ALLOW_HOSTS="${SSRF_TEST_ALLOW_HOSTS:-127.0.0.1:8099}"
LOGS=var/log; mkdir -p $LOGS
if [ "${1:-}" = "--reset" ]; then
  uv run python - <<'PY'
import asyncio, os
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine
from app.core.redis import get_redis
async def main():
    url = os.environ["DATABASE_MIGRATION_URL"]
    assert "@localhost" in url and url.endswith("/cybershield"), "refusing to reset anything but the local dev database"
    e = create_async_engine(url)
    async with e.begin() as db:
        for q in ("DROP SCHEMA public CASCADE", "CREATE SCHEMA public", "GRANT USAGE ON SCHEMA public TO PUBLIC"):
            await db.execute(text(q))
    await e.dispose(); await get_redis().flushdb()
asyncio.run(main())
PY
fi
uv run alembic upgrade head >/dev/null 2>&1; uv run python -m app.cli bootstrap
run() { local name=$1; shift; nohup setsid uv run "$@" >"$LOGS/$name.log" 2>&1 & echo $! >"$LOGS/$name.pid"; }
run api uvicorn app.main:app --port 8000 --no-access-log
run ingest python -m app.workers.ingest
run celery celery -A app.workers.celery_app worker -B -s var/celerybeat -c 2 -Q scans,correlator,reports,notifications,ml,celery -l warning
for _ in $(seq 40); do curl -fs localhost:8000/api/v1/live >/dev/null && break; sleep 0.5; done
echo "API ready on http://localhost:8000. Stop with: kill \$(cat backend/$LOGS/*.pid)"
