#!/usr/bin/env bash
# Backup and point-in-time restore drill on this machine, in throwaway Docker containers. Touches no other database.
#   1. PostgreSQL with continuous log archiving, the real schema and synthetic tenants   2. base backup   3. more activity
#   4. a "disaster": rows are deleted   5. restore to the moment before it   6. check chains, isolation and row counts
set -euo pipefail
cd "$(dirname "$0")/../backend"
image=${PG_IMAGE:-postgres:16-alpine} live=cs-drill-live copy=cs-drill-restored port=${DRILL_PORT:-55432}
work=$(mktemp -d)
cleanup() { docker rm -f -v "$live" "$copy" >/dev/null 2>&1 || true; docker run --rm -v "$work:/w" "$image" sh -c 'rm -rf /w/*' >/dev/null 2>&1; rmdir "$work" 2>/dev/null || true; }
trap cleanup EXIT
if docker ps -a --format '{{.Names}}' | grep -qx "$live\|$copy"; then trap - EXIT; echo "A drill container already exists; another drill may be running."; exit 2; fi
mkdir "$work/wal" "$work/base" && chmod 777 "$work" "$work/wal" "$work/base"
sql() { docker exec -i "$1" psql -U postgres -d cybershield -qAt -c "$2"; }
ready() { for _ in $(seq 100); do docker exec "$1" pg_isready -q -h 127.0.0.1 -U postgres -d cybershield && return; sleep 0.3; done; docker logs --tail 20 "$1"; return 1; }
urls() {
  export DATABASE_URL="postgresql+asyncpg://cybershield_app:CHANGE_ME_LOCAL@localhost:$1/cybershield" DATABASE_MIGRATION_URL="postgresql+asyncpg://cybershield_migrator:CHANGE_ME_LOCAL@localhost:$1/cybershield"
  export APP_ENV=test TASKS_EAGER=true EMAIL_BACKEND=outbox REDIS_URL="${DRILL_REDIS_URL:-redis://localhost:6379/9}" PYTHONPATH=.
}

docker run -d --name "$live" -p "127.0.0.1:$port:5432" -e POSTGRES_PASSWORD=CHANGE_ME_LOCAL -v "$work:/w" -v "$PWD/../infra/postgres-init.sql:/docker-entrypoint-initdb.d/10.sql:ro" "$image" \
  -c wal_level=replica -c archive_mode=on -c archive_timeout=60 -c 'archive_command=test ! -f /w/wal/%f && cp %p /w/wal/%f' >/dev/null
ready "$live"; urls "$port"
uv run -q alembic upgrade head 2>/dev/null
uv run -q python ../scripts/drill_tenants.py 2
docker exec "$live" pg_basebackup -U postgres -D /w/base -X none -c fast
uv run -q python ../scripts/drill_tenants.py 1
before=$(sql "$live" "SELECT (SELECT count(*) FROM security_events) || '/' || (SELECT count(*) FROM audit_logs) || '/' || (SELECT count(*) FROM threat_alerts)")
moment=$(sql "$live" "SELECT clock_timestamp()"); sleep 1
sql "$live" "SET session_replication_role = replica; DELETE FROM security_events; DELETE FROM threat_alerts; DELETE FROM audit_logs" # the disaster
sql "$live" "SELECT pg_switch_wal()" >/dev/null; sleep 1
docker rm -f -v "$live" >/dev/null
echo "Disaster after $moment. Rows before it (events/audit/alerts): $before"

started=$(date +%s.%N)
docker run --rm -v "$work:/w" "$image" sh -c "printf '%s\n' \"restore_command = 'cp /w/wal/%f %p'\" \"recovery_target_time = '$moment'\" \"recovery_target_action = 'promote'\" \"archive_mode = off\" >> /w/base/postgresql.auto.conf && touch /w/base/recovery.signal && chown -R postgres:postgres /w/base && chmod 700 /w/base"
docker run -d --name "$copy" -p "127.0.0.1:$((port + 1)):5432" -e PGDATA=/w/base -v "$work:/w" "$image" >/dev/null
ready "$copy"
for _ in $(seq 100); do [ "$(sql "$copy" "SELECT pg_is_in_recovery()")" = f ] && break; sleep 0.2; done
after=$(sql "$copy" "SELECT (SELECT count(*) FROM security_events) || '/' || (SELECT count(*) FROM audit_logs) || '/' || (SELECT count(*) FROM threat_alerts)")
urls "$((port + 1))"
uv run -q python -m app.cli verify-restore
echo "Restored in $(echo "$(date +%s.%N) - $started" | bc | cut -c1-5) s. Rows after restore: $after"
[ "$before" = "$after" ] || { echo "Row counts differ"; exit 1; }
echo "Drill passed: nothing before the chosen moment was lost."
