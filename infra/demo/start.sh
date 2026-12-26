#!/bin/sh
# `prepare` runs while the image is built: it creates the database and its tables. Without it: starts everything.
set -eu
cd /srv
data=/srv/var/postgres
bin=$(ls -d /usr/lib/postgresql/*/bin | tail -1)
if [ "${1:-}" = prepare ]; then
  "$bin/initdb" -D "$data" -U postgres --auth=trust --encoding=UTF8 --locale=C.UTF-8 >/dev/null
  cat >>"$data/postgresql.conf" <<'CONF'
listen_addresses = '127.0.0.1'
unix_socket_directories = '/tmp'
shared_buffers = 24MB
work_mem = 2MB
maintenance_work_mem = 16MB
max_connections = 30
max_wal_size = 128MB
# Nothing here has to survive a crash: the demo starts empty every time.
fsync = off
synchronous_commit = off
full_page_writes = off
autovacuum_max_workers = 1
max_parallel_workers_per_gather = 0
jit = off
CONF
fi
"$bin/pg_ctl" -D "$data" -w -t 120 -l /tmp/postgres.log start >/dev/null || { cat /tmp/postgres.log; exit 1; }
redis-server --bind 127.0.0.1 --port 6379 --save '' --appendonly no --maxmemory 32mb --maxmemory-policy noeviction --dir /tmp --daemonize yes --loglevel warning >/dev/null
if [ "${1:-}" = prepare ]; then
  "$bin/psql" -q -h /tmp -U postgres -f demo/postgres-init.sql
  alembic upgrade head
  python -m app.cli bootstrap
  redis-cli shutdown nosave || true
  "$bin/pg_ctl" -D "$data" -w -m fast stop >/dev/null
  rm -rf /srv/var/keys /tmp/*
  exit 0
fi
# Render sets PORT and RENDER_EXTERNAL_URL.
export FRONTEND_ORIGIN="${RENDER_EXTERNAL_URL:-http://localhost:$PORT}" API_BASE_URL="${RENDER_EXTERNAL_URL:-http://localhost:$PORT}"
case "$FRONTEND_ORIGIN" in https:*) export COOKIE_SECURE=true ;; *) export COOKIE_SECURE=false ;; esac
API_UPSTREAM=127.0.0.1:8000 NGINX_LOCAL_RESOLVERS=127.0.0.1 envsubst '${API_UPSTREAM} ${NGINX_LOCAL_RESOLVERS}' <demo/nginx.conf.template \
  | sed -e "s/listen 8080;/listen $PORT;/" -e 's#/usr/share/nginx/html#/srv/web#' >/tmp/site.conf
nginx -e stderr -c /srv/demo/nginx-main.conf -g 'daemon off;' &
exec python -m app.demo
