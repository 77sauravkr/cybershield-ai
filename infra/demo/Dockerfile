# syntax=docker/dockerfile:1.7
# The public demo in one container: web page, API, workers, PostgreSQL and Redis. It fits 512 MB and keeps nothing: every start is fresh.
# Build from the repository root: docker build -f infra/demo/Dockerfile -t cybershield-demo .
ARG NODE_IMAGE=node:22-bookworm-slim
ARG PYTHON_IMAGE=python:3.13-slim-trixie
FROM ${NODE_IMAGE} AS web
WORKDIR /web
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend .
RUN VITE_DEMO=1 npm run build

FROM ${PYTHON_IMAGE} AS packages
RUN pip install --no-cache-dir uv==0.9.18
WORKDIR /srv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
COPY backend/pyproject.toml backend/uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

FROM ${PYTHON_IMAGE}
RUN apt-get update && apt-get install -y --no-install-recommends postgresql redis-server nginx-light gettext-base \
      libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-noto-core libgomp1 \
 && rm -rf /var/lib/apt/lists/* && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin cybershield && mkdir -p /srv/var && chown cybershield /srv /srv/var
WORKDIR /srv
COPY --from=packages /srv/.venv /srv/.venv
COPY backend/alembic.ini ./
COPY backend/alembic ./alembic
COPY backend/app ./app
COPY --from=web /web/dist /srv/web
COPY frontend/nginx.conf.template infra/demo/nginx-main.conf infra/demo/start.sh infra/postgres-init.sql /srv/demo/
ENV PATH=/srv/.venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONPATH=/srv HOME=/tmp XDG_CACHE_HOME=/tmp \
    APP_ENV=development LOG_LEVEL=WARNING TASKS_EAGER=true EMAIL_BACKEND=outbox STORAGE_BACKEND=local DB_POOL_SIZE=5 DB_MAX_OVERFLOW=5 \
    OMP_NUM_THREADS=1 MALLOC_ARENA_MAX=2 PORT=10000
USER 10001
# The empty database is prepared now, so that a start only has to fill it.
RUN --network=none sh demo/start.sh prepare
EXPOSE 10000
CMD ["sh", "demo/start.sh"]
