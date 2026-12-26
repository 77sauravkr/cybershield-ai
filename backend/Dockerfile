# syntax=docker/dockerfile:1.7
# API, workers, scheduler and migrations. One image; the command picks the role.
ARG PYTHON_IMAGE=python:3.13-slim-bookworm
FROM ${PYTHON_IMAGE} AS build
RUN pip install --no-cache-dir uv==0.9.18
WORKDIR /srv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-dev --no-install-project

FROM ${PYTHON_IMAGE} AS runtime
# WeasyPrint needs Pango; fonts-noto-core covers the rupee sign and Indian scripts in PDF reports.
RUN apt-get update && apt-get -y upgrade && apt-get install -y --no-install-recommends libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-noto-core libgomp1 \
 && rm -rf /var/lib/apt/lists/* \
 && (python -m pip uninstall -y pip setuptools 2>/dev/null || true) \
 && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin cybershield \
 && mkdir -p /srv/var /run/cybershield && chown cybershield /srv/var /run/cybershield && chmod 700 /run/cybershield
WORKDIR /srv
COPY --from=build /srv/.venv /srv/.venv
COPY alembic.ini ./
COPY alembic ./alembic
COPY app ./app
# Amazon's CA for RDS in ap-south-1, so database connections check the server's identity.
COPY certs/rds-ca-bundle.pem /etc/ssl/rds-ca-bundle.pem
COPY docker-entrypoint.sh /usr/local/bin/entrypoint
ENV PATH=/srv/.venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/srv HOME=/tmp XDG_CACHE_HOME=/tmp
USER 10001
# Declared so that empty Fargate volumes mounted here keep the owner set above when the root file system is read-only.
VOLUME ["/tmp", "/run/cybershield", "/srv/var"]
EXPOSE 8000
ENTRYPOINT ["entrypoint"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log", "--no-server-header"]
