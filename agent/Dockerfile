# syntax=docker/dockerfile:1.7
# Scanner agent for private networks. It holds only the scan code: no database, queue or model libraries.
# Build from the repository root: docker build -f agent/Dockerfile -t cybershield-agent .
ARG PYTHON_IMAGE=python:3.13-slim-bookworm
FROM ${PYTHON_IMAGE}
WORKDIR /srv
COPY agent/requirements.txt ./
RUN pip install --no-cache-dir --require-hashes -r requirements.txt && pip uninstall -y pip setuptools 2>/dev/null \
 && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin agent
COPY backend/app/__init__.py app/
COPY backend/app/agent app/agent
COPY backend/app/core/__init__.py backend/app/core/config.py backend/app/core/signature.py backend/app/core/ssrf_guard.py app/core/
COPY backend/app/modules/__init__.py app/modules/
COPY backend/app/modules/findings/__init__.py backend/app/modules/findings/model.py app/modules/findings/
COPY backend/app/modules/api_guardian/__init__.py backend/app/modules/api_guardian/checks.py app/modules/api_guardian/
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/srv
USER 10001
ENTRYPOINT ["python", "-m", "app.agent"]
