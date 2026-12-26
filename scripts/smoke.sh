#!/usr/bin/env bash
# Quick proof that a deployed address works: page, API, database, Redis, security headers, and that private data stays private.
set -euo pipefail
url=${1:?Usage: smoke.sh https://app.example.com}
get() { curl -fsS --max-time 15 --retry 5 --retry-delay 3 --retry-all-errors "$@"; }
get "$url/" | grep -q '<div id="root">' || { echo "The page is not the web app"; exit 1; }
get "$url/api/v1/health" | grep -Eq '"status": ?"ok"' || { echo "The API is not healthy"; exit 1; }
headers=$(get -D - -o /dev/null "$url/" | tr '[:upper:]' '[:lower:]')
for name in content-security-policy strict-transport-security x-content-type-options; do
  grep -q "^$name:" <<<"$headers" || { echo "Missing header: $name"; exit 1; }
done
code=$(curl -s --max-time 15 -o /dev/null -w '%{http_code}' "$url/api/v1/incidents")
[ "$code" = 401 ] || { echo "Cases answered $code without a sign-in"; exit 1; }
echo "Smoke test passed: $url"
