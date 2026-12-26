#!/usr/bin/env bash
# Creates the test databases and logins: one database per parallel pytest worker. Needs PG* variables for a superuser.
set -euo pipefail
for role in cybershield_migrator cybershield_app; do
  psql -qAtc "SELECT 1 FROM pg_roles WHERE rolname = '$role'" postgres | grep -q 1 \
    || psql -qc "CREATE ROLE $role LOGIN PASSWORD 'CHANGE_ME_LOCAL' NOSUPERUSER NOBYPASSRLS NOCREATEROLE" postgres
done
for db in cybershield_test cybershield_test_gw{0..3}; do
  psql -qAtc "SELECT 1 FROM pg_database WHERE datname = '$db'" postgres | grep -q 1 || createdb -O cybershield_migrator "$db"
done
