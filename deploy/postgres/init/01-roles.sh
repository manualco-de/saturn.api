#!/bin/bash
set -euo pipefail

# Runs once, on the first start of an empty database. Passwords come from the environment.
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v migrator_password="$SATURN_MIGRATOR_PASSWORD" \
  -v api_password="$SATURN_API_PASSWORD" \
  -v worker_password="$SATURN_WORKER_PASSWORD" <<'SQL'
CREATE ROLE saturn_migrator LOGIN PASSWORD :'migrator_password';
CREATE ROLE saturn_api LOGIN PASSWORD :'api_password';
CREATE ROLE saturn_worker LOGIN PASSWORD :'worker_password';

ALTER SCHEMA public OWNER TO saturn_migrator;
GRANT CONNECT ON DATABASE :"DBNAME" TO saturn_api, saturn_worker;
GRANT USAGE ON SCHEMA public TO saturn_api, saturn_worker;
SQL
