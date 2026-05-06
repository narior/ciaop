#!/bin/sh
set -e

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v jwt_secret="$APP_JWT_SECRET" \
  -f /docker-entrypoint-initdb.d/002_schema.sql
