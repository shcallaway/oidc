#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
# Persist distinct, generated credentials across restarts of this local demo.
if [ ! -f .env.demo ]; then
  umask 077
  db=$(openssl rand -hex 32)
  auth=$(openssl rand -hex 32)
  (set -C; printf 'POSTGRES_PASSWORD=%s\nBETTER_AUTH_SECRET=%s\n' "$db" "$auth" > .env.demo)
fi
AUTH_CLIENTS_JSON=$(tr -d '\n' < clients.example.json)
export AUTH_CLIENTS_JSON
docker compose --env-file .env.demo up --build -d --wait
