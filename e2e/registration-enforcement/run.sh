#!/usr/bin/env bash
# No implicit teardown: run the dedicated compose down separately (never down -v).
set -euo pipefail
cd "$(dirname "$0")/../.."
engine="${CONTAINER_ENGINE:-docker}"
export CARGO_BIN="${CARGO_BIN:-cargo}"
export REGISTRATION_E2E_COMPOSE_PROJECT="${REGISTRATION_E2E_COMPOSE_PROJECT:-emumet-registration-enforcement-e15d}"
python3 e2e/registration-enforcement/prepare.py
compose=("$engine" compose -p "$REGISTRATION_E2E_COMPOSE_PROJECT" -f "$PWD/e2e/registration-enforcement/compose.yml")
"${compose[@]}" up -d --wait postgres
"${compose[@]}" exec -T postgres psql -U guard -d emumet -v ON_ERROR_STOP=1 -c "CREATE DATABASE kratos"
"${compose[@]}" run --rm -T kratos-migrate
export DATABASE_URL=postgres://guard:fixture-only@127.0.0.1:15448/emumet
export REGISTRATION_KRATOS_E2E=1 REGISTRATION_E2E_ENGINE="$engine"
python3 e2e/suite_runner.py registration-enforcement -- --nocapture 2>&1 | tee e2e/registration-enforcement/result.log
