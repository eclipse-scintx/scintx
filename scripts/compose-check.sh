#!/usr/bin/env bash
# Copyright (c) 2026 Contributors to the Eclipse Foundation
#
# SPDX-License-Identifier: EPL-2.0

# Start the Compose reference environment, run the recorded-fixture workflow,
# and tear the environment down.
# Usage: ./scripts/compose-check.sh
#
# Settings (all optional):
#   SCINTX_CONTAINER_TOOL    docker (default) or podman
#   SCINTX_COMPOSE_PORT      host port published for the gateway (default: 8080).
#                            Set it if something already uses 8080, such as a
#                            running reference environment.

set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

TOOL="${SCINTX_CONTAINER_TOOL:-docker}"
PORT="${SCINTX_COMPOSE_PORT:-8080}"
# A project of its own. The cleanup deletes volumes, and must not touch those of
# an environment started with "docker compose up" (project "scintx").
COMPOSE=("${TOOL}" compose --project-name scintx-compose-check)

command -v "${TOOL}" >/dev/null 2>&1 || die "${TOOL} is not installed; it is needed to run the Compose environment"
"${COMPOSE[@]}" version >/dev/null 2>&1 || die "${TOOL} compose is not available"

cleanup() {
  "${COMPOSE[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

fail() {
  log "compose ps:"
  "${COMPOSE[@]}" ps >&2 || true
  log "compose logs:"
  "${COMPOSE[@]}" logs --no-color >&2 || true
  die "$1"
}

log "compose-check: starting the reference environment with ${TOOL} compose"
# The workflow below sends no token and connects to 127.0.0.1, so ignore other
# values in the environment or .env.
SCINTX_AUTH_BEARER_TOKEN="" SCINTX_COMPOSE_BIND=127.0.0.1 \
SCINTX_COMPOSE_PORT="${PORT}" "${COMPOSE[@]}" up --build --wait --detach \
  || fail "the Compose environment did not become healthy"

log "compose-check: running the reference workflow against http://127.0.0.1:${PORT}"
SCINTX_DEMO_URL="http://127.0.0.1:${PORT}" \
SCINTX_DEMO_FIXTURES=1 \
  "${SCRIPTS_DIR}/demo.sh" \
  || fail "the reference workflow failed against the Compose environment"

log "compose-check ok: the Compose environment ran the reference workflow"
