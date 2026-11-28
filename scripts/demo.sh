#!/usr/bin/env bash
# Copyright (c) 2026 Contributors to the Eclipse Foundation
#
# SPDX-License-Identifier: EPL-2.0

# Demonstration of the Eclipse SCINTX gateway:
#   1. Builds the gateway binary
#   2. Starts the gateway backed by a persistent SQLite database
#   3. Verifies liveness (/healthz), readiness (/readyz), and CLI health probe
#   4. Submits a valid artifact (POST /v1/submissions)
#   5. Retrieves submission status (GET /v1/submissions/{id})
#   6. Restarts the gateway and verifies submission persistence across restart
#   7. Demonstrates a validation failure (HTTP 422)
#
# This demo is no longer offline. The gateway now runs the OSV provider
# adapter, so step 4 needs network access to the OSV API (https://api.osv.dev,
# or the mirror set in SCINTX_OSV_BASE_URL). No credentials are needed.
# The old demo expected every submission to fail with "no provider adapters".
# That stopped being true once the OSV adapter was wired in, and the demo
# failed on every run.

set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

DEMO_PORT="${SCINTX_DEMO_PORT:-18080}"
DEMO_URL="http://127.0.0.1:${DEMO_PORT}"
DEMO_DB="$(mktemp -u /tmp/scintx-demo-XXXXXX.db)"
# The demo gets its own blob directory, so it never writes into ./data/blobs.
DEMO_BLOBS="$(mktemp -d /tmp/scintx-demo-blobs-XXXXXX)"
GW_PID=""

cleanup() {
  if [[ -n "${GW_PID}" ]]; then
    kill "${GW_PID}" >/dev/null 2>&1 || true
  fi
  rm -f "${DEMO_DB}" "${DEMO_DB}-wal" "${DEMO_DB}-shm" /tmp/scintx-demo-err.json
  rm -rf "${DEMO_BLOBS}"
}
trap cleanup EXIT

start_gateway() {
  SCINTX_ADDR="127.0.0.1:${DEMO_PORT}" \
  SCINTX_DATABASE_URL="file:${DEMO_DB}" \
  SCINTX_BLOB_DIR="${DEMO_BLOBS}" \
    "${BINARY}" serve >/tmp/scintx-demo.log 2>&1 &
  GW_PID=$!
  for _ in $(seq 1 30); do
    if SCINTX_ADDR="127.0.0.1:${DEMO_PORT}" "${BINARY}" health >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  die "gateway failed to become ready"
}

"${SCRIPTS_DIR}/build.sh"

# Stop early when something else already listens on the demo port. Without
# this check the health probe below succeeds against that other process, and
# the demo then talks to the wrong server without saying so.
if curl -s -m 2 -o /dev/null "${DEMO_URL}/" 2>/dev/null; then
  die "port ${DEMO_PORT} is already in use; set SCINTX_DEMO_PORT to a free port"
fi

log "starting Eclipse SCINTX gateway on :${DEMO_PORT} (db=${DEMO_DB})"
start_gateway

log "1. Liveness probe (GET /healthz)"
curl -fsS "${DEMO_URL}/healthz"
printf '\n'

log "2. Readiness probe (GET /readyz) and built-in CLI probe (scintx health)"
curl -fsS "${DEMO_URL}/readyz"
printf '\n'
SCINTX_ADDR="127.0.0.1:${DEMO_PORT}" "${BINARY}" health
log "CLI health probe succeeded"

log "3. Submit valid artifact (POST /v1/submissions)"
SUB_JSON="$(curl -fsS -X POST "${DEMO_URL}/v1/submissions" \
  -H 'Content-Type: application/json' \
  -d '{"artifact":{"purl":"pkg:npm/lodash@4.17.20"}}')"
printf '%s\n' "${SUB_JSON}"

SUB_ID="$(printf '%s' "${SUB_JSON}" | sed -n 's/.*"id":"\([^"]*\)".*/\1/p')"

# Poll until the submission reaches a final status ("completed", "partial",
# or "failed"). "partial" means one provider answered and another failed.
# The wait is up to 40 seconds. A provider call that fails with a retryable
# error is retried after 5s and then 10s, so a final "failed" can take a while.
#
# The status is read from the start of the JSON only. The response now also
# holds provider reports, and each check inside a report has its own "status"
# field. The old pattern matched the last one ("evaluated"), not the
# submission's own status.
STATUS=""
for _ in $(seq 1 200); do
  STATUS_JSON="$(curl -fsS "${DEMO_URL}/v1/submissions/${SUB_ID}")"
  STATUS="$(printf '%s' "${STATUS_JSON}" | sed -n 's/^{"schemaVersion":"[^"]*","id":"[^"]*","status":"\([^"]*\)".*/\1/p')"
  if [[ "${STATUS}" == "completed" || "${STATUS}" == "partial" || "${STATUS}" == "failed" ]]; then
    break
  fi
  sleep 0.2
done

log "4. Retrieve submission status (GET /v1/submissions/${SUB_ID})"
printf '%s\n' "${STATUS_JSON}"
# The OSV adapter scans the PURL, so the submission must end as "completed"
# and carry an OSV provider report. A "failed" result here almost always
# means the OSV API could not be reached.
#
# "partial" is accepted too. It appears when a second provider is configured
# (OSS Index) and that provider failed, for example with a wrong token. The
# demo still worked in that case, so it only prints a note.
if [[ "${STATUS}" != "completed" && "${STATUS}" != "partial" ]] || [[ "${STATUS_JSON}" != *'"provider":"osv"'* ]]; then
  die "expected a completed submission with an OSV report, got status=${STATUS:-none}; this demo needs network access to https://api.osv.dev (or SCINTX_OSV_BASE_URL); see /tmp/scintx-demo.log"
fi
if [[ "${STATUS}" == "partial" ]]; then
  log "note: status is partial; one provider failed, see the errored report above"
fi
log "submission ${STATUS}: the OSV adapter scanned the artifact"

log "5. Restart gateway and verify submission persists in SQLite across restart"
kill "${GW_PID}" >/dev/null 2>&1 || true
wait "${GW_PID}" 2>/dev/null || true
start_gateway
curl -fsS "${DEMO_URL}/v1/submissions/${SUB_ID}"
printf '\n'

log "6. Demonstrate validation failure on invalid PURL (HTTP 422)"
HTTP_CODE="$(curl -sS -o /tmp/scintx-demo-err.json -w '%{http_code}' \
  -X POST "${DEMO_URL}/v1/submissions" \
  -H 'Content-Type: application/json' \
  -d '{"artifact":{"purl":"invalid-purl"}}')"
cat /tmp/scintx-demo-err.json
printf '\n'
if [[ "${HTTP_CODE}" != "422" ]]; then
  die "expected HTTP 422 on invalid PURL, got ${HTTP_CODE}"
fi

log "demo completed successfully"
