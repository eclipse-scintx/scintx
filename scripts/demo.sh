#!/usr/bin/env bash
# Copyright (c) 2026 Contributors to the Eclipse Foundation
#
# SPDX-License-Identifier: EPL-2.0

# Demonstration of the Eclipse SCINTX gateway. It builds the gateway binary,
# starts it backed by a persistent SQLite database, and then runs the steps
# below. The numbers match the log lines the script prints.
#   1. Verifies liveness (GET /healthz)
#   2. Verifies readiness (GET /readyz) and the CLI health probe
#   3. Submits a valid artifact (POST /v1/submissions)
#   4. Retrieves submission status (GET /v1/submissions/{id})
#   5. Restarts the gateway and verifies submission persistence across restart
#   6. Demonstrates a validation failure (HTTP 422)
#
# This demo needs network access. The gateway runs the OSV provider adapter,
# so step 3 calls the OSV API (https://api.osv.dev, or the mirror set in
# SCINTX_OSV_BASE_URL). No credentials are needed.

set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

DEMO_PORT="${SCINTX_DEMO_PORT:-18080}"
DEMO_URL="http://127.0.0.1:${DEMO_PORT}"
DEMO_DB="$(mktemp -u /tmp/scintx-demo-XXXXXX.db)"
# The demo gets its own blob directory, so it never writes into ./data/blobs.
DEMO_BLOBS="$(mktemp -d /tmp/scintx-demo-blobs-XXXXXX)"
GW_PID=""
# The demo waits up to 40 seconds for a final submission status:
# POLL_ATTEMPTS polls, POLL_INTERVAL seconds apart.
POLL_ATTEMPTS=200
POLL_INTERVAL=0.2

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

# submission_status prints the status of the submission JSON in $1. It
# matches at the start of the JSON only, because each check in a provider
# report has its own "status" field further in.
submission_status() {
  printf '%s' "$1" | sed -n 's/^{"schemaVersion":"[^"]*","id":"[^"]*","status":"\([^"]*\)".*/\1/p'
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

SUB_ID="$(printf '%s' "${SUB_JSON}" | sed -n 's/^{"schemaVersion":"[^"]*","id":"\([^"]*\)".*/\1/p')"

# Poll until the submission reaches a final status ("completed", "partial",
# or "failed"). "partial" means one provider answered and another failed.
# A provider call that fails with a retryable error is retried after 5s and
# then 10s, so a final "failed" can take a while.
STATUS=""
for _ in $(seq 1 "${POLL_ATTEMPTS}"); do
  STATUS_JSON="$(curl -fsS "${DEMO_URL}/v1/submissions/${SUB_ID}")"
  STATUS="$(submission_status "${STATUS_JSON}")"
  if [[ "${STATUS}" == "completed" || "${STATUS}" == "partial" || "${STATUS}" == "failed" ]]; then
    break
  fi
  sleep "${POLL_INTERVAL}"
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

log "4b. Retrieve policy report (GET /v1/submissions/${SUB_ID}/policy-report)"
curl -fsS "${DEMO_URL}/v1/submissions/${SUB_ID}/policy-report"
printf '\n'

log "4c. Retrieve aggregate report (GET /v1/submissions/${SUB_ID}/aggregate-report)"
curl -fsS "${DEMO_URL}/v1/submissions/${SUB_ID}/aggregate-report"
printf '\n'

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
