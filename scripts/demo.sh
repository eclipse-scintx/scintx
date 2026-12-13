#!/usr/bin/env bash
# Copyright (c) 2026 Contributors to the Eclipse Foundation
#
# SPDX-License-Identifier: EPL-2.0

# End-to-end demonstration of the Eclipse SCINTX reference workflow, from
# artifact submission to policy decision. The numbers match the log lines the
# script prints:
#   1. Verifies liveness (GET /healthz)
#   2. Verifies readiness (GET /readyz) and the CLI health probe
#   3. Submits an artifact (pkg:npm/lodash@4.17.20), polls status, and verifies
#      a "satisfied" policy decision with the "needs-review" annotation and
#      finding evidence across GET /v1/submissions/{id}, /policy-report, and
#      /aggregate-report
#   4. Submits an artifact with a critical vulnerability
#      (pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1) and verifies a
#      "violated" policy decision with the "critical-vulnerability" rule and
#      finding evidence
#   5. Submits an unsupported digest artifact and verifies fail-closed status
#      ("failed", reason "unsupported_artifact") with an "undetermined" policy
#      decision ("evidenceStatus":"unavailable" and "unresolvedRules")
#   6. Restarts the gateway and verifies that the submission, aggregate report,
#      and policy decision persist in SQLite across restart
#   7. Demonstrates a validation failure (HTTP 422)
#
# By default the script starts a local server with recorded OSV and OSS Index
# responses, so it needs no network access or provider credentials. Set
# SCINTX_DEMO_LIVE=1 to query the live OSV API (https://api.osv.dev, or
# SCINTX_OSV_BASE_URL), or set SCINTX_DEMO_URL to run against an already
# running gateway.

set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

EXTERNAL_GATEWAY=0
if [[ -n "${SCINTX_DEMO_URL:-}" ]]; then
  EXTERNAL_GATEWAY=1
  DEMO_URL="${SCINTX_DEMO_URL%/}"
else
  DEMO_PORT="${SCINTX_DEMO_PORT:-18080}"
  DEMO_URL="http://127.0.0.1:${DEMO_PORT}"
fi

DEMO_FIXTURE_PORT="${SCINTX_DEMO_FIXTURE_PORT:-$(( ${DEMO_PORT:-18080} + 1 ))}"
FIXTURE_URL="http://127.0.0.1:${DEMO_FIXTURE_PORT}"
FIXTURE_BINARY="${BIN_DIR}/scintx-fixture-server"
DEMO_DB="$(mktemp -u /tmp/scintx-demo-XXXXXX.db)"
# The demo gets its own blob directory, so it never writes into ./data/blobs.
DEMO_BLOBS="$(mktemp -d /tmp/scintx-demo-blobs-XXXXXX)"
GW_PID=""
FIXTURE_PID=""
USE_RECORDED_FIXTURES=0
# The demo waits up to 40 seconds for a final submission status:
# POLL_ATTEMPTS polls, POLL_INTERVAL seconds apart.
POLL_ATTEMPTS=200
POLL_INTERVAL=0.2

cleanup() {
  if [[ -n "${GW_PID}" ]]; then
    kill "${GW_PID}" >/dev/null 2>&1 || true
  fi
  if [[ -n "${FIXTURE_PID}" ]]; then
    kill "${FIXTURE_PID}" >/dev/null 2>&1 || true
  fi
  rm -f "${DEMO_DB}" "${DEMO_DB}-wal" "${DEMO_DB}-shm" /tmp/scintx-demo-err.json
  rm -rf "${DEMO_BLOBS}"
}
trap cleanup EXIT

start_fixtures() {
  SCINTX_FIXTURE_ADDR="127.0.0.1:${DEMO_FIXTURE_PORT}" \
    "${FIXTURE_BINARY}" >/tmp/scintx-demo-fixtures.log 2>&1 &
  FIXTURE_PID=$!
  for _ in $(seq 1 30); do
    if curl -fsS "${FIXTURE_URL}/healthz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  die "recorded fixture server failed to become ready"
}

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

# submission_id and submission_status match at the start of the JSON only,
# because nested objects carry their own "id" and "status" fields further in.
submission_id() {
  printf '%s' "$1" | sed -n 's/^{"schemaVersion":"[^"]*","id":"\([^"]*\)".*/\1/p'
}

submission_status() {
  printf '%s' "$1" | sed -n 's/^{"schemaVersion":"[^"]*","id":"[^"]*","status":"\([^"]*\)".*/\1/p'
}

# poll_submission polls GET /v1/submissions/$1 until it reaches a terminal
# status ("completed", "partial", or "failed") and sets STATUS_JSON and STATUS.
poll_submission() {
  local sub_id="$1"
  STATUS=""
  STATUS_JSON=""
  for _ in $(seq 1 "${POLL_ATTEMPTS}"); do
    STATUS_JSON="$(curl -fsS "${DEMO_URL}/v1/submissions/${sub_id}")"
    STATUS="$(submission_status "${STATUS_JSON}")"
    if [[ "${STATUS}" == "completed" || "${STATUS}" == "partial" || "${STATUS}" == "failed" ]]; then
      return 0
    fi
    sleep "${POLL_INTERVAL}"
  done
  die "submission ${sub_id} did not reach a terminal state within $((POLL_ATTEMPTS / 5))s (last status=${STATUS:-none})"
}

if (( ! EXTERNAL_GATEWAY )); then
  "${SCRIPTS_DIR}/build.sh"

  # Stop early when something else already listens on the demo port. Without
  # this check the health probe below succeeds against that other process, and
  # the demo then talks to the wrong server without saying so.
  if curl -s -m 2 -o /dev/null "${DEMO_URL}/" 2>/dev/null; then
    die "port ${DEMO_PORT} is already in use; set SCINTX_DEMO_PORT to a free port"
  fi

  if [[ "${SCINTX_DEMO_LIVE:-0}" != "1" && -z "${SCINTX_OSV_BASE_URL:-}" && -z "${SCINTX_OSSINDEX_BASE_URL:-}" && -z "${SCINTX_OSSINDEX_TOKEN:-}" ]]; then
    if curl -s -m 2 -o /dev/null "${FIXTURE_URL}/healthz" 2>/dev/null; then
      die "fixture port ${DEMO_FIXTURE_PORT} is already in use; set SCINTX_DEMO_FIXTURE_PORT to a free port"
    fi
    log "building ${FIXTURE_BINARY}"
    go build -o "${FIXTURE_BINARY}" ./test/e2e/cmd/fixture-server
    log "starting recorded provider fixture server on :${DEMO_FIXTURE_PORT}"
    start_fixtures
    export SCINTX_OSV_BASE_URL="${FIXTURE_URL}"
    export SCINTX_OSSINDEX_BASE_URL="${FIXTURE_URL}"
    USE_RECORDED_FIXTURES=1
  fi

  log "starting Eclipse SCINTX gateway on :${DEMO_PORT} (db=${DEMO_DB})"
  start_gateway
else
  log "running demonstration against external gateway ${DEMO_URL}"
fi

log "1. Liveness probe (GET /healthz)"
curl -fsS "${DEMO_URL}/healthz"
printf '\n'

log "2. Readiness probe (GET /readyz) and built-in CLI probe (scintx health)"
curl -fsS "${DEMO_URL}/readyz"
printf '\n'
if (( ! EXTERNAL_GATEWAY )); then
  SCINTX_ADDR="127.0.0.1:${DEMO_PORT}" "${BINARY}" health
  log "CLI health probe succeeded"
fi

log "3. Submit artifact that satisfies policy with review annotation (POST /v1/submissions)"
SUB_JSON="$(curl -fsS -X POST "${DEMO_URL}/v1/submissions" \
  -H 'Content-Type: application/json' \
  -d '{"artifact":{"purl":"pkg:npm/lodash@4.17.20"}}')"
printf '%s\n' "${SUB_JSON}"
if [[ "${SUB_JSON}" != *'"policy":{"id":"baseline-security","version":"1.0.0"}'* ]]; then
  die "expected submission to pin baseline-security@1.0.0 policy"
fi

SUB_ID="$(submission_id "${SUB_JSON}")"
poll_submission "${SUB_ID}"

log "3a. Retrieve submission status (GET /v1/submissions/${SUB_ID})"
printf '%s\n' "${STATUS_JSON}"
if [[ "${STATUS}" != "completed" && "${STATUS}" != "partial" ]] || [[ "${STATUS_JSON}" != *'"provider":"osv"'* ]]; then
  die "expected a completed submission with an OSV report, got status=${STATUS:-none}; see /tmp/scintx-demo.log"
fi
if (( USE_RECORDED_FIXTURES )) && [[ "${STATUS_JSON}" != *'"provider":"ossindex"'* ]]; then
  die "expected recorded-fixture submission to include an OSS Index report"
fi
if [[ "${STATUS}" == "completed" && "${STATUS_JSON}" != *'"reason":"all_providers_completed"'* ]]; then
  die "expected completed submission to carry reason=all_providers_completed"
fi
if [[ "${STATUS}" == "partial" ]]; then
  log "note: status is partial; one provider failed, see the errored report above"
fi

log "3b. Retrieve policy report (GET /v1/submissions/${SUB_ID}/policy-report)"
POLICY_JSON="$(curl -fsS "${DEMO_URL}/v1/submissions/${SUB_ID}/policy-report")"
printf '%s\n' "${POLICY_JSON}"
if [[ "${STATUS}" == "completed" ]]; then
  if [[ "${POLICY_JSON}" != *'"policyVerdict":"satisfied"'* || "${POLICY_JSON}" != *'"evidenceStatus":"complete"'* ]]; then
    die "expected policyVerdict=satisfied and evidenceStatus=complete on lodash@4.17.20"
  fi
fi
if [[ "${POLICY_JSON}" != *'"id":"needs-review"'* || "${POLICY_JSON}" != *'"findingId":"GHSA-35jh-r3h4-6jhm"'* ]]; then
  die "expected needs-review annotation with GHSA-35jh-r3h4-6jhm finding evidence in policy report"
fi

log "3c. Retrieve aggregate report (GET /v1/submissions/${SUB_ID}/aggregate-report)"
AGG_JSON="$(curl -fsS "${DEMO_URL}/v1/submissions/${SUB_ID}/aggregate-report")"
printf '%s\n' "${AGG_JSON}"
if [[ "${AGG_JSON}" != *'"providerRuns":['* || "${AGG_JSON}" != *'"providerReports":['* ]]; then
  die "expected aggregate report to include providerRuns and providerReports"
fi

log "4. Submit artifact with critical vulnerability and verify violated policy decision (POST /v1/submissions)"
VIOL_SUB_JSON="$(curl -fsS -X POST "${DEMO_URL}/v1/submissions" \
  -H 'Content-Type: application/json' \
  -d '{"artifact":{"purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}}')"
printf '%s\n' "${VIOL_SUB_JSON}"
VIOL_ID="$(submission_id "${VIOL_SUB_JSON}")"
poll_submission "${VIOL_ID}"

VIOL_POLICY_JSON="$(curl -fsS "${DEMO_URL}/v1/submissions/${VIOL_ID}/policy-report")"
printf '%s\n' "${VIOL_POLICY_JSON}"
if [[ "${VIOL_POLICY_JSON}" != *'"policyVerdict":"violated"'* || "${VIOL_POLICY_JSON}" != *'"id":"critical-vulnerability"'* || "${VIOL_POLICY_JSON}" != *'"findingId":"GHSA-jfh8-c2jp-5v3q"'* ]]; then
  die "expected policyVerdict=violated with critical-vulnerability rule and GHSA-jfh8-c2jp-5v3q finding evidence"
fi

log "5. Submit unsupported digest artifact and verify fail-closed undetermined policy decision (POST /v1/submissions)"
UNSUP_SUB_JSON="$(curl -fsS -X POST "${DEMO_URL}/v1/submissions" \
  -H 'Content-Type: application/json' \
  -d '{"artifact":{"digest":{"algorithm":"sha256","value":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}}}')"
printf '%s\n' "${UNSUP_SUB_JSON}"
UNSUP_ID="$(submission_id "${UNSUP_SUB_JSON}")"
poll_submission "${UNSUP_ID}"
printf '%s\n' "${STATUS_JSON}"
if [[ "${STATUS}" != "failed" || "${STATUS_JSON}" != *'"reason":"unsupported_artifact"'* ]]; then
  die "expected unsupported digest submission to end as failed with reason=unsupported_artifact, got status=${STATUS:-none}"
fi

UNSUP_POLICY_JSON="$(curl -fsS "${DEMO_URL}/v1/submissions/${UNSUP_ID}/policy-report")"
printf '%s\n' "${UNSUP_POLICY_JSON}"
if [[ "${UNSUP_POLICY_JSON}" != *'"policyVerdict":"undetermined"'* || "${UNSUP_POLICY_JSON}" != *'"evidenceStatus":"unavailable"'* || "${UNSUP_POLICY_JSON}" != *'"unresolvedRules":["critical-vulnerability","known-malware"]'* ]]; then
  die "expected policyVerdict=undetermined, evidenceStatus=unavailable, and unresolvedRules on unsupported artifact"
fi

if (( ! EXTERNAL_GATEWAY )); then
  log "6. Restart gateway and verify submission and policy decision persist in SQLite across restart"
  kill "${GW_PID}" >/dev/null 2>&1 || true
  wait "${GW_PID}" 2>/dev/null || true
  start_gateway
else
  log "6. Re-read submission and policy report from persistent store"
fi
RESTART_SUB_JSON="$(curl -fsS "${DEMO_URL}/v1/submissions/${SUB_ID}")"
printf '%s\n' "${RESTART_SUB_JSON}"
RESTART_POLICY_JSON="$(curl -fsS "${DEMO_URL}/v1/submissions/${SUB_ID}/policy-report")"
if [[ "${RESTART_POLICY_JSON}" != *'"id":"needs-review"'* ]]; then
  die "expected policy report to persist across restart"
fi

log "7. Demonstrate validation failure on invalid PURL (HTTP 422)"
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
