#!/usr/bin/env bash
# Copyright (c) 2026 Contributors to the Eclipse Foundation
#
# SPDX-License-Identifier: EPL-2.0

# Build (if needed) and run the Eclipse SCINTX HTTP server.
# Env: SCINTX_ADDR (default 127.0.0.1:8080)
# Usage: ./scripts/run.sh

set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

# Always rebuild so local edits are picked up without a separate build step.
"${SCRIPTS_DIR}/build.sh"
log "starting scintx (SCINTX_ADDR=${SCINTX_ADDR:-127.0.0.1:8080})"
exec "${BINARY}"
