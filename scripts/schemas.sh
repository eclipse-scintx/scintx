#!/usr/bin/env bash
# Copyright (c) 2026 Contributors to the Eclipse Foundation
#
# SPDX-License-Identifier: EPL-2.0

# Check the generated OpenAPI contract, then validate JSON Schema fixtures.
# Usage: ./scripts/schemas.sh

set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

if ! command -v python3 >/dev/null 2>&1; then
  die "python3 is required for schema validation"
fi

if ! python3 -c "import jsonschema, referencing" >/dev/null 2>&1; then
  die "schema Python deps missing; run: pip install --require-hashes -r scripts/requirements-schemas.txt"
fi

log "verify generated OpenAPI contract"
python3 -B "${SCRIPTS_DIR}/generate_openapi.py" --check
python3 -B "${SCRIPTS_DIR}/test_generate_openapi.py"

log "validate-schemas.py"
python3 "${SCRIPTS_DIR}/validate-schemas.py"
