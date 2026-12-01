#!/usr/bin/env bash
# Copyright (c) 2026 Contributors to the Eclipse Foundation
#
# SPDX-License-Identifier: EPL-2.0

# Generate api/purl_types_gen.go from the Package URL type definitions of
# https://github.com/package-url/purl-spec (types/*-definition.json).
#
# Usage:
#   ./scripts/gen-purl-types.sh                 Regenerate from the stored
#                                               definitions. No network.
#   ./scripts/gen-purl-types.sh --update        Download the definitions from
#                                               the main branch first.
#   ./scripts/gen-purl-types.sh --update <ref>  Same, from a branch, tag, or
#                                               commit.
#   ./scripts/gen-purl-types.sh --check         Ask GitHub whether the
#                                               definitions changed. Changes
#                                               nothing. Exits 1 if they did.
#
# The downloaded files are stored unchanged in api/testdata/purl-spec/types/.
# After --update, run the tests: the official vectors show whether the
# parser still follows the new definitions.

set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

case "${1:-}" in
  "")
    log "purlgen: generate from the stored definitions"
    go run ./internal/tools/purlgen
    ;;
  --update)
    log "purlgen: download purl-spec@${2:-main} and generate"
    go run ./internal/tools/purlgen -update -ref "${2:-main}"
    ;;
  --check)
    log "purlgen: compare the stored definitions with purl-spec@main"
    SCINTX_PURL_SPEC_ONLINE=1 go test ./internal/tools/purlgen -run TestUpstreamDefinitionsUnchanged -count=1
    ;;
  *)
    die "unknown argument: $1 (use --update [ref] or --check)"
    ;;
esac
