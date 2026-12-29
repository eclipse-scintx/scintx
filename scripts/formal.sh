#!/usr/bin/env bash
# Copyright (c) 2026 Contributors to the Eclipse Foundation
#
# SPDX-License-Identifier: EPL-2.0

# Model-check the TLA+ models in formal/tla with TLC.
# Usage: ./scripts/formal.sh [MODEL ...]    (MODEL is a folder name, such as leases)
#        FORMAL_SLOW=1 ./scripts/formal.sh  (also run the slow/*.cfg, for minutes)
#
# Each model folder holds <Name>.tla, <Name>*.cfg, and mutants/*.cfg.
# Every <Name>*.cfg must pass. Each mutant config switches off one guard of the
# real code, and must fail on the rule named on its "\* expect:" line.
# A check that never fails proves nothing, so a mutant that passes fails
# this script.
#
# Needs Java 11 or later on PATH (or JAVA=/path/to/java) and network access
# the first time, to fetch the pinned TLC jar.

set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

TLA_DIR="${REPO_ROOT}/formal/tla"
TOOLS_DIR="${TLA_DIR}/.tools"
TLC_VERSION="1.7.4"
TLC_SHA256="936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
TLC_JAR="${TOOLS_DIR}/tla2tools-${TLC_VERSION}.jar"
JAVA="${JAVA:-java}"

native_path() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi
}

fetch_tlc() {
  if [[ -f "${TLC_JAR}" ]] && echo "${TLC_SHA256}  ${TLC_JAR}" | sha256sum -c --status; then
    return
  fi
  mkdir -p "${TOOLS_DIR}"
  log "fetching tla2tools ${TLC_VERSION}"
  curl -fsSL -o "${TLC_JAR}.part" \
    "https://github.com/tlaplus/tlaplus/releases/download/v${TLC_VERSION}/tla2tools.jar"
  echo "${TLC_SHA256}  ${TLC_JAR}.part" | sha256sum -c --status || die "tla2tools.jar checksum mismatch"
  mv "${TLC_JAR}.part" "${TLC_JAR}"
}

# run_tlc SPEC CFG OUT: runs TLC in the model folder and writes its output to OUT.
# "-lncheck final" checks temporal rules once, on the full state graph, instead
# of again and again while the graph grows.
run_tlc() {
  local spec="$1" cfg="$2" out="$3" meta
  meta="$(mktemp -d)"
  (cd "$(dirname "${spec}")" &&
    "${JAVA}" -XX:+UseParallelGC -cp "$(native_path "${TLC_JAR}")" tlc2.TLC \
      -workers auto -lncheck final -metadir "$(native_path "${meta}")" \
      -config "$(native_path "${cfg}")" "$(basename "${spec}")") >"${out}" 2>&1 || true
  rm -rf "${meta}"
}

# broken_rule OUT: prints the rule that TLC reports broken, or nothing when all hold.
broken_rule() {
  local out="$1"
  if grep -q "No error has been found" "${out}"; then
    return
  fi
  local rule
  rule="$(sed -n 's/^Error: Invariant \(.*\) is violated.*/\1/p' "${out}" | head -1)"
  if [[ -n "${rule}" ]]; then printf '%s' "${rule}"; return; fi
  if grep -q "Temporal properties were violated" "${out}"; then printf 'temporal'; return; fi
  if grep -q "Deadlock reached" "${out}"; then printf 'deadlock'; return; fi
  printf 'tlc-error'
}

check_model() {
  local dir="$1" name spec out rule failed=0
  name="$(basename "${dir}")"
  spec="$(find "${dir}" -maxdepth 1 -name '*.tla' ! -name 'MC*' | head -1)"
  [[ -n "${spec}" ]] || die "${dir} has no .tla model"
  out="$(mktemp)"

  local cfg cfgs=("${spec%.tla}"*.cfg)
  if [[ "${FORMAL_SLOW:-}" == "1" && -d "${dir}/slow" ]]; then
    cfgs+=("${dir}"/slow/*.cfg)
  fi
  for cfg in "${cfgs[@]}"; do
    [[ -f "${cfg}" ]] || die "${dir} has no config for ${spec}"
    run_tlc "${spec}" "${cfg}" "${out}"
    rule="$(broken_rule "${out}")"
    if [[ -z "${rule}" ]]; then
      log "${name}/$(basename "${cfg}" .cfg): every rule holds ($(sed -n 's/^\([0-9,]*\) states generated.*/\1/p' "${out}" | tail -1) states)"
    else
      log "${name}/$(basename "${cfg}" .cfg): ${rule} breaks. TLC output:"
      cat "${out}" >&2
      failed=1
    fi
  done

  local mutant expect
  for mutant in "${dir}"/mutants/*.cfg; do
    [[ -f "${mutant}" ]] || continue
    expect="$(sed -n 's/^\\\* expect: *\([^ ]*\).*/\1/p' "${mutant}" | head -1)"
    [[ -n "${expect}" ]] || die "${mutant} has no '\\* expect: RULE' line"
    run_tlc "${spec}" "${mutant}" "${out}"
    rule="$(broken_rule "${out}")"
    if [[ "${rule}" == "${expect}" ]]; then
      log "${name}/$(basename "${mutant}" .cfg): fails on ${expect}, as it must"
    else
      log "${name}/$(basename "${mutant}" .cfg): expected ${expect} to break, got '${rule:-every rule holds}'. TLC output:"
      cat "${out}" >&2
      failed=1
    fi
  done
  rm -f "${out}"
  return "${failed}"
}

command -v "${JAVA}" >/dev/null 2>&1 || die "Java 11+ is required (set JAVA or put java on PATH)"
fetch_tlc

models=("$@")
if [[ ${#models[@]} -eq 0 ]]; then
  for d in "${TLA_DIR}"/*/; do models+=("$(basename "${d}")"); done
fi

status=0
for m in "${models[@]}"; do
  [[ -d "${TLA_DIR}/${m}" ]] || die "no model folder formal/tla/${m}"
  check_model "${TLA_DIR}/${m}" || status=1
done
[[ ${status} -eq 0 ]] && log "formal ok"
exit "${status}"
