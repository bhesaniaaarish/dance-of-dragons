#!/usr/bin/env bash
# Shared helpers for dance-of-dragons-toolchain. Sourced, never executed.
# shellcheck shell=bash
#
# Layouts this file must survive:
#   repo          skills/dance-of-dragons-toolchain/scripts/  (+ sibling defense skill)
#   skill zip     <skill>/scripts/                            (defense absent)
#   single-file   scripts/toolchain/                          (defense at scripts/defense/)
_scripts_dir() { cd "$(dirname "${BASH_SOURCE[0]}")" && pwd; }
_find_skill_dir() {
  local dir
  dir="$(_scripts_dir)"
  while [ -n "$dir" ] && [ "$dir" != "/" ]; do
    if [ -f "$dir/SKILL.md" ]; then printf '%s\n' "$dir"; return 0; fi
    dir="$(dirname "$dir")"
  done
  printf '%s\n' "$(dirname "$(_scripts_dir)")"
}
SCRIPTS_DIR="${SCRIPTS_DIR:-$(_scripts_dir)}"
SKILL_DIR="${SKILL_DIR:-$(_find_skill_dir)}"
EVIDENCE_DIR="${EVIDENCE_DIR:-$PWD/evidence}"

# The single-file package nests each half under assets/<half>/ and vendor/<half>/.
# Resolve both once here so no script has to guess.
# shellcheck disable=SC2034  # consumed by the scripts that source this file
_HALF="$(basename "$SCRIPTS_DIR")"
if [ -d "$SKILL_DIR/assets/$_HALF" ]; then
  ASSETS_DIR="$SKILL_DIR/assets/$_HALF"
else
  ASSETS_DIR="$SKILL_DIR/assets"
fi
export ASSETS_DIR
if [ -d "$SKILL_DIR/vendor/$_HALF" ]; then
  VENDOR_DIR="$SKILL_DIR/vendor/$_HALF"
else
  VENDOR_DIR="$SKILL_DIR/vendor"
fi
export VENDOR_DIR
ENGAGEMENT="${ENGAGEMENT:-}"

have() { command -v "$1" >/dev/null 2>&1; }
now_utc() { date -u +%Y-%m-%dT%H:%M:%SZ; }
info() { printf '[%s] %s\n' "$(now_utc)" "$*" >&2; }
warn() { printf '[%s] warn: %s\n' "$(now_utc)" "$*" >&2; }
die()  { printf '[%s] error: %s\n' "$(now_utc)" "$1" >&2; exit "${2:-1}"; }

# scope.py lives in the defense skill. Find it wherever this package was assembled.
scope_py() {
  local c
  for c in \
    "${DEFENSE_DIR:-}/scripts/scope.py" \
    "$SKILL_DIR/../dance-of-dragons-defense/scripts/scope.py" \
    "$SKILL_DIR/scripts/defense/scope.py" \
    "$SKILL_DIR/../scripts/defense/scope.py" \
    "$SKILL_DIR/scripts/scope.py"
  do
    [ -n "$c" ] && [ -f "$c" ] && { printf '%s\n' "$c"; return 0; }
  done
  return 1
}

json_escape() {
  if have python3; then
    python3 -c 'import json,sys; sys.stdout.write(json.dumps(sys.stdin.read().rstrip("\n"))[1:-1])'
  else
    sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/\t/\\t/g'
  fi
}

# action EVENT [k=v ...] -> one JSONL line in actions.log
action() {
  local event="$1" line k v
  shift
  mkdir -p "$EVIDENCE_DIR" 2>/dev/null || true
  line="{\"ts\":\"$(now_utc)\",\"event\":\"$(json_escape <<<"$event")\""
  for kv in "$@"; do
    k="${kv%%=*}"; v="${kv#*=}"
    line="$line,\"$(json_escape <<<"$k")\":\"$(json_escape <<<"$v")\""
  done
  line="$line}"
  printf '%s\n' "$line" >>"$EVIDENCE_DIR/actions.log" 2>/dev/null || true
}
