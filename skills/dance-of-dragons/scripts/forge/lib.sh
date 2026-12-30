#!/usr/bin/env bash
# Shared helpers for Dance of Dragons part 1 (forge). Sourced, never executed.
# shellcheck shell=bash

# Resolve the skill root by walking up until SKILL.md is found, and take the
# scripts directory from this file's own location. That makes every script work
# unchanged whether the skill is unpacked standalone, nested under
# skills/<name>/, or merged into a single-skill package under scripts/<half>/.
_scripts_dir() { cd "$(dirname "${BASH_SOURCE[0]}")" && pwd; }
_find_skill_dir() {
  local dir
  dir="$(_scripts_dir)"
  while [ -n "$dir" ] && [ "$dir" != "/" ]; do
    if [ -f "$dir/SKILL.md" ]; then
      printf '%s\n' "$dir"
      return 0
    fi
    dir="$(dirname "$dir")"
  done
  printf '%s\n' "$(dirname "$(_scripts_dir)")"
}
SCRIPTS_DIR="${SCRIPTS_DIR:-$(_scripts_dir)}"
SKILL_DIR="${SKILL_DIR:-$(_find_skill_dir)}"
OUT_DIR="${OUT_DIR:-$PWD/fuzz}"
FUZZ_BUDGET="${FUZZ_BUDGET:-60}"

have() { command -v "$1" >/dev/null 2>&1; }
info() { printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
warn() { printf '[%s] warn: %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die()  { printf '[%s] error: %s\n' "$(date -u +%H:%M:%S)" "$1" >&2; exit "${2:-1}"; }

require_cmd() {
  local cmd
  for cmd in "$@"; do
    have "$cmd" || die "required command not found: $cmd"
  done
}

# compile_test LANG SOURCE -> 0 if a sanitizer build works
compile_test() {
  local lang="$1" src="$2" tmp
  tmp="$(mktemp -d "${TMPDIR:-/tmp}/forge-cc.XXXXXX")"
  case "$lang" in
    c)
      if have clang; then
        clang -g -O1 -fsanitize=address,undefined -o "$tmp/t" "$src" >/dev/null 2>&1
      else
        gcc -g -O1 -fsanitize=address -o "$tmp/t" "$src" >/dev/null 2>&1
      fi
      ;;
    *) return 0 ;;
  esac
  local rc=$?
  rm -rf "$tmp"
  return $rc
}

percent() {
  # percent NUM DEN -> integer percentage, 0 when DEN is 0
  local num="${1:-0}" den="${2:-0}"
  if [ "$den" -le 0 ]; then printf '0\n'; return; fi
  printf '%s\n' "$((100 * num / den))"
}
