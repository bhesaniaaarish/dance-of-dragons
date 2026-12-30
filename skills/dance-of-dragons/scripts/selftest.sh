#!/usr/bin/env bash
# Run every selftest in this skill and report one total.
#
#   selftest.sh [-v]
#
# Runs the defense, forge, toolchain and review selftests and the hunt engine's
# selftest from wherever the skill is installed, each in its own temporary
# directory, then prints the total. Exit non-zero if any half fails. -v shows
# each half's full log.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SKILL="$(dirname "$HERE")"

VERBOSE=0
[ "${1:-}" = "-v" ] && VERBOSE=1

TMP="$(mktemp -d "${TMPDIR:-/tmp}/dod-selftest-all.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

PASS=0
FAIL=0
BAD=0

run_half() {
  local label="$1"
  shift
  local log="$TMP/$label.log" rc line
  "$@" >"$log" 2>&1
  rc=$?
  [ "$VERBOSE" = "1" ] && cat "$log"
  line="$(grep -E '^[0-9]+ passed, [0-9]+ failed$' "$log" | tail -n1)"
  if [ -n "$line" ]; then
    PASS=$((PASS + ${line%% passed*}))
    FAIL=$((FAIL + $(printf '%s' "${line#*passed, }" | cut -d' ' -f1)))
  fi
  if [ "$rc" -eq 0 ] && [ -n "$line" ]; then
    printf '  ok    %-10s %s\n' "$label" "$line"
  else
    printf '  FAIL  %-10s %s\n' "$label" "${line:-exit $rc}"
    tail -n 5 "$log"
    BAD=$((BAD + 1))
  fi
}

printf '== dance-of-dragons selftests ==\n'
run_half defense bash "$HERE/defense/selftest.sh"
run_half forge bash "$HERE/forge/selftest.sh"
run_half toolchain bash "$HERE/toolchain/selftest.sh"
run_half review bash "$HERE/review/selftest.sh"
if [ -f "$SKILL/hunt/scripts/selftest.py" ]; then
  run_half hunt python3 "$SKILL/hunt/scripts/selftest.py"
  run_half discovery bash -c 'python3 "$1" | tail -n1 | sed "s/ in .*//"; exit "${PIPESTATUS[0]}"' _ "$SKILL/hunt/scripts/acceptance.py"
fi

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$BAD" -eq 0 ] && [ "$FAIL" -eq 0 ]
