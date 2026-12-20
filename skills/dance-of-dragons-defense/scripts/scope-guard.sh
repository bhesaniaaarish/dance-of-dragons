#!/usr/bin/env bash
# Wrap any command so it can only touch targets the scope file allows.
#
#   scope-guard.sh check TARGET...
#   scope-guard.sh explain TARGET
#   scope-guard.sh filter < targets.txt > allowed.txt
#   SCOPE_TARGETS="api.acme.test" scope-guard.sh exec -- nmap -p443 api.acme.test
#
# Exit: 0 allowed, 10 denied, 11 scope invalid, 12 scope file missing.
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

SCOPE_FILE="${SCOPE_FILE:-$PWD/scope.yaml}"
GUARD_LOG="${EVIDENCE_DIR}/scope.log"

usage() {
  cat <<'USAGE'
usage: scope-guard.sh check TARGET [TARGET ...]
       scope-guard.sh explain TARGET
       scope-guard.sh filter < targets
       scope-guard.sh exec -- COMMAND [ARGS ...]

check    decide each target, exit 10 if any is denied
explain  show the matching rule and reason for one target
filter   read targets on stdin, print only the allowed ones
exec     run COMMAND only if every entry in $SCOPE_TARGETS is allowed

Environment:
  SCOPE_FILE     scope file (default ./scope.yaml)
  SCOPE_TARGETS  space-separated targets for exec
  EVIDENCE_DIR   where scope.log is appended (default ./evidence)
  SCOPE_RESOLVE  set to 1 to resolve names before matching CIDR rules
USAGE
}

guard() {
  local mode="$1"
  shift
  local extra=()
  [ "${SCOPE_RESOLVE:-0}" = "1" ] && extra+=(--resolve)
  python3 "$SCRIPTS_DIR/scope.py" --scope "$SCOPE_FILE" "${extra[@]}" "$mode" "$@"
}

log_decisions() {
  # stdin: JSON lines from scope.py --json check
  local line
  mkdir -p "$EVIDENCE_DIR" 2>/dev/null || true
  while IFS= read -r line; do
    case "$line" in
      *'"decisions"'*) : ;;
      \{*) printf '%s\n' "$line" >>"$GUARD_LOG" 2>/dev/null || true ;;
    esac
  done
}

cmd="${1:-}"
[ -n "$cmd" ] || { usage; exit 2; }
shift || true

case "$cmd" in
  -h|--help|help) usage; exit 0 ;;
  check)
    [ $# -ge 1 ] || { usage; exit 2; }
    guard --json check "$@" | log_decisions
    guard check "$@"
    rc=$?
    action scope.check "rc=$rc" "targets=$*"
    exit $rc
    ;;
  explain)
    [ $# -eq 1 ] || { usage; exit 2; }
    guard explain "$1"
    rc=$?
    action scope.explain "rc=$rc" "target=$1"
    exit $rc
    ;;
  filter)
    guard filter
    rc=$?
    action scope.filter "rc=$rc"
    exit $rc
    ;;
  exec)
    [ "${1:-}" = "--" ] && shift
    [ $# -ge 1 ] || { usage; exit 2; }
    [ -n "${SCOPE_TARGETS:-}" ] || die "SCOPE_TARGETS is empty; refusing to run $*" 2
    # shellcheck disable=SC2086
    if ! guard --json check $SCOPE_TARGETS | log_decisions; then
      guard check $SCOPE_TARGETS >/dev/null 2>&1
      action scope.deny "cmd=$*" "targets=$SCOPE_TARGETS"
      printf 'scope-guard: refusing, out-of-scope target in: %s\n' "$SCOPE_TARGETS" >&2
      exit 10
    fi
    action scope.exec "cmd=$*" "targets=$SCOPE_TARGETS"
    "$@"
    ;;
  *) usage; exit 2 ;;
esac
