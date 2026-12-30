#!/usr/bin/env bash
# Run a toolchain tool under the harness: gate, tier, scope, ledger.
#
#   SCOPE_TARGETS="api.acme.test" tool-run.sh SLUG -- COMMAND [ARGS ...]
#   tool-run.sh SLUG --check                       # would this run be allowed?
#   tool-run.sh --list                             # slugs, transport and gate
#
# Order of checks, and nothing runs until all pass:
#   1 registry    the slug exists in assets/toolchain/capability-matrix.csv
#   2 tier        licensed/api tools need their DOD_<SLUG>_LICENCE / _KEY present
#   3 gate        G1 scope valid · G2 rollback proven · G3 telemetry + checkpoint
#   4 scope       every entry in $SCOPE_TARGETS must be ALLOWed by scope.py
#   5 ledger      phase=start line, then the run, then phase=end with the exit code
#
# A refusal is logged too: a denied attempt is evidence, and an auditor wants it.
# There is no --force. A run outside this harness is not this skill's run.
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

MATRIX="$ASSETS_DIR/capability-matrix.csv"
SCOPE_FILE="${SCOPE_FILE:-$PWD/scope.yaml}"
TOOL_LOG_DIR="$EVIDENCE_DIR/toolchain"
SCOPE_PY="$(scope_py)" || SCOPE_PY=""

usage() { sed -n '2,19p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

refuse() {
  local code="$1"; shift
  warn "$*"
  action tool.deny "tool=${SLUG:-unknown}" "code=$code" "reason=$*" "targets=${SCOPE_TARGETS:-}"
  exit "$code"
}

[ -f "$MATRIX" ] || die "no capability matrix at $MATRIX" 2
[ $# -ge 1 ] || { usage; exit 2; }

case "$1" in
  -h|--help) usage; exit 0 ;;
  --list) awk -F, 'NR>1 {printf "%-26s %-9s %-4s %s\n", $2, $5, $7, $3}' "$MATRIX"; exit 0 ;;
esac

SLUG="$1"; shift
[ "${1:-}" = "--" ] && shift
ROW="$(awk -F, -v s="$SLUG" 'NR>1 && $2==s {print; exit}' "$MATRIX")"
[ -n "$ROW" ] || refuse 2 "unknown tool: $SLUG (see tool-run.sh --list)"

# shellcheck disable=SC2034  # transport, name, module and the rest are for the ledger only
IFS=, read -r num _slug name module transport tier gate _up _lic _size _vend _sha _ref <<<"$ROW"

CHECK_ONLY=0
case "${1:-}" in
  --check) CHECK_ONLY=1; shift ;;
  --*)     refuse 2 "unknown flag: $1" ;;
esac
[ "$CHECK_ONLY" = "1" ] || [ $# -ge 1 ] || { usage; exit 2; }

# ---------------------------------------------------------------- 2. tier
KEY="DOD_$(printf '%s' "$SLUG" | tr 'a-z-' 'A-Z_')_KEY"
LIC="DOD_$(printf '%s' "$SLUG" | tr 'a-z-' 'A-Z_')_LICENCE"
case "$tier" in
  licensed) [ -n "${!LIC:-}" ] || refuse 3 "$SLUG is licensed: set \$$LIC (a licence you already hold)" ;;
  api)      [ -n "${!KEY:-}" ] || refuse 3 "$SLUG needs an API key: set \$$KEY" ;;
esac

# ---------------------------------------------------------------- 3. gate
case "$gate" in
  G1|G2|G3)
    [ -f "$SCOPE_FILE" ] || refuse 11 "$gate closed: no scope file at $SCOPE_FILE"
    [ -n "$SCOPE_PY" ] || refuse 11 "$gate closed: scope.py not found beside this skill"
    python3 "$SCOPE_PY" --scope "$SCOPE_FILE" validate >/dev/null 2>&1 \
      || refuse 11 "$gate closed: $SCOPE_FILE does not validate"
    if [ "$gate" = "G2" ] || [ "$gate" = "G3" ]; then
      ls "$EVIDENCE_DIR"/lab/state/*.json >/dev/null 2>&1 \
        || refuse 11 "G2 closed: no lab asset recorded (lab.sh snapshot)"
      grep -q '"event":"lab.restore"' "$EVIDENCE_DIR/actions.log" 2>/dev/null \
        || refuse 11 "G2 closed: rollback not demonstrated (run lab.sh restore once)"
    fi
    if [ "$gate" = "G3" ]; then
      [ -f "$EVIDENCE_DIR/telemetry/.pids/tcpdump.pid" ] \
        || refuse 11 "G3 closed: telemetry not running"
      ls "$EVIDENCE_DIR"/checkpoint* >/dev/null 2>&1 \
        || refuse 11 "G3 closed: no evidence checkpoint"
    fi
    ;;
  *) refuse 11 "unknown gate '$gate' for $SLUG" ;;
esac

# ---------------------------------------------------------------- 4. scope
if [ -n "${SCOPE_TARGETS:-}" ]; then
  # shellcheck disable=SC2086,SC2206  # deliberate word splitting of a space-separated list
  TARGETS=( $SCOPE_TARGETS )
  for t in "${TARGETS[@]}"; do
    case "$t" in
      *'*'*|*'?'*) refuse 2 "target '$t' contains a glob; list targets explicitly" ;;
    esac
  done
  if ! python3 "$SCOPE_PY" --scope "$SCOPE_FILE" check "${TARGETS[@]}" >/dev/null 2>&1; then
    python3 "$SCOPE_PY" --scope "$SCOPE_FILE" check "${TARGETS[@]}" 2>&1 | sed 's/^/  /' >&2 || true
    refuse 10 "scope: at least one target in \$SCOPE_TARGETS is denied by $SCOPE_FILE"
  fi
else
  case "$tier" in
    skills) : ;;
    *)
      [ "${ALLOW_UNSCOPED:-0}" = "1" ] \
        || refuse 10 "SCOPE_TARGETS is empty: no target is asserted for this run"
      ;;
  esac
fi

[ "$CHECK_ONLY" = "1" ] && { info "would run: $SLUG at $gate"; exit 0; }

# ---------------------------------------------------------------- 5. ledger
mkdir -p "$TOOL_LOG_DIR" 2>/dev/null || true
START="$(now_utc)"
action tool.run "tool=$SLUG" "gate=$gate" "tier=$tier" "phase=start" \
  "targets=${SCOPE_TARGETS:-}" "argv=$*"

"$@" 2>&1 | tee "$TOOL_LOG_DIR/$SLUG.log"
rc=${PIPESTATUS[0]}
action tool.run "tool=$SLUG" "gate=$gate" "tier=$tier" "phase=end" \
  "rc=$rc" "start=$START" "end=$(now_utc)"
exit "$rc"
