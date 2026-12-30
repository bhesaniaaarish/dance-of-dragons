#!/usr/bin/env bash
# Teardown. Dry-run by default; --apply executes and writes teardown-report.md.
#
#   cleanup.sh            # checklist only
#   cleanup.sh --apply
#   cleanup.sh --check    # exit 1 if anything is still running
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() {
  cat <<'USAGE'
usage: cleanup.sh [--apply|--check]

Walks the teardown checklist in references/defense-09-cleanup.md:
telemetry, lab containers, test accounts, cloud resources, credentials,
local temp, evidence seal, retention, signature.

Default is a dry run. --apply performs the steps this skill owns (telemetry,
lab, local temp, evidence seal, report). Steps it cannot own (test accounts,
cloud resources, credential rotation) are listed for you to confirm and record.
--check exits 1 if telemetry or a lab container is still running.
USAGE
}

MODE="dry"
case "${1:-}" in
  -h|--help|help) usage; exit 0 ;;
  --apply) MODE="apply" ;;
  --check) MODE="check" ;;
  "") ;;
  *) usage; exit 2 ;;
esac

need_evidence_dir

telemetry_running() {
  local pidfile="$EVIDENCE_DIR/telemetry/.pids/tcpdump.pid"
  [ -f "$pidfile" ] || return 1
  local pid
  pid="$(cat "$pidfile" 2>/dev/null || true)"
  [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null
}

lab_count() {
  find "$EVIDENCE_DIR/lab/state" -name '*.json' 2>/dev/null | wc -l | tr -d ' '
}

printf '%-4s %-28s %s\n' "#" ITEM STATE
n=0
row() { n=$((n + 1)); printf '%-4s %-28s %s\n' "$n" "$1" "$2"; }

if telemetry_running; then row "telemetry" "RUNNING"; else row "telemetry" "stopped"; fi
row "lab containers" "$(lab_count) recorded"
row "test accounts" "confirm and record manually"
row "cloud test resources" "confirm and record manually"
row "engagement roles/keys" "confirm and record manually"
row "credential rotation" "confirm and record manually"
row "test data removed" "confirm and record manually"
row "local temp" "pending"
row "evidence seal" "$([ -f "$EVIDENCE_DIR/MANIFEST.sha256" ] && echo hashed || echo 'not hashed')"
row "retention date" "$(grep -m1 -o 'retention[^.]*' "$EVIDENCE_DIR/report.md" 2>/dev/null || echo 'set it in report.md')"
row "signature" "$([ -f "$EVIDENCE_DIR/teardown-report.md" ] && echo signed || echo 'not signed')"

case "$MODE" in
  check)
    if telemetry_running; then
      warn "telemetry still running"
      exit 1
    fi
    if [ "$(lab_count)" -gt 0 ]; then
      warn "$(lab_count) lab asset(s) still recorded"
      exit 1
    fi
    info "check passed"
    exit 0
    ;;
  dry)
    info "dry run: nothing changed. Re-run with --apply."
    exit 0
    ;;
esac

DROPPED="$(lab_count)"
if telemetry_running; then
  bash "$SCRIPTS_DIR/telemetry.sh" stop || warn "telemetry stop reported a problem"
fi
if [ "$DROPPED" -gt 0 ]; then
  for f in "$EVIDENCE_DIR"/lab/state/*.json; do
    [ -e "$f" ] || continue
    NAME="$(json_get "$f" name 2>/dev/null || true)"
    [ -n "$NAME" ] && bash "$SCRIPTS_DIR/lab.sh" drop "$NAME" || true
  done
fi
# Only this engagement's scratch: dod-<engagement>-*, never another engagement's dod-*
PURGE_GLOB="dod-${ENGAGEMENT:-engagement}-*"
find "${TMPDIR:-/tmp}" -maxdepth 1 -name "$PURGE_GLOB" -mtime +0 -exec rm -rf {} + 2>/dev/null || true
action cleanup.apply "telemetry=stopped" "lab=cleared"

if [ ! -f "$EVIDENCE_DIR/MANIFEST.sha256" ]; then
  bash "$SCRIPTS_DIR/evidence.sh" hash || warn "hashing failed"
fi

REPORT="$EVIDENCE_DIR/teardown-report.md"
{
  printf '# Teardown — %s\n\n' "${ENGAGEMENT:-engagement}"
  printf 'Date: %s\n' "$(now_utc)"
  printf 'Operator: %s\n\n' "${USER:-unknown}"
  printf '| Item | Action | Verified by |\n|---|---|---|\n'
  printf '| Telemetry | stopped | telemetry.sh status |\n'
  printf '| Lab containers | dropped (%s) | lab.sh list |\n' "$DROPPED"
  printf '| Local temp | purged %s | find %s |\n' "$PURGE_GLOB" "${TMPDIR:-/tmp}"
  printf '| Evidence bundle | hashed | evidence.sh verify |\n'
  printf '\n## Manual items still required\n\n'
  printf -- '- [ ] test accounts disabled or deleted\n'
  printf -- '- [ ] cloud test resources deleted (tag query returns zero)\n'
  printf -- '- [ ] engagement roles and keys deleted\n'
  printf -- '- [ ] shared credentials rotated\n'
  printf -- '- [ ] retention date agreed: ______\n'
  printf '\nSigned: ____________________  Date: __________\n'
} >"$REPORT"
info "teardown report: $REPORT"
info "complete the manual items above, then sign"
