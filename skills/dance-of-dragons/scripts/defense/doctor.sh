#!/usr/bin/env bash
# Report host readiness. Exit 0 when the required set is present.
#
#   doctor.sh [--record] [--quiet]
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

RECORD=0
QUIET=0
for arg in "$@"; do
  case "$arg" in
    --record) RECORD=1 ;;
    --quiet) QUIET=1 ;;
    -h|--help) printf 'usage: doctor.sh [--record] [--quiet]\n'; exit 0 ;;
  esac
done

say() { [ "$QUIET" = "1" ] || printf '%s\n' "$*"; }

MISSING=0
say "dance-of-dragons-defense doctor"
say "skill dir : $SKILL_DIR"
say "evidence  : $EVIDENCE_DIR"
say ""

check_required() {
  local cmd="$1" note="$2" found
  if found="$(command -v "$cmd" 2>/dev/null)"; then
    say "  ok    $cmd ($note) -> $found"
  else
    say "  FAIL  $cmd ($note) — required"
    MISSING=$((MISSING + 1))
  fi
}

check_optional() {
  local cmd="$1" note="$2"
  if command -v "$cmd" >/dev/null 2>&1; then
    say "  ok    $cmd ($note)"
  else
    say "  --    $cmd ($note) not installed; degraded"
  fi
}

say "required"
check_required bash "shell"
check_required python3 "scope, dedupe, score, report"
say ""

say "python version"
PYVER="$(python3 -c 'import sys;print("%d.%d"%sys.version_info[:2])' 2>/dev/null || echo "0.0")"
case "$PYVER" in
  3.9|3.10|3.11|3.12|3.13|3.14) say "  ok    python $PYVER" ;;
  *) say "  FAIL  python $PYVER (need 3.9+)"; MISSING=$((MISSING + 1)) ;;
esac
say ""

say "optional"
check_optional docker "lab containers"
check_optional nmap "port inventory"
check_optional jq "json pretty printing"
check_optional tcpdump "packet capture"
check_optional journalctl "journal slices"
check_optional git "provenance"
python3 -c 'import yaml' 2>/dev/null \
  && say "  ok    PyYAML (optional parser)" \
  || say "  --    PyYAML not installed; built-in parser used"
say ""

say "filesystem"
if mkdir -p "$EVIDENCE_DIR" 2>/dev/null; then
  say "  ok    writable: $EVIDENCE_DIR"
else
  say "  FAIL  not writable: $EVIDENCE_DIR"
  MISSING=$((MISSING + 1))
fi
DISK="$(df -Pk "$EVIDENCE_DIR" 2>/dev/null | awk 'NR==2 {print int($4/1024)}')"
if [ -n "${DISK:-}" ]; then
  if [ "$DISK" -lt 512 ]; then
    say "  warn  ${DISK} MB free; captures and corpora need more"
  else
    say "  ok    ${DISK} MB free"
  fi
fi
say ""

say "scope"
SCOPE="$(scope_path)"
if [ -f "$SCOPE" ]; then
  if python3 "$SCRIPTS_DIR/scope.py" --scope "$SCOPE" validate >/dev/null 2>&1; then
    say "  ok    $SCOPE validates"
  else
    say "  warn  $SCOPE does not validate; run scope.py --scope $SCOPE validate"
  fi
else
  say "  --    no scope file at $SCOPE (run scope-init.sh)"
fi
say ""

if [ "$RECORD" = "1" ]; then
  need_evidence_dir
  {
    printf '{"ts":"%s","bash":"%s","python":"%s","docker":"%s","nmap":"%s"}\n' \
      "$(now_utc)" "${BASH_VERSION:-}" "$PYVER" \
      "$(docker --version 2>/dev/null || echo none)" "$(nmap --version 2>/dev/null | head -n1 || echo none)"
  } >>"$EVIDENCE_DIR/inventory/tools.jsonl"
  say "recorded tool matrix in $EVIDENCE_DIR/inventory/tools.jsonl"
fi

if [ "$MISSING" -gt 0 ]; then
  say ""
  say "$MISSING required item(s) missing"
  exit 1
fi
say "all required tools present"
exit 0
