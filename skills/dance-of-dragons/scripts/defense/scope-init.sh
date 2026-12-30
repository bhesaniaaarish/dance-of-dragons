#!/usr/bin/env bash
# Create a scope file from the template. Never overwrites.
#
#   scope-init.sh acme 2026-q1 [--force]
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() {
  cat <<'USAGE'
usage: scope-init.sh CLIENT ENGAGEMENT [--force] [-o FILE]

Writes a scope file (default ./scope.yaml) from assets/defense/scope.yaml.example with
client and engagement filled in. Refuses to overwrite an existing file unless
--force is given.
USAGE
}

[ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ] && { usage; exit 0; }
[ $# -ge 2 ] || { usage; exit 2; }
CLIENT="$1"
ENG="$2"
shift 2
FORCE=0
OUT="${SCOPE_FILE:-$PWD/scope.yaml}"
while [ $# -gt 0 ]; do
  case "$1" in
    --force) FORCE=1; shift ;;
    -o) OUT="${2:-}"; shift 2 ;;
    *) die "unknown argument: $1" 2 ;;
  esac
done

TEMPLATE="$SKILL_DIR/assets/defense/scope.yaml.example"
[ -f "$TEMPLATE" ] || die "template missing: $TEMPLATE"
if [ -e "$OUT" ] && [ "$FORCE" != "1" ]; then
  die "$OUT already exists (use --force to replace it)" 1
fi

python3 - "$TEMPLATE" "$OUT" "$CLIENT" "$ENG" <<'PY'
import sys
template, out, client, engagement = sys.argv[1:5]
text = open(template, encoding="utf-8").read()
text = text.replace("ENGAGEMENT_NAME", engagement).replace("CLIENT_NAME", client)
with open(out, "w", encoding="utf-8") as fh:
    fh.write(text)
PY

chmod 600 "$OUT" 2>/dev/null || true
action scope.init "file=$OUT" "client=$CLIENT" "engagement=$ENG"
info "wrote $OUT"
info "next: edit allow/deny/windows, then scripts/defense/scope.py --scope $OUT validate"
