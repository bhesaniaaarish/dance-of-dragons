#!/usr/bin/env bash
# Shared helpers for dance-of-dragons-defense. Sourced, never executed.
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
EVIDENCE_DIR="${EVIDENCE_DIR:-$PWD/evidence}"
DRY_RUN="${DRY_RUN:-0}"
ENGAGEMENT="${ENGAGEMENT:-}"

have() { command -v "$1" >/dev/null 2>&1; }

info() { printf '[%s] %s\n' "$(now_utc)" "$*" >&2; }
warn() { printf '[%s] warn: %s\n' "$(now_utc)" "$*" >&2; }
die()  { printf '[%s] error: %s\n' "$(now_utc)" "$1" >&2; exit "${2:-1}"; }

now_utc() { date -u +%Y-%m-%dT%H:%M:%SZ; }

require_cmd() {
  local cmd
  for cmd in "$@"; do
    have "$cmd" || die "required command not found: $cmd"
  done
}

need_evidence_dir() {
  mkdir -p "$EVIDENCE_DIR" || die "cannot create evidence directory: $EVIDENCE_DIR"
  mkdir -p "$EVIDENCE_DIR/inventory" "$EVIDENCE_DIR/findings" \
           "$EVIDENCE_DIR/telemetry" "$EVIDENCE_DIR/lab/state" 2>/dev/null || true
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
  local event="$1"
  shift
  local ts line kv key val
  ts="$(now_utc)"
  mkdir -p "$EVIDENCE_DIR" 2>/dev/null || return 0
  line="{\"ts\":\"$ts\",\"event\":\"$(printf '%s' "$event" | json_escape)\""
  line="$line,\"script\":\"$(basename "$0" | json_escape)\",\"pid\":$$"
  for kv in "$@"; do
    key="${kv%%=*}"
    val="${kv#*=}"
    line="$line,\"$(printf '%s' "$key" | json_escape)\":\"$(printf '%s' "$val" | json_escape)\""
  done
  printf '%s}\n' "$line" >>"$EVIDENCE_DIR/actions.log"
}

# run CMD... honours DRY_RUN=1
run() {
  if [ "$DRY_RUN" = "1" ]; then
    info "DRY: $*"
    return 0
  fi
  action cmd.run "cmd=$*"
  "$@"
}

sha256_file() {
  local f="$1"
  if have sha256sum; then
    sha256sum "$f" | awk '{print $1}'
  elif have shasum; then
    shasum -a 256 "$f" | awk '{print $1}'
  else
    python3 - "$f" <<'PY'
import hashlib, sys
h = hashlib.sha256()
with open(sys.argv[1], "rb") as fh:
    for chunk in iter(lambda: fh.read(65536), b""):
        h.update(chunk)
print(h.hexdigest())
PY
  fi
}

json_get() {
  local file="$1" path="$2"
  python3 - "$file" "$path" <<'PY'
import json, sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    sys.exit(1)
value = data
for part in sys.argv[2].split("."):
    if isinstance(value, dict) and part in value:
        value = value[part]
    else:
        sys.exit(1)
if isinstance(value, (dict, list)):
    print(json.dumps(value))
elif value is None:
    print("")
else:
    print(value)
PY
}

json_write() {
  local file="$1"
  shift
  python3 - "$file" "$@" <<'PY'
import json, sys
out = {}
for item in sys.argv[2:]:
    key, _, value = item.partition("=")
    out[key] = value
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump(out, fh, indent=2, sort_keys=True)
    fh.write("\n")
PY
}

# require_phase PHASE -> exits 1 unless checkpoint.json records it
require_phase() {
  local phase="$1" cp="$EVIDENCE_DIR/checkpoint.json"
  [ -f "$cp" ] || die "no checkpoint.json; run scripts/defense/checkpoint.sh init first"
  python3 - "$cp" "$phase" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
names = [p.get("name") for p in data.get("phases", [])]
if sys.argv[2] not in names:
    print(f"gate: phase '{sys.argv[2]}' not recorded", file=sys.stderr)
    sys.exit(1)
PY
}

scope_path() { printf '%s\n' "${SCOPE_FILE:-$PWD/scope.yaml}"; }
