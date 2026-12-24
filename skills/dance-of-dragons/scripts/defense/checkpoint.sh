#!/usr/bin/env bash
# Engagement clock: phases, gates and time burn-down.
#
#   checkpoint.sh init [--window 5d|120h]
#   checkpoint.sh phase NAME
#   checkpoint.sh require NAME
#   checkpoint.sh gate G1_scope_valid [true|false]
#   checkpoint.sh note TEXT
#   checkpoint.sh status
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

CP="${EVIDENCE_DIR}/checkpoint.json"

usage() {
  cat <<'USAGE'
usage: checkpoint.sh init [--window 5d]
       checkpoint.sh phase NAME
       checkpoint.sh require NAME
       checkpoint.sh gate NAME [true|false]
       checkpoint.sh note TEXT
       checkpoint.sh status

init     create checkpoint.json with a window (e.g. 5d, 120h, 90m)
phase    append a phase with a UTC timestamp
require  exit 1 unless the phase is recorded (use as a gate in other scripts)
gate     set or read a named gate
status   print elapsed, remaining and phases; exit 1 when the window is spent
USAGE
}

parse_window() {
  python3 - "$1" <<'PY'
import sys
text = sys.argv[1].strip().lower()
units = {"d": 24, "h": 1, "m": 1 / 60}
if text and text[-1] in units:
    try:
        print(round(float(text[:-1]) * units[text[-1]], 2))
        raise SystemExit
    except ValueError:
        pass
print(2.0)
print('warn: could not parse window, assuming 2.0h', file=sys.stderr)
PY
}

cmd="${1:-}"
[ -n "$cmd" ] || { usage; exit 2; }
shift || true

case "$cmd" in
  -h|--help|help) usage; exit 0 ;;

  init)
    WINDOW="5d"
    FORCE=0
    while [ $# -gt 0 ]; do
      case "$1" in
        --window) WINDOW="${2:-5d}"; shift 2 ;;
        --force) FORCE=1; shift ;;
        *) die "unknown argument: $1" 2 ;;
      esac
    done
    if [ -e "$CP" ] && [ "$FORCE" != "1" ]; then
      die "checkpoint.json exists (use --force to replace it)" 1
    fi
    need_evidence_dir
    HOURS="$(parse_window "$WINDOW")"
    [ -n "$HOURS" ] || HOURS="2.0"
    python3 - "$CP" "${ENGAGEMENT:-unnamed}" "$HOURS" "$(now_utc)" <<'PY'
import json, sys
path, engagement, hours, started = sys.argv[1], sys.argv[2], float(sys.argv[3]), sys.argv[4]
data = {"engagement": engagement, "started": started, "window_hours": hours,
        "gates": {"G1_scope_valid": False, "G2_rollback_proven": False},
        "phases": [], "notes": []}
json.dump(data, open(path, "w", encoding="utf-8"), indent=2, sort_keys=True)
PY
    action checkpoint.init "window_hours=$HOURS"
    info "checkpoint created: window ${HOURS}h"
    ;;

  phase)
    NAME="${1:-}"
    [ -n "$NAME" ] || { usage; exit 2; }
    [ -f "$CP" ] || die "run checkpoint.sh init first" 1
    python3 - "$CP" "$NAME" "$(now_utc)" <<'PY'
import json, sys
path, name, at = sys.argv[1:4]
data = json.load(open(path, encoding="utf-8"))
data.setdefault("phases", []).append({"name": name, "at": at})
json.dump(data, open(path, "w", encoding="utf-8"), indent=2, sort_keys=True)
PY
    action checkpoint.phase "phase=$NAME"
    info "phase recorded: $NAME"
    ;;

  require)
    NAME="${1:-}"
    [ -n "$NAME" ] || { usage; exit 2; }
    require_phase "$NAME" || exit 1
    info "gate ok: $NAME"
    ;;

  gate)
    NAME="${1:-}"
    VALUE="${2:-}"
    [ -n "$NAME" ] || { usage; exit 2; }
    [ -f "$CP" ] || die "run checkpoint.sh init first" 1
    if [ -z "$VALUE" ]; then
      json_get "$CP" "gates.$NAME" || printf 'unset\n'
      exit 0
    fi
    python3 - "$CP" "$NAME" "$VALUE" <<'PY'
import json, sys
path, name, value = sys.argv[1:4]
data = json.load(open(path, encoding="utf-8"))
data.setdefault("gates", {})[name] = value.lower() in ("1", "true", "yes", "on")
json.dump(data, open(path, "w", encoding="utf-8"), indent=2, sort_keys=True)
PY
    action checkpoint.gate "gate=$NAME" "value=$VALUE"
    info "gate $NAME = $VALUE"
    ;;

  note)
    TEXT="${1:-}"
    [ -n "$TEXT" ] || { usage; exit 2; }
    [ -f "$CP" ] || die "run checkpoint.sh init first" 1
    python3 - "$CP" "$TEXT" "$(now_utc)" <<'PY'
import json, sys
path, text, at = sys.argv[1:4]
data = json.load(open(path, encoding="utf-8"))
data.setdefault("notes", []).append({"at": at, "text": text})
json.dump(data, open(path, "w", encoding="utf-8"), indent=2, sort_keys=True)
PY
    action checkpoint.note "text=$TEXT"
    ;;

  status)
    [ -f "$CP" ] || die "no checkpoint.json; run checkpoint.sh init" 1
    python3 - "$CP" <<'PY'
import datetime as dt
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
started = dt.datetime.strptime(data["started"], "%Y-%m-%dT%H:%M:%SZ").replace(
    tzinfo=dt.timezone.utc)
now = dt.datetime.now(dt.timezone.utc)
elapsed = (now - started).total_seconds() / 3600.0
window = float(data.get("window_hours") or 0)
remaining = window - elapsed
print(f"engagement : {data.get('engagement')}")
print(f"started    : {data['started']}")
print(f"elapsed    : {elapsed:.1f}h of {window:.1f}h")
print(f"remaining  : {remaining:.1f}h")
print("gates      : " + ", ".join(f"{k}={v}" for k, v in sorted(data.get("gates", {}).items())))
print("phases     : " + (", ".join(p["name"] for p in data.get("phases", [])) or "none"))
if data.get("notes"):
    print("last note  : " + data["notes"][-1]["text"])
if remaining <= 0:
    print("status     : WINDOW EXHAUSTED", file=sys.stderr)
    sys.exit(1)
PY
    ;;

  *) usage; exit 2 ;;
esac
