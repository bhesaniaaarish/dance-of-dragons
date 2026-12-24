#!/usr/bin/env bash
# Finding lifecycle. Every finding is a directory with a schema-validated JSON file.
#
#   finding.sh new --title T --asset A --category C --severity S [--summary S] [--owner O]
#   finding.sh list [--status S]
#   finding.sh show F-0001
#   finding.sh update F-0001 [--status S] [--severity S] [--owner O] [--summary S] [--impact S]
#   finding.sh close F-0001 [--as fixed|accepted|false-positive]
#   finding.sh validate
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

FIND_DIR="${EVIDENCE_DIR}/findings"

usage() {
  cat <<'USAGE'
usage: finding.sh new --title T --asset A --category C --severity S
                      [--summary S] [--impact I] [--owner O] [--cvss V] [--reference R]...
       finding.sh list [--status S]
       finding.sh show ID
       finding.sh update ID [--status S] [--severity S] [--owner O] [--summary S] [--impact S]
       finding.sh close ID [--as fixed|accepted|false-positive]
       finding.sh validate

Severity: critical | high | medium | low | info
Status:   open | fixed | accepted | false-positive | duplicate
USAGE
}

next_id() {
  mkdir -p "$FIND_DIR"
  local n=1 last
  last="$(find "$FIND_DIR" -maxdepth 1 -type d -name 'F-*' -printf '%f\n' 2>/dev/null \
    | sed 's/^F-//' | sort -n | tail -n1)"
  [ -n "$last" ] && n=$((10#$last + 1))
  printf 'F-%04d\n' "$n"
}

validate_file() {
  local f="$1"
  python3 - "$f" <<'PY'
import json, sys
REQUIRED = ["id", "title", "asset", "category", "severity", "status", "summary",
            "impact", "evidence", "remediation", "references", "discovered"]
SEV = {"critical", "high", "medium", "low", "info"}
STAT = {"open", "fixed", "accepted", "false-positive", "duplicate"}
path = sys.argv[1]
try:
    data = json.load(open(path, encoding="utf-8"))
except Exception as exc:
    print(f"{path}: not valid JSON: {exc}", file=sys.stderr)
    sys.exit(1)
errors = []
for key in REQUIRED:
    if key not in data:
        errors.append(f"missing field: {key}")
if data.get("severity") not in SEV:
    errors.append(f"severity must be one of {sorted(SEV)}")
if data.get("status") not in STAT:
    errors.append(f"status must be one of {sorted(STAT)}")
if not isinstance(data.get("evidence"), list):
    errors.append("evidence must be a list of paths")
elif not data["evidence"] and data.get("severity") in {"critical", "high", "medium"}:
    errors.append("evidence is empty; a medium or above finding needs at least one artefact")
if not isinstance(data.get("references"), list):
    errors.append("references must be a list")
for key in ("title", "asset", "summary", "impact", "remediation"):
    if isinstance(data.get(key), str) and len(data[key].strip()) < 4:
        errors.append(f"{key} is too short to be useful")
if errors:
    for err in errors:
        print(f"{path}: {err}", file=sys.stderr)
    sys.exit(1)
print(f"ok {data.get('id')}")
PY
}

cmd="${1:-}"
[ -n "$cmd" ] || { usage; exit 2; }
shift || true

case "$cmd" in
  -h|--help|help) usage; exit 0 ;;

  new)
    TITLE="" ASSET="" CATEGORY="" SEVERITY="" SUMMARY="" IMPACT="" OWNER="" CVSS="" REMEDIATION=""
    REFS=()
    while [ $# -gt 0 ]; do
      case "$1" in
        --title) TITLE="${2:-}"; shift 2 ;;
        --asset) ASSET="${2:-}"; shift 2 ;;
        --category) CATEGORY="${2:-}"; shift 2 ;;
        --severity) SEVERITY="${2:-}"; shift 2 ;;
        --summary) SUMMARY="${2:-}"; shift 2 ;;
        --impact) IMPACT="${2:-}"; shift 2 ;;
        --owner) OWNER="${2:-}"; shift 2 ;;
        --cvss) CVSS="${2:-}"; shift 2 ;;
        --remediation) REMEDIATION="${2:-}"; shift 2 ;;
        --reference) REFS+=("${2:-}"); shift 2 ;;
        *) die "unknown argument: $1" 2 ;;
      esac
    done
    [ -n "$TITLE" ] && [ -n "$ASSET" ] && [ -n "$CATEGORY" ] && [ -n "$SEVERITY" ] \
      || die "--title --asset --category --severity are required" 2
    case "$SEVERITY" in
      critical|high|medium|low|info) : ;;
      *) die "severity must be critical|high|medium|low|info" 2 ;;
    esac
    need_evidence_dir
    ID="$(next_id)"
    DIR="$FIND_DIR/$ID"
    mkdir -p "$DIR/repro" "$DIR/shots"
    printf '# %s\n\nAsset: %s\nCategory: %s\n\n## Reasoning\n\n## Reproduction\n\n## Impact\n' \
      "$TITLE" "$ASSET" "$CATEGORY" >"$DIR/notes.md"
    python3 - "$DIR/finding.json" "$ID" "$TITLE" "$ASSET" "$CATEGORY" "$SEVERITY" \
      "$SUMMARY" "$IMPACT" "$OWNER" "$CVSS" "$REMEDIATION" "$(now_utc)" "${REFS[*]:-}" <<'PY'
import json, sys
(out, fid, title, asset, category, severity, summary, impact, owner, cvss,
 remediation, discovered, refs) = sys.argv[1:14]
data = {
    "id": fid, "title": title, "asset": asset, "category": category,
    "severity": severity, "status": "open",
    "summary": summary or "Draft: three sentences - what, so what, what now.",
    "impact": impact or "Draft: who can do what, what they get, what stops them.",
    "evidence": [], "remediation": remediation or "Draft: specific action plus standard reference.",
    "references": [r for r in refs.split() if r], "discovered": discovered,
    "owner": owner, "duplicates": [],
}
if cvss:
    data["cvss"] = cvss
json.dump(data, open(out, "w", encoding="utf-8"), indent=2, sort_keys=True)
PY
    action finding.new "id=$ID" "severity=$SEVERITY" "asset=$ASSET"
    info "created $DIR"
    info "add evidence to $DIR/repro/, list it in finding.json, then run finding.sh validate"
    printf '%s\n' "$ID"
    ;;

  list)
    STATUS=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --status) STATUS="${2:-}"; shift 2 ;;
        *) die "unknown argument: $1" 2 ;;
      esac
    done
    [ -d "$FIND_DIR" ] || { info "no findings"; exit 0; }
    printf '%-8s %-9s %-10s %-22s %s\n' ID SEVERITY STATUS ASSET TITLE
    for f in "$FIND_DIR"/F-*/finding.json; do
      [ -e "$f" ] || continue
      python3 - "$f" "$STATUS" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
if sys.argv[2] and data.get("status") != sys.argv[2]:
    raise SystemExit
print("%-8s %-9s %-10s %-22s %s" % (data.get("id", "?"), data.get("severity", "?"),
      data.get("status", "?"), str(data.get("asset", "?"))[:22], data.get("title", "")))
PY
    done
    ;;

  show)
    ID="${1:-}"
    [ -n "$ID" ] || { usage; exit 2; }
    F="$FIND_DIR/$ID/finding.json"
    [ -f "$F" ] || die "no such finding: $ID" 1
    python3 -m json.tool "$F"
    ;;

  update)
    ID="${1:-}"
    [ -n "$ID" ] || { usage; exit 2; }
    shift
    F="$FIND_DIR/$ID/finding.json"
    [ -f "$F" ] || die "no such finding: $ID" 1
    ARGS=()
    while [ $# -gt 0 ]; do
      case "$1" in
        --status) ARGS+=("status=${2:-}"); shift 2 ;;
        --severity) ARGS+=("severity=${2:-}"); shift 2 ;;
        --owner) ARGS+=("owner=${2:-}"); shift 2 ;;
        --summary) ARGS+=("summary=${2:-}"); shift 2 ;;
        --impact) ARGS+=("impact=${2:-}"); shift 2 ;;
        --add-evidence) ARGS+=("add_evidence=${2:-}"); shift 2 ;;
        *) die "unknown argument: $1" 2 ;;
      esac
    done
    [ ${#ARGS[@]} -gt 0 ] || die "nothing to update" 2
    python3 - "$F" "${ARGS[@]}" <<'PY'
import json, sys
path = sys.argv[1]
data = json.load(open(path, encoding="utf-8"))
for item in sys.argv[2:]:
    key, _, value = item.partition("=")
    if key == "add_evidence":
        data.setdefault("evidence", []).append(value)
    else:
        data[key] = value
json.dump(data, open(path, "w", encoding="utf-8"), indent=2, sort_keys=True)
PY
    validate_file "$F" >/dev/null || warn "finding $ID does not validate yet"
    action finding.update "id=$ID" "fields=${ARGS[*]}"
    info "updated $ID"
    ;;

  close)
    ID="${1:-}"
    [ -n "$ID" ] || { usage; exit 2; }
    shift
    AS="fixed"
    while [ $# -gt 0 ]; do
      case "$1" in
        --as) AS="${2:-fixed}"; shift 2 ;;
        *) die "unknown argument: $1" 2 ;;
      esac
    done
    case "$AS" in fixed|accepted|false-positive) : ;; *) die "--as must be fixed|accepted|false-positive" 2 ;; esac
    "$0" update "$ID" --status "$AS"
    action finding.close "id=$ID" "as=$AS"
    ;;

  validate)
    [ -d "$FIND_DIR" ] || { info "no findings"; exit 0; }
    FAIL=0
    for f in "$FIND_DIR"/F-*/finding.json; do
      [ -e "$f" ] || continue
      validate_file "$f" || FAIL=$((FAIL + 1))
    done
    action finding.validate "failures=$FAIL"
    [ "$FAIL" -eq 0 ] || die "$FAIL finding(s) failed validation" 1
    info "all findings valid"
    ;;

  *) usage; exit 2 ;;
esac
