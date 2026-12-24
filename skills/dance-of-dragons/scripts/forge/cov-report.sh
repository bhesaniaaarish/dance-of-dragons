#!/usr/bin/env bash
# Coverage summary and gate from an lcov export.
#
#   cov-report.sh --lcov cov.info [--sources src/] [--threshold 70] [--json]
#
# Produce cov.info with:
#   llvm-profdata merge -sparse *.profraw -o cov.profdata
#   llvm-cov export ./fuzzer -instr-profile=cov.profdata -format=lcov > cov.info
# or:
#   gcovr --lcov coverage.lcov
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() {
  cat <<'USAGE'
usage: cov-report.sh --lcov FILE [--sources DIR] [--threshold PCT] [--json]

Prints per-file line coverage and the total, then exits 1 when the total is below
the threshold. --sources filters to files under a path prefix.
USAGE
}

LCOV=""
SOURCES=""
THRESHOLD=""
JSON=0
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --lcov) LCOV="${2:-}"; shift 2 ;;
    --sources) SOURCES="${2:-}"; shift 2 ;;
    --threshold) THRESHOLD="${2:-}"; shift 2 ;;
    --json) JSON=1; shift ;;
    *) die "unknown argument: $1" 2 ;;
  esac
done
[ -n "$LCOV" ] || { usage; exit 2; }
[ -f "$LCOV" ] || die "no such lcov file: $LCOV" 2

python3 - "$LCOV" "$SOURCES" "$THRESHOLD" "$JSON" <<'PY'
import json, os, sys

lcov, sources, threshold, as_json = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4] == "1"
files = {}
current = None
for line in open(lcov, encoding="utf-8", errors="replace"):
    line = line.strip()
    if line.startswith("SF:"):
        current = line[3:]
        files.setdefault(current, {"hit": 0, "total": 0})
    elif line.startswith("DA:") and current:
        parts = line[3:].split(",")
        if len(parts) >= 2:
            files[current]["total"] += 1
            if int(parts[1]) > 0:
                files[current]["hit"] += 1
    elif line == "end_of_record":
        current = None

rows = []
for path, counts in sorted(files.items()):
    if sources and not path.startswith(sources) and f"/{sources.strip('/')}/" not in path:
        continue
    pct = 100.0 * counts["hit"] / counts["total"] if counts["total"] else 0.0
    rows.append({"file": path, "hit": counts["hit"], "total": counts["total"],
                 "percent": round(pct, 1)})

hit = sum(r["hit"] for r in rows)
total = sum(r["total"] for r in rows)
overall = round(100.0 * hit / total, 1) if total else 0.0
result = {"files": rows, "hit": hit, "total": total, "percent": overall,
          "threshold": float(threshold) if threshold else None}

if as_json:
    print(json.dumps(result, indent=2))
else:
    print(f"{'FILE':<48} {'COVERED':>10} {'TOTAL':>8} {'PCT':>7}")
    for row in rows:
        name = row["file"] if len(row["file"]) <= 48 else "..." + row["file"][-45:]
        print(f"{name:<48} {row['hit']:>10} {row['total']:>8} {row['percent']:>6.1f}%")
    print(f"\noverall: {overall:.1f}% ({hit}/{total} lines)")
    if threshold:
        verdict = "pass" if overall >= float(threshold) else "FAIL"
        print(f"gate: {threshold}% -> {verdict}")

if threshold and overall < float(threshold):
    sys.exit(1)
PY
