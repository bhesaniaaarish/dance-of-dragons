#!/usr/bin/env bash
# Measure execution rate and outcome variance for a fuzz harness.
#
#   bench.sh [--runs N] [--json] -- ./fuzzer corpus -runs=100000
#
# Runs the command N times, times each run, extracts exec/s when the output
# reports it, and reports the variance. A variance above 1% means the harness is
# not deterministic: fix it before starting a campaign.
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() {
  cat <<'USAGE'
usage: bench.sh [--runs N] [--json] [--max-variance PCT] -- COMMAND [ARGS...]

Runs COMMAND N times (default 3), reports median and p95 wall time, exec/s when
the command prints it, and the variance of both. Exits 1 when variance exceeds
--max-variance (default 5) or when the outcome set differs between runs.
USAGE
}

RUNS=3
JSON=0
MAXVAR=1
CMD=()
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --runs) RUNS="${2:-3}"; shift 2 ;;
    --runs=*) RUNS="${1#*=}"; shift ;;
    --json) JSON=1; shift ;;
    --max-variance) MAXVAR="${2:-5}"; shift 2 ;;
    --) shift; CMD=("$@"); break ;;
    *) die "unknown argument: $1" 2 ;;
  esac
done
[ ${#CMD[@]} -gt 0 ] || { usage; exit 2; }
[ "$RUNS" -ge 1 ] || die "--runs must be at least 1" 2

TMP="$(mktemp -d "${TMPDIR:-/tmp}/forge-bench.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

i=0
while [ "$i" -lt "$RUNS" ]; do
  START="$(date +%s%N)"
  "${CMD[@]}" >"$TMP/out.$i" 2>"$TMP/err.$i"
  RC=$?
  END="$(date +%s%N)"
  printf '%s\n' "$(( (END - START) / 1000000 ))" >"$TMP/ms.$i"
  printf '%s\n' "$RC" >"$TMP/rc.$i"
  i=$((i + 1))
done

python3 - "$TMP" "$RUNS" "$MAXVAR" "$JSON" "${CMD[*]}" <<'PY'
import json, os, re, statistics, sys

tmp, runs, maxvar, as_json, command = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), sys.argv[4] == "1", sys.argv[5]
ms = [int(open(os.path.join(tmp, f"ms.{i}")).read().strip()) for i in range(runs)]
rcs = [int(open(os.path.join(tmp, f"rc.{i}")).read().strip()) for i in range(runs)]
rates = []
for i in range(runs):
    text = open(os.path.join(tmp, f"out.{i}"), encoding="utf-8", errors="replace").read()
    text += open(os.path.join(tmp, f"err.{i}"), encoding="utf-8", errors="replace").read()
    match = re.search(r"stat::number_of_executed_units:\s*(\d+)", text) or \
            re.search(r"exec/s:\s*(\d+)", text) or re.search(r"(\d+)\s+exec/s", text)
    if match:
        rates.append(int(match.group(1)))
    else:
        rates.append(None)

ms_sorted = sorted(ms)
median = statistics.median(ms)
p95 = ms_sorted[min(len(ms_sorted) - 1, int(round(0.95 * (len(ms_sorted) - 1))))]
spread = (max(ms) - min(ms)) / median * 100 if median else 0.0
rate_values = [r for r in rates if r]
rate_spread = ((max(rate_values) - min(rate_values)) / statistics.median(rate_values) * 100
               if len(rate_values) > 1 else 0.0)
outcomes = set(rcs)
report = {
    "command": command,
    "runs": runs,
    "median_ms": round(median, 1),
    "p95_ms": p95,
    "min_ms": min(ms),
    "max_ms": max(ms),
    "wall_variance_pct": round(spread, 2),
    "exec_per_second": [r for r in rates if r] or None,
    "rate_variance_pct": round(rate_spread, 2),
    "return_codes": sorted(outcomes),
    "verdict": "stable",
}
if len(outcomes) > 1:
    report["verdict"] = "unstable-outcome"
elif spread > maxvar or rate_spread > maxvar:
    report["verdict"] = "unstable-timing"

if as_json:
    print(json.dumps(report, indent=2))
else:
    print(f"command      : {command}")
    print(f"runs         : {runs}")
    print(f"wall time    : median {median:.0f} ms, p95 {p95} ms, range {min(ms)}-{max(ms)} ms")
    print(f"wall variance: {spread:.1f}% (limit {maxvar:.1f}%)")
    if report["exec_per_second"]:
        print(f"exec/s       : {report['exec_per_second']} (variance {rate_spread:.1f}%)")
    else:
        print("exec/s       : not reported by the command (add -print_final_stats=1)")
    print(f"return codes : {sorted(outcomes)}")
    print(f"verdict      : {report['verdict']}")

sys.exit(0 if report["verdict"] == "stable" else 1)
PY
