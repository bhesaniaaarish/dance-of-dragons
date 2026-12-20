#!/usr/bin/env bash
# Detection coverage matrix: one row per test, with the gap owner named.
#
#   coverage.sh record TECHNIQUE HOST EXECUTED DETECTED [MTTD_SECONDS] [RULE] [OWNER]
#   coverage.sh summary
#   coverage.sh gaps
#
# The matrix is the denominator of every detection claim in the report. A test
# that was never run is a documented gap, not a zero.
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

CSV="${COVERAGE_CSV:-${EVIDENCE_DIR}/coverage.csv}"
HEADER="technique,host,executed,detected,time_to_detect,rule,gap_owner"

usage() {
  cat <<'USAGE'
usage: coverage.sh record TECHNIQUE HOST EXECUTED DETECTED [MTTD_SECONDS] [RULE] [OWNER]
       coverage.sh summary
       coverage.sh gaps

record   append one test row (executed/detected: yes|no)
summary  tests, detection rate, median MTTD, gaps by owner
gaps     print the undetected rows, one per line, with the owner to chase

Matrix file: $COVERAGE_CSV, default $EVIDENCE_DIR/coverage.csv
USAGE
}

need_csv() {
  mkdir -p "$(dirname "$CSV")" || die "cannot create $(dirname "$CSV")"
  if [ ! -f "$CSV" ]; then
    printf '%s\n' "$HEADER" >"$CSV"
  fi
}

yesno() {
  case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in
    yes|y|1|true|detected) printf 'yes\n' ;;
    no|n|0|false|missed|'') printf 'no\n' ;;
    *) die "expected yes or no, got: $1" 2 ;;
  esac
}

clean() { printf '%s' "$1" | tr -d '\r' | sed -e 's/,/;/g'; }

cmd="${1:-}"
[ -n "$cmd" ] || { usage; exit 2; }
shift || true

case "$cmd" in
  -h|--help|help) usage; exit 0 ;;

  record)
    TECH="${1:-}"
    HOST="${2:-}"
    EXEC="${3:-yes}"
    DET="${4:-no}"
    MTTD="${5:-}"
    RULE="${6:-}"
    OWNER="${7:-}"
    [ -n "$TECH" ] && [ -n "$HOST" ] || { usage; exit 2; }
    EXEC="$(yesno "$EXEC")"
    DET="$(yesno "$DET")"
    if [ "$EXEC" != "yes" ]; then
      DET="no"
      MTTD=""
    fi
    case "$MTTD" in
      ''|*[!0-9]*) MTTD="" ;;
    esac
    need_csv
    printf '%s,%s,%s,%s,%s,%s,%s\n' \
      "$(clean "$TECH")" "$(clean "$HOST")" "$EXEC" "$DET" \
      "$MTTD" "$(clean "$RULE")" "$(clean "$OWNER")" >>"$CSV"
    action coverage.record "technique=$TECH" "host=$HOST" \
      "executed=$EXEC" "detected=$DET" "mttd=$MTTD" "owner=$OWNER"
    info "recorded $TECH on $HOST (executed=$EXEC detected=$DET)"
    ;;

  summary)
    [ -f "$CSV" ] || die "no coverage matrix yet; record a test first" 1
    awk -F, 'NR > 1 {
        rows++
        if ($3 == "yes") ran++
        if ($4 == "yes") hit++
        if ($5 ~ /^[0-9]+$/) { n++; t[n] = $5 }
      }
      END {
        if (rows == 0) { print "matrix is empty"; exit 1 }
        printf "tests recorded  : %d\n", rows
        printf "tests executed  : %d\n", ran + 0
        printf "detected        : %d\n", hit + 0
        if (ran > 0) printf "detection rate  : %.0f%% (%d of %d)\n", (hit / ran) * 100, hit, ran
        else printf "detection rate  : n/a (nothing executed)\n"
        if (n > 0) {
          for (i = 2; i <= n; i++) {
            key = t[i]
            for (j = i - 1; j >= 1 && t[j] > key; j--) t[j + 1] = t[j]
            t[j + 1] = key
          }
          med = (n % 2) ? t[(n + 1) / 2] : (t[n / 2] + t[n / 2 + 1]) / 2
          printf "median MTTD     : %d s\n", med
        } else printf "median MTTD     : n/a (no timed detections)\n"
        printf "not tested      : %d\n", rows - ran
      }' "$CSV"
    ;;

  gaps)
    [ -f "$CSV" ] || die "no coverage matrix yet; record a test first" 1
    awk -F, 'NR > 1 && ($3 != "yes" || $4 != "yes") {
        owner = ($7 == "" ? "unassigned" : $7)
        printf "%-12s %-24s %-10s owner=%s\n", $1, $2, ($3 != "yes" ? "not-run" : "missed"), owner
      }' "$CSV"
    ;;

  *) usage; exit 2 ;;
esac
