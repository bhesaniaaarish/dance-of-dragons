#!/usr/bin/env bash
# Report what the host can fuzz with. Exit 0 when the C baseline works.
#
#   doctor.sh [--quiet] [--json]
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

QUIET=0
JSON=0
for arg in "$@"; do
  case "$arg" in
    --quiet) QUIET=1 ;;
    --json) JSON=1 ;;
    -h|--help) printf 'usage: doctor.sh [--quiet] [--json]\n'; exit 0 ;;
  esac
done

MISSING=0
LINES=()
say() { LINES+=("$*"); [ "$QUIET" = "1" ] || printf '%s\n' "$*"; }

say "dance-of-dragons-forge doctor"
say "skill dir: $SKILL_DIR"
say ""

say "compilers"
for cmd in clang gcc cc; do
  if have "$cmd"; then
    VER="$("$cmd" --version 2>/dev/null | head -n1)"
    say "  ok    $cmd ($VER)"
  else
    say "  --    $cmd not installed"
  fi
done
if ! have clang && ! have gcc && ! have cc; then
  say "  FAIL  no C compiler: the C harnesses cannot be built"
  MISSING=$((MISSING + 1))
fi
say ""

say "sanitizer smoke test"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/forge-doctor.XXXXXX")"
cat >"$TMP/t.c" <<'C'
#include <stdlib.h>
int main(void) { char *p = malloc(4); p[0] = 0; free(p); return p[0]; }
C
if have clang; then
  if clang -g -O1 -fsanitize=address,undefined -o "$TMP/t" "$TMP/t.c" >/dev/null 2>&1; then
    if "$TMP/t" >/dev/null 2>&1; then
      say "  warn  ASan build ran without a report (unexpected)"
    else
      say "  ok    clang + ASan + UBSan build and report"
    fi
  else
    say "  FAIL  clang cannot build with -fsanitize=address,undefined"
    MISSING=$((MISSING + 1))
  fi
elif have gcc; then
  if gcc -g -O1 -fsanitize=address -o "$TMP/t" "$TMP/t.c" >/dev/null 2>&1; then
    say "  ok    gcc + ASan build (no libFuzzer: use AFL++ for C)"
  else
    say "  FAIL  gcc cannot build with -fsanitize=address"
    MISSING=$((MISSING + 1))
  fi
fi
rm -rf "$TMP"
say ""

say "fuzzers and runtimes"
have afl-fuzz && say "  ok    afl-fuzz ($(afl-fuzz -h 2>&1 | head -n1))" || say "  --    afl-fuzz not installed"
have cargo && say "  ok    cargo ($(cargo --version 2>/dev/null))" || say "  --    cargo not installed (Rust)"
have cargo-fuzz && say "  ok    cargo-fuzz" || say "  --    cargo-fuzz not installed (cargo install cargo-fuzz)"
have go && say "  ok    go ($(go version 2>/dev/null))" || say "  --    go not installed"
have javac && say "  ok    javac" || say "  --    javac not installed (JVM harnesses)"
have node && say "  ok    node ($(node --version 2>/dev/null))" || say "  --    node not installed (JS harnesses)"
say ""

say "helpers"
have python3 && say "  ok    python3 ($(python3 -c 'import sys;print("%d.%d"%sys.version_info[:2])'))" \
  || { say "  FAIL  python3 missing: the scripts need it"; MISSING=$((MISSING + 1)); }
have llvm-profdata && say "  ok    llvm-profdata (coverage)" || say "  --    llvm-profdata not installed"
have llvm-cov && say "  ok    llvm-cov (coverage)" || say "  --    llvm-cov not installed"
have gcovr && say "  ok    gcovr (coverage)" || say "  --    gcovr not installed"
have gdb && say "  ok    gdb (reproducing crashes)" || say "  --    gdb not installed"
have docker && say "  ok    docker (pinned replay)" || say "  --    docker not installed"
say ""

DISK="$(df -Pk "${TMPDIR:-/tmp}" 2>/dev/null | awk 'NR==2 {print int($4/1024)}')"
if [ -n "${DISK:-}" ]; then
  if [ "$DISK" -lt 2048 ]; then
    say "  warn  ${DISK} MB free; corpora and crash artefacts need more"
  else
    say "  ok    ${DISK} MB free"
  fi
fi

if [ "$JSON" = "1" ]; then
  printf '{"missing": %s}\n' "$MISSING"
fi
if [ "$MISSING" -gt 0 ]; then
  say ""
  say "$MISSING blocking item(s) missing"
  exit 1
fi
say ""
say "baseline ready"
exit 0
