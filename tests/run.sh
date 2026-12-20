#!/usr/bin/env bash
# Test runner for the dance-of-dragons repository.
#
#   tests/run.sh structure   structural and doc-drift checks
#   tests/run.sh shell       bash -n plus shellcheck when available
#   tests/run.sh python      py_compile plus ruff when available
#   tests/run.sh unit        unittest discovery
#   tests/run.sh docs        markdown links and frontmatter
#   tests/run.sh all         everything, in order
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

FAIL=0
note() { printf '\n== %s ==\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*"; FAIL=$((FAIL + 1)); }

run_structure() {
  note "structure"
  python3 tests/structure.py || fail "structure"
}

run_shell() {
  note "shell syntax"
  local f
  while IFS= read -r f; do
    bash -n "$f" || fail "syntax: $f"
  done < <(find . -name '*.sh' -not -path './.git/*')
  note "shellcheck"
  if command -v shellcheck >/dev/null 2>&1; then
    # shellcheck disable=SC2046
    shellcheck --severity=warning --format=gcc $(find . -name '*.sh' -not -path './.git/*') \
      || fail "shellcheck"
  else
    echo "shellcheck not installed; skipped"
  fi
}

run_python() {
  note "python compile"
  local f
  while IFS= read -r f; do
    python3 -m py_compile "$f" || fail "compile: $f"
  done < <(find . -name '*.py' -not -path './.git/*')
  note "ruff"
  if command -v ruff >/dev/null 2>&1; then
    ruff check . || fail "ruff"
  else
    echo "ruff not installed; skipped"
  fi
}

run_unit() {
  note "unit tests"
  python3 -m unittest discover -s tests -p 'test_*.py' -v 2>&1 | tail -n 25
  python3 -m unittest discover -s tests -p 'test_*.py' >/dev/null 2>&1 || fail "unit tests"
}

run_docs() {
  note "docs"
  python3 tests/structure.py --docs || fail "docs"
}

target="${1:-all}"
case "$target" in
  structure) run_structure ;;
  shell) run_shell ;;
  python) run_python ;;
  unit) run_unit ;;
  docs) run_docs ;;
  all)
    run_structure
    run_shell
    run_python
    run_unit
    run_docs
    ;;
  *) printf 'usage: tests/run.sh [structure|shell|python|unit|docs|all]\n'; exit 2 ;;
esac

printf '\n'
if [ "$FAIL" -gt 0 ]; then
  printf '%d check group(s) failed\n' "$FAIL"
  exit 1
fi
printf 'all checks passed\n'
