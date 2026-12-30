#!/usr/bin/env bash
# Scaffold a fuzz harness project.
#
#   forge-init.sh LANG NAME TARGET [--out DIR] [--force]
#
# LANG: c | cpp | rust | go | python | java | js
# NAME: harness name, e.g. parse_thing
# TARGET: the function or module under test, e.g. ./src/parse.c or parse_document
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() {
  cat <<'USAGE'
usage: forge-init.sh LANG NAME TARGET [--out DIR] [--force]

Creates:
  DIR/NAME_fuzz.<ext>     harness from assets/forge/templates/
  DIR/NAME.dict           dictionary (seeded when TARGET is a file)
  DIR/ANALYSIS.md         target analysis skeleton to fill in
  DIR/README.md           build and run commands
  DIR/Dockerfile.fuzz     pinned fuzzing container
  DIR/env.sh              sanitizer environment
  DIR/corpus/             seed corpus
  DIR/regression/         one input per fixed bug
  .github/workflows/fuzz.yml  smoke + nightly jobs

LANG: c | cpp | rust | go | python | java | js
USAGE
}

LANG_ARG="${1:-}"
NAME="${2:-}"
TARGET="${3:-}"
[ -n "$LANG_ARG" ] && [ -n "$NAME" ] && [ -n "$TARGET" ] || { usage; exit 2; }
shift 3

OUT="${OUT_DIR:-$PWD/fuzz}"
FORCE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT="${2:-}"; shift 2 ;;
    --force) FORCE=1; shift ;;
    *) die "unknown argument: $1" 2 ;;
  esac
done

case "$LANG_ARG" in
  c) EXT="c"; TEMPLATE="libfuzzer-c.c"; BUILD="clang -g -O1 -fsanitize=fuzzer,address,undefined -I. ${NAME}_fuzz.c $TARGET -o $NAME" ;;
  cpp) EXT="cpp"; TEMPLATE="libfuzzer-cpp.cpp"; BUILD="clang++ -g -O1 -fsanitize=fuzzer,address,undefined -I. ${NAME}_fuzz.cpp $TARGET -o $NAME" ;;
  rust) EXT="rs"; TEMPLATE="rust-cargo-fuzz.rs"; BUILD="cargo +nightly fuzz run $NAME" ;;
  go) EXT="go"; TEMPLATE="go-fuzz_test.go"; BUILD="go test -fuzz=Fuzz$NAME -fuzztime=10m" ;;
  python) EXT="py"; TEMPLATE="python-atheris.py"; BUILD="python3 -m atheris ${NAME}_fuzz.py" ;;
  java) EXT="java"; TEMPLATE="java-jazzer.java"; BUILD="jazzer --cp=target/classes --target_class=${NAME}_fuzz" ;;
  js) EXT="js"; TEMPLATE="js-jazzer.js"; BUILD="npx jazzer ${NAME}_fuzz.js" ;;
  *) die "unknown language: $LANG_ARG (c|cpp|rust|go|python|java|js)" 2 ;;
esac

SRC="$SKILL_DIR/assets/forge/templates/$TEMPLATE"
[ -f "$SRC" ] || die "template missing: $SRC"

if [ -d "$OUT" ] && [ "$FORCE" != "1" ]; then
  die "$OUT exists (use --force to write into it anyway)" 1
fi
mkdir -p "$OUT/corpus" "$OUT/regression" "$(dirname "$OUT")/.github/workflows"

python3 - "$SRC" "$OUT/${NAME}_fuzz.$EXT" "$NAME" "$TARGET" <<'PY'
import sys
src, out, name, target = sys.argv[1:5]
text = open(src, encoding="utf-8").read()
text = text.replace("{{NAME}}", name).replace("{{TARGET}}", target)
with open(out, "w", encoding="utf-8") as fh:
    fh.write(text)
PY
info "harness: $OUT/${NAME}_fuzz.$EXT"

if [ -f "$TARGET" ]; then
  python3 "$SCRIPTS_DIR/dict-build.py" "$TARGET" -o "$OUT/${NAME}.dict" --from-source 2>/dev/null \
    || printf '"%s"\n' "$NAME" >"$OUT/${NAME}.dict"
else
  printf '"%s"\n' "$NAME" >"$OUT/${NAME}.dict"
fi
info "dictionary: $OUT/${NAME}.dict"

cp "$SKILL_DIR/assets/forge/templates/Dockerfile.fuzz" "$OUT/Dockerfile.fuzz" 2>/dev/null || true
cp "$SKILL_DIR/assets/forge/templates/ci-fuzz.yml" "$(dirname "$OUT")/.github/workflows/fuzz.yml" 2>/dev/null || true
cp "$SKILL_DIR/assets/forge/templates/env.sh" "$OUT/env.sh" 2>/dev/null || true
chmod +x "$OUT/env.sh" 2>/dev/null || true

{
  printf '## Entry point\n\n%s\n\n' "$TARGET"
  printf '## Input model\n\n<!-- magic, version, flags, length fields, trailer -->\n\n'
  printf '## Reached\n\n<!-- functions on the path from the entry point -->\n\n'
  printf '## Not reached\n\n<!-- and why: needs a display, needs a socket, non-default flag -->\n\n'
  printf '## Seeds\n\n<!-- where the initial corpus came from -->\n'
} >"$OUT/ANALYSIS.md"

{
  printf '# %s fuzz harness\n\n' "$NAME"
  printf 'Build:\n\n```bash\n%s\n```\n\n' "$BUILD"
  printf 'Run:\n\n```bash\nsource env.sh\n./%s corpus/ -max_len=65536 -timeout=10 -dict=%s.dict -artifact_prefix=crashes/\n```\n\n' "$NAME" "$NAME"
  printf 'Lint the harness:\n\n```bash\n%s/harness-lint.py %s_fuzz.%s\n```\n' "$SCRIPTS_DIR" "$NAME" "$EXT"
  printf '\nRead references/forge-02-harness-patterns.md before changing the entry point.\n'
} >"$OUT/README.md"

printf 'seed placeholder: delete me\n' >"$OUT/corpus/.gitkeep"
printf 'one input per fixed bug\n' >"$OUT/regression/.gitkeep"

info "scaffold ready in $OUT"
info "next: fill ANALYSIS.md, add real seeds, then run harness-lint.py"
