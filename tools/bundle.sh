#!/usr/bin/env bash
# Flatten a skill into one self-contained Markdown file.
#
#   tools/bundle.sh defense            -> stdout
#   tools/bundle.sh forge -o out.md    -> file
#   tools/bundle.sh --list             -> available skills
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT=""

usage() {
  cat <<'USAGE'
usage: bundle.sh <defense|forge> [-o FILE]
       bundle.sh --dir PATH [-o FILE]
       bundle.sh --list

Writes SKILL.md, every reference and every script of the chosen skill into a
single Markdown document, each file in its own fenced block with a `path:`
header so a reader can recreate the tree.
USAGE
}

list_skills() {
  local d
  for d in "$ROOT"/skills/*/; do
    [ -f "$d/SKILL.md" ] || continue
    basename "$d"
  done
}

resolve() {
  case "$1" in
    defense) printf '%s\n' "$ROOT/skills/dance-of-dragons-defense" ;;
    forge)   printf '%s\n' "$ROOT/skills/dance-of-dragons-forge" ;;
    dance-of-dragons-defense|dance-of-dragons-forge) printf '%s\n' "$ROOT/skills/$1" ;;
    *) return 1 ;;
  esac
}

[ $# -ge 1 ] || { usage; exit 2; }
case "$1" in
  -h|--help) usage; exit 0 ;;
  --list) list_skills; exit 0 ;;
esac

if [ "$1" = "--dir" ]; then
  DIR="${2:-}"
  [ -f "$DIR/SKILL.md" ] || { printf 'no SKILL.md in %s\n' "$DIR" >&2; exit 2; }
  shift 2
else
  DIR="$(resolve "$1")" || { printf 'unknown skill: %s\n' "$1" >&2; usage >&2; exit 2; }
  shift
fi
while [ $# -gt 0 ]; do
  case "$1" in
    -o) OUT="${2:-}"; shift 2 ;;
    -o*) OUT="${1#-o}"; shift ;;
    *) printf 'unknown argument: %s\n' "$1" >&2; exit 2 ;;
  esac
done

emit() {
  local f="$1" rel lang
  rel="${f#"$DIR"/}"
  case "$f" in
    *.sh) lang=bash ;;
    *.py) lang=python ;;
    *.json) lang=json ;;
    *.yaml|*.yml) lang=yaml ;;
    *.md) lang=markdown ;;
    *.c) lang=c ;;
    *.cpp|*.cc) lang=cpp ;;
    *.rs) lang=rust ;;
    *.go) lang=go ;;
    *.java) lang=java ;;
    *.js) lang=javascript ;;
    *.toml) lang=toml ;;
    *) lang=text ;;
  esac
  printf '\n<!-- path: %s -->\n```%s\n' "$rel" "$lang"
  cat "$f"
  printf '\n```\n'
}

build() {
  local name
  # prefer the skill's own frontmatter name; the directory may be a temp path
  name="$(sed -n 's/^name:[[:space:]]*//p' "$DIR/SKILL.md" 2>/dev/null | head -n1)"
  [ -n "$name" ] || name="$(basename "$DIR")"
  printf '# %s (bundled)\n\n' "$name"
  printf 'This is a single-file bundle of the `%s` skill. To use it, write each fenced\n' "$name"
  printf 'block whose preceding comment reads `<!-- path: X -->` to the path `X`,\n'
  printf 'relative to a directory you create for the skill, then `chmod +x` the\n'
  printf 'scripts. `SKILL.md` is the router: read it first.\n'
  emit "$DIR/SKILL.md"
  local f
  # Only real text files: no __pycache__, no .pyc, no dotfiles, no binaries.
  # A single .pyc in the bundle turns the whole document into invalid UTF-8.
  for f in $(find "$DIR/references" -type f -name '*.md' 2>/dev/null | sort); do emit "$f"; done
  for f in $(find "$DIR/scripts" -type f \
               ! -path '*/__pycache__/*' ! -name '*.pyc' ! -name '.*' 2>/dev/null | sort); do
    emit "$f"
  done
  for f in $(find "$DIR/assets" -type f \
               ! -path '*/__pycache__/*' ! -name '*.pyc' ! -name '.*' 2>/dev/null | sort); do
    emit "$f"
  done
}

if [ -n "$OUT" ]; then
  build >"$OUT" || exit 1
  printf 'wrote %s (%s bytes)\n' "$OUT" "$(wc -c <"$OUT" | tr -d ' ')" >&2
else
  build
fi
