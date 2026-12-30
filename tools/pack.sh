#!/usr/bin/env bash
# Build the upload packages and verify them.
#
#   tools/pack.sh            build dist/
#   tools/pack.sh --check    build, then extract every package and test it
#   tools/pack.sh --list     show what would be built
#
# Packages produced:
#   dist/dance-of-dragons-defense.zip   SKILL.md at the archive root (agent upload)
#   dist/dance-of-dragons-forge.zip     SKILL.md at the archive root (agent upload)
#   dist/dance-of-dragons-<ver>.zip     the whole repository (git clone replacement)
#   dist/dance-of-dragons-<skill>.md    single-file bundle (paste into any prompt)
#   dist/SHA256SUMS                     checksums for every artefact
#
# The skill zips put SKILL.md, references/, scripts/ and assets/ at the root of
# the archive, with no wrapping folder, because that is what a skill uploader
# looks for. Unzipping one into a directory gives you a working skill.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="$ROOT/dist"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/pyproject.toml" | head -n1)"
[ -n "$VERSION" ] || VERSION="0.0.0"

SKILLS=()
for d in "$ROOT"/skills/*/; do
  [ -f "$d/SKILL.md" ] || continue
  SKILLS+=("$(basename "$d")")
done

usage() {
  cat <<'USAGE'
usage: pack.sh [--check] [--list] [--clean]

  (no flag)  build every artefact into dist/
  --check    build, then unzip each skill package, run its selftest and its lint
  --list     print the artefacts that would be built
  --clean    remove dist/ and exit
USAGE
}

case "${1:-}" in
  -h|--help) usage; exit 0 ;;
  --clean) rm -rf "$DIST"; echo "removed $DIST"; exit 0 ;;
  --list)
    for name in "${SKILLS[@]}"; do printf 'dist/%s.zip\n' "$name"; done
    printf 'dist/dance-of-dragons-lite.zip\n'
    printf 'dist/dance-of-dragons-lite.md\n'
    printf 'dist/dance-of-dragons-%s.zip\n' "$VERSION"
    for name in "${SKILLS[@]}"; do printf 'dist/%s.md\n' "$name"; done
    printf 'dist/SHA256SUMS\n'
    exit 0
    ;;
esac

command -v zip >/dev/null 2>&1 || { echo "zip is required" >&2; exit 1; }

rm -rf "$DIST"
mkdir -p "$DIST"

# 1. one zip per skill, SKILL.md at the archive root
for name in "${SKILLS[@]}"; do
  ( cd "$ROOT/skills/$name" && zip -qr "$DIST/$name.zip" . \
      -x '*/__pycache__/*' -x '*.pyc' -x '.DS_Store' )
  count="$(unzip -l "$DIST/$name.zip" | tail -n1 | awk '{print $2}')"
  root_has="$(unzip -Z1 "$DIST/$name.zip" | grep -cx 'SKILL.md')"
  if [ "$root_has" != "1" ]; then
    echo "FAIL: $name.zip has no SKILL.md at the archive root" >&2
    exit 1
  fi
  printf '%-42s %4s files, SKILL.md at root\n' "dist/$name.zip" "$count"
done

# 1b. one combined skill: a single SKILL.md at the root, both halves inside
SINGLE="$DIST/dance-of-dragons-lite.zip"
STAGE="$(mktemp -d "${TMPDIR:-/tmp}/dod-single.XXXXXX")"
mkdir -p "$STAGE/references" "$STAGE/scripts" "$STAGE/assets"
cp "$ROOT/tools/single-skill/SKILL.md" "$STAGE/SKILL.md"
for name in "${SKILLS[@]}"; do
  [ "$name" = "dance-of-dragons" ] && continue   # the full package is its own zip
  half="${name#dance-of-dragons-}"          # defense | forge
  # references: flat, namespaced by prefix so two 00-doctrine.md cannot collide
  for ref in "$ROOT/skills/$name/references"/*.md; do
    [ -e "$ref" ] || continue
    cp "$ref" "$STAGE/references/$half-$(basename "$ref")"
  done
  # scripts and assets: one directory per half, so same-named files coexist
  mkdir -p "$STAGE/scripts/$half" "$STAGE/assets/$half"
  cp -R "$ROOT/skills/$name/scripts/." "$STAGE/scripts/$half/"
  cp -R "$ROOT/skills/$name/assets/." "$STAGE/assets/$half/"
  # each half resolves its assets inside its own namespace
  find "$STAGE/scripts/$half" -type f \( -name '*.sh' -o -name '*.py' \) -print0 \
    | xargs -0 sed -i "s|\$SKILL_DIR/assets/|\$SKILL_DIR/assets/$half/|g"
done
find "$STAGE" \( -name '__pycache__' -o -name '*.pyc' \) -prune -exec rm -rf {} + 2>/dev/null
find "$STAGE" -name '*.sh' -exec chmod +x {} +
"$ROOT/tools/bundle.sh" --dir "$STAGE" -o "$DIST/dance-of-dragons-lite.md" 2>/dev/null
( cd "$STAGE" && zip -qr "$SINGLE" . )
rm -rf "$STAGE"
printf '%-42s %4s files, SKILL.md at root (combined)\n' "dist/dance-of-dragons-lite.zip" \
  "$(unzip -l "$SINGLE" | tail -n1 | awk '{print $2}')"
printf '%-42s %4s lines\n' "dist/dance-of-dragons-lite.md" \
  "$(wc -l <"$DIST/dance-of-dragons-lite.md" | tr -d ' ')"
if [ "$(unzip -Z1 "$SINGLE" | grep -cx 'SKILL.md')" != "1" ]; then
  echo "FAIL: the combined zip has no SKILL.md at the archive root" >&2
  exit 1
fi

# 2. the whole repository
( cd "$ROOT" && zip -qr "$DIST/dance-of-dragons-$VERSION.zip" . \
    -x '.git/*' -x 'dist/*' -x '*/__pycache__/*' -x '*.pyc' -x '.DS_Store' )
printf '%-42s %4s files, repository root\n' "dist/dance-of-dragons-$VERSION.zip" \
  "$(unzip -l "$DIST/dance-of-dragons-$VERSION.zip" | tail -n1 | awk '{print $2}')"

# 3. single-file bundles
for name in "${SKILLS[@]}"; do
  "$ROOT/tools/bundle.sh" "$name" -o "$DIST/$name.md" 2>/dev/null
  printf '%-42s %4s lines\n' "dist/$name.md" "$(wc -l <"$DIST/$name.md" | tr -d ' ')"
done

# 3b. the markdown artefacts must be text: one stray .pyc makes them unusable
for md in "$DIST"/*.md; do
  python3 - "$md" <<'PY' || exit 1
import sys
data = open(sys.argv[1], "rb").read()
if b"\x00" in data:
    print(f"FAIL: {sys.argv[1]}: contains NUL bytes (a binary file leaked in)", file=sys.stderr)
    sys.exit(1)
try:
    data.decode("utf-8")
except UnicodeDecodeError as exc:
    print(f"FAIL: {sys.argv[1]}: not valid UTF-8: {exc}", file=sys.stderr)
    sys.exit(1)
PY
done
printf '%-42s %s\n' "text check" "all markdown artefacts are valid UTF-8"

# 3c. every packaged SKILL.md must have frontmatter a YAML parser accepts
check_frontmatter() {
  python3 - "$1" <<'PYEOF'
import sys
path = sys.argv[1]
text = open(path, encoding="utf-8").read()
if not text.startswith("---"):
    print(f"FAIL: {path}: does not start with frontmatter", file=sys.stderr)
    sys.exit(1)
block = text.split("---", 2)[1]
try:
    import yaml
except ImportError:
    yaml = None
if yaml is not None:
    try:
        data = yaml.safe_load(block)
    except Exception as exc:
        print(f"FAIL: {path}: frontmatter is not valid YAML: {str(exc).splitlines()[0]}",
              file=sys.stderr)
        sys.exit(1)
else:
    data = {}
    for line in block.splitlines():
        if not line.strip() or line.startswith((" ", "\t")):
            continue
        key, _, value = line.partition(":")
        value = value.strip()
        if ": " in value and not value.startswith(("'", '"')):
            print(f"FAIL: {path}: unquoted '{key.strip()}' contains ': '", file=sys.stderr)
            sys.exit(1)
        data[key.strip()] = value
if not isinstance(data, dict):
    print(f"FAIL: {path}: frontmatter is not a mapping", file=sys.stderr)
    sys.exit(1)
for key in ("name", "description", "license", "version"):
    if not data.get(key):
        print(f"FAIL: {path}: frontmatter missing '{key}'", file=sys.stderr)
        sys.exit(1)
PYEOF
}

for archive in "$DIST"/dance-of-dragons.zip "$DIST"/dance-of-dragons-defense.zip \
               "$DIST"/dance-of-dragons-forge.zip; do
  [ -f "$archive" ] || continue
  unzip -p "$archive" SKILL.md >"$DIST/.frontmatter.md" 2>/dev/null
  if [ ! -s "$DIST/.frontmatter.md" ]; then
    echo "FAIL: $(basename "$archive"): no readable SKILL.md at the root" >&2
    exit 1
  fi
  check_frontmatter "$DIST/.frontmatter.md" || exit 1
  printf '%-42s frontmatter valid\n' "$(basename "$archive")"
done
rm -f "$DIST/.frontmatter.md"

# 4. checksums
( cd "$DIST" && sha256sum ./*.zip ./*.md >SHA256SUMS )
printf '%-42s %4s entries\n' "dist/SHA256SUMS" "$(wc -l <"$DIST/SHA256SUMS" | tr -d ' ')"

[ "${1:-}" = "--check" ] || exit 0

# 5. verify: extract, then run each skill's own selftest from the extracted root
echo
echo "== verifying packages =="
WORK="$(mktemp -d "${TMPDIR:-/tmp}/dod-pack.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
FAIL=0
for name in "${SKILLS[@]}"; do
  out="$WORK/$name"
  mkdir -p "$out"
  unzip -q "$DIST/$name.zip" -d "$out"
  if [ ! -f "$out/SKILL.md" ]; then
    echo "FAIL: $name: SKILL.md missing after extraction"; FAIL=$((FAIL + 1)); continue
  fi
  if [ ! -x "$out/scripts/selftest.sh" ]; then
    echo "FAIL: $name: scripts/selftest.sh missing or not executable"; FAIL=$((FAIL + 1)); continue
  fi
  if "$out/scripts/selftest.sh" >"$WORK/$name.log" 2>&1; then
    printf '  ok    %s: extracted, selftest %s\n' "$name" \
      "$(grep -E '^[0-9]+ passed' "$WORK/$name.log" | tail -n1)"
  else
    echo "FAIL: $name: selftest failed after extraction"
    tail -n5 "$WORK/$name.log"
    FAIL=$((FAIL + 1))
  fi
done

# the combined package: both halves must run from inside it
COMBINED="$WORK/combined"
mkdir -p "$COMBINED"
unzip -q "$SINGLE" -d "$COMBINED"
if [ ! -f "$COMBINED/SKILL.md" ]; then
  echo "FAIL: combined: SKILL.md missing after extraction"; FAIL=$((FAIL + 1))
else
  for half in defense forge; do
    if [ -x "$COMBINED/scripts/$half/selftest.sh" ] \
       && "$COMBINED/scripts/$half/selftest.sh" >"$WORK/combined-$half.log" 2>&1; then
      printf '  ok    combined/%s: %s\n' "$half" \
        "$(grep -E '^[0-9]+ passed' "$WORK/combined-$half.log" | tail -n1)"
    else
      echo "FAIL: combined/$half: selftest failed"
      tail -n5 "$WORK/combined-$half.log"
      FAIL=$((FAIL + 1))
    fi
  done
  MISSING="$(python3 - "$COMBINED" <<'PY'
import os, re, sys
root = sys.argv[1]
text = open(os.path.join(root, "SKILL.md"), encoding="utf-8").read()
missing = []
for match in re.finditer(r"`((?:references|scripts|assets)/[^`\s]+)`", text):
    target = match.group(1).rstrip(".,")
    if "*" in target:
        continue
    if not os.path.exists(os.path.join(root, target)):
        missing.append(target)
print(" ".join(missing))
PY
)"
  if [ -n "$MISSING" ]; then
    echo "FAIL: combined: SKILL.md routes to missing paths: $MISSING"; FAIL=$((FAIL + 1))
  else
    echo "  ok    combined: every routed reference, script and asset exists"
  fi
fi

# the repository package must still pass its structural checks
rm -rf "$WORK/repo" && mkdir -p "$WORK/repo"
unzip -q "$DIST/dance-of-dragons-$VERSION.zip" -d "$WORK/repo"
if ( cd "$WORK/repo" && python3 tests/structure.py --quiet ); then
  echo "  ok    repository: structure checks passed after extraction"
else
  echo "FAIL: repository: structure checks failed after extraction"
  FAIL=$((FAIL + 1))
fi

echo
if [ "$FAIL" -gt 0 ]; then
  echo "$FAIL package check(s) failed"
  exit 1
fi
echo "all packages verified"
