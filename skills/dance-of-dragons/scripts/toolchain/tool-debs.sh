#!/usr/bin/env bash
# Cache the Debian archive for every tool whose upstream is pkg:<name>.
#
#   tool-debs.sh                 every pkg: tool that resolves in the archive
#   tool-debs.sh SLUG [SLUG...]  only these
#   tool-debs.sh --list          what resolves, what does not, what is cached
#
# Writes vendor/toolchain/<slug>/deb/<pkg>_<version>_<arch>.deb and a DEB.md
# recording package, version, sha256, size and the declared dependencies.
# Tools that are not in the Debian archive (Kali-only) are reported, not faked.
#
# APT_OPTS lets an unprivileged sandbox point apt at a writable state/cache dir:
#   APT_OPTS="-o Dir::State=/tmp/apt/state -o Dir::Cache=/tmp/apt/cache" tool-debs.sh
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

PINS="$ASSETS_DIR/pins.json"
APT_OPTS="${APT_OPTS:-}"

slug_pkg() {
  python3 - "$PINS" "$1" <<'PY'
import json, sys
pins = json.load(open(sys.argv[1]))
d = pins.get(sys.argv[2], {})
u = d.get("upstream", "")
print(u[4:] if u.startswith("pkg:") else "")
PY
}

all_pkg_slugs() {
  python3 - "$PINS" <<'PY'
import json, sys
pins = json.load(open(sys.argv[1]))
for slug, d in sorted(pins.items()):
    u = d.get("upstream", "")
    if u.startswith("pkg:"):
        print(f"{slug}\t{u[4:]}")
PY
}

# shellcheck disable=SC2086
have_pkg() { apt-cache $APT_OPTS policy "$1" 2>/dev/null | grep "Candidate: [0-9]" >/dev/null; }

list_mode=0; only=()
for a in "$@"; do
  case "$a" in
    --list) list_mode=1 ;;
    -h|--help) sed -n '2,16p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) only+=("$a") ;;
  esac
done

if [ "$list_mode" = "1" ]; then
  printf '%-24s %-28s %-10s %s\n' SLUG PACKAGE ARCHIVE CACHED
  while IFS=$'\t' read -r slug pkg; do
    [ -n "$slug" ] || continue
    if have_pkg "$pkg"; then arch=yes; else arch=no; fi
    n=$(ls "$VENDOR_DIR/$slug/deb"/*.deb 2>/dev/null | wc -l)
    [ "$n" -gt 0 ] && cached="yes ($n)" || cached=no
    printf '%-24s %-28s %-10s %s\n' "$slug" "$pkg" "$arch" "$cached"
  done < <(all_pkg_slugs)
  exit 0
fi

if [ "${#only[@]}" -eq 0 ]; then
  mapfile -t targets < <(all_pkg_slugs | cut -f1)
else
  targets=("${only[@]}")
fi

cached=0; missing=0; failed=0
for slug in "${targets[@]}"; do
  pkg="$(slug_pkg "$slug")"
  if [ -z "$pkg" ]; then
    warn "$slug: upstream is not a pkg: entry, nothing to cache"
    failed=$((failed+1)); continue
  fi
  if ! have_pkg "$pkg"; then
    printf '%-24s %-28s not in the archive\n' "$slug" "$pkg"
    missing=$((missing+1)); continue
  fi
  dest="$VENDOR_DIR/$slug/deb"
  mkdir -p "$dest"
  if ls "$dest"/*.deb >/dev/null 2>&1; then
    printf '%-24s %-28s cached\n' "$slug" "$pkg"
    cached=$((cached+1)); continue
  fi
  tmp="$(mktemp -d)"
  if (cd "$tmp" && apt-get $APT_OPTS download "$pkg" >/dev/null 2>&1); then
    deb="$(ls "$tmp"/*.deb 2>/dev/null | head -1)"
    if [ -n "$deb" ]; then
      mv "$deb" "$dest/"
      base="$(basename "$deb")"
      ver="$(apt-cache $APT_OPTS show "$pkg" | awk '/^Version:/{print $2; exit}')"
      deps="$(apt-cache $APT_OPTS depends "$pkg" 2>/dev/null | awk '/^ Depends:/{sub(/^ Depends: /,""); print; exit}')"
      sha="$(sha256sum "$dest/$base" | cut -d' ' -f1)"
      size="$(du -h "$dest/$base" | cut -f1)"
      cat > "$dest/DEB.md" <<EOF
# $slug — Debian archive cache

| | |
|---|---|
| Package | \`$pkg\` |
| Version | \`$ver\` |
| File | \`$base\` ($size) |
| SHA-256 | \`$sha\` |
| Declared depends | \`${deps:-none}\` |
| Source | Debian bookworm main |

The package and its declared dependencies are what \`install.sh --profile\` would pull.
\`tool-debs.sh $slug\` re-fetches this file.
EOF
      printf '%-24s %-28s cached %s\n' "$slug" "$pkg" "$size"
      cached=$((cached+1))
    else
      failed=$((failed+1)); warn "$slug: apt-get download produced no .deb"
    fi
  else
    failed=$((failed+1)); warn "$slug: apt-get download $pkg failed"
  fi
  rm -rf "$tmp"
done

printf '\ncached=%d unavailable=%d failed=%d\n' "$cached" "$missing" "$failed"
[ "$failed" = "0" ]
