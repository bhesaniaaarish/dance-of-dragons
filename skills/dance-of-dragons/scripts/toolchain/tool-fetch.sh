#!/usr/bin/env bash
# Materialise a pinned upstream at the exact commit this skill describes.
#
#   tool-fetch.sh SLUG            clone at the pin into vendor/src/SLUG, verify, print the SHA
#   tool-fetch.sh SLUG --check    verify an existing checkout still matches the pin
#   tool-fetch.sh SLUG --bump     print the current upstream HEAD so you can move the pin
#   tool-fetch.sh --all           every pin-only tool, sequentially
#   tool-fetch.sh --list          what is pinned, what is snapshotted
#
# Snapshots are shipped whole in vendor/SLUG/. Pin-only tools are fetched here, so the
# package stays small and GPL/AGPL trees stay separate from MIT files.
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

PINS="$ASSETS_DIR/pins.json"
SRC="$VENDOR_DIR/src"

[ -f "$PINS" ] || die "no pin table at $PINS" 2
have git || die "git is required" 2

pin_field() { python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));print(d.get(sys.argv[2],{}).get(sys.argv[3],""))' "$PINS" "$1" "$2"; }

list_pins() {
  python3 - "$PINS" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
for slug, p in d.items():
    mode = "snapshot" if p.get("vendored") else "pin"
    print(f"{slug:<24} {mode:<9} {p.get('license','?'):<14} {p.get('sha','')[:12]:<12} {p.get('upstream','')}")
PY
}

fetch_one() {
  local slug="$1" mode="${2:-fetch}"
  local repo sha vendored
  repo="$(pin_field "$slug" upstream)"
  sha="$(pin_field "$slug" sha)"
  vendored="$(pin_field "$slug" vendored)"
  [ -n "$repo" ] || { warn "no upstream recorded for $slug (see toolchain.yaml)"; return 2; }
  [ -n "$sha" ] || { warn "no pinned commit for $slug"; return 2; }

  case "$mode" in
    check)
      [ -d "$SRC/$slug/.git" ] || die "$SRC/$slug is not a checkout" 2
      local got
      got="$(git -C "$SRC/$slug" rev-parse HEAD 2>/dev/null)"
      [ "$got" = "$sha" ] || die "$slug is at $got, pin says $sha" 2
      info "$slug matches the pin"
      ;;
    bump)
      local head
      head="$(git ls-remote "$repo" HEAD 2>/dev/null | cut -f1)"
      [ -n "$head" ] || die "cannot reach $repo" 2
      printf '%s\n' "$head"
      info "edit tools/toolchain/pins.json ($slug) to this SHA, then tools/toolchain-gen.py" >&2
      ;;
    fetch)
      if [ "$vendored" = "True" ] || [ "$vendored" = "true" ]; then
        info "$slug ships as a snapshot at vendor/$slug — nothing to fetch"
        return 0
      fi
      mkdir -p "$SRC"
      if [ -d "$SRC/$slug/.git" ]; then
        info "$slug already present; checking the pin"
        fetch_one "$slug" check
        return $?
      fi
      info "cloning $repo at ${sha:0:12}"
      git clone --quiet "https://github.com/$repo" "$SRC/$slug" || die "clone failed: $repo" 2
      git -C "$SRC/$slug" checkout --quiet "$sha" || die "checkout failed: $sha" 2
      local got
      got="$(git -C "$SRC/$slug" rev-parse HEAD)"
      [ "$got" = "$sha" ] || die "SHA mismatch: got $got want $sha" 2
      info "$slug materialised at $sha"
      ;;
    *) die "unknown mode: $mode" 2 ;;
  esac
}

case "${1:-}" in
  ""|-h|--help) sed -n '2,12p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
  --list) list_pins; exit 0 ;;
  --all)
    rc=0
    while IFS=$'\t' read -r slug vendored; do
      [ "$vendored" = "true" ] && continue
      fetch_one "$slug" fetch || rc=1
    done < <(python3 -c 'import json,sys;[print(k,str(v.get("vendored")).lower(),sep="\t") for k,v in json.load(open(sys.argv[1])).items()]' "$PINS")
    exit $rc
    ;;
esac

SLUG="$1"; shift || true
MODE="fetch"
case "${1:-}" in
  --check) MODE=check ;;
  --bump) MODE=bump ;;
  "") ;;
  *) die "unknown flag: $1" 2 ;;
esac
fetch_one "$SLUG" "$MODE"
