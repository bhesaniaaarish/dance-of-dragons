#!/usr/bin/env bash
# Resolve a tool from the sources bundled in this skill. Local by default: no network.
#
#   tool-fetch.sh SLUG            unpack the bundled source, verify it, print its path
#   tool-fetch.sh SLUG --check    verify the bundled source (or an existing checkout)
#   tool-fetch.sh SLUG --bump     print the current upstream HEAD (needs DOD_OFFLINE=0)
#   tool-fetch.sh --all           unpack every bundled source; with DOD_OFFLINE=0 also clone the rest
#   tool-fetch.sh --list          every tool with its kind and where it resolves
#   tool-fetch.sh --verify-cache  verify every bundled source against its pin and digest
#
# Kinds: source (bundled at vendor/toolchain/packs/SLUG.tar.xz), pin (not bundled, cloned from
# its own upstream only with DOD_OFFLINE=0), excluded (not shipped), pkg (host package),
# local (you supply it). Everything unpacks into $DOD_TOOLS_DIR, default ~/.cache/dance-of-dragons/tools.
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

PINS="$ASSETS_DIR/pins.json"
SRC="$TOOLS_DIR"
LOCK_PY="$SCRIPTS_DIR/vendor-lock.py"
OFFLINE="${DOD_OFFLINE:-1}"

[ -f "$PINS" ] || die "no pin table at $PINS" 2
have python3 || die "python3 is required" 2

pin_field() { python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));print(d.get(sys.argv[2],{}).get(sys.argv[3],""))' "$PINS" "$1" "$2"; }
lock() { SKILL_DIR="$SKILL_DIR" ASSETS_DIR="$ASSETS_DIR" VENDOR_DIR="$VENDOR_DIR" python3 "$LOCK_PY" "$@"; }

# slug -> "kind<TAB>status<TAB>note"
state_of() { lock state "$1" | cut -f2-; }

# Which install group carries a distro package, if any.
install_hint() {
  local pkg="$1" g
  for g in "$SKILL_DIR"/scripts/defense/install/groups/*.txt; do
    [ -f "$g" ] || continue
    if awk -v p="$pkg" '!/^#/ && $2==p {f=1} END{exit !f}' "$g"; then
      printf 'scripts/defense/install.sh --profile %s' "$(basename "$g" .txt)"
      return 0
    fi
  done
  printf 'install the distro package "%s" (Kali or Debian: apt install %s)' "$pkg" "$pkg"
}

list_pins() {
  printf '%-24s %-9s %-14s %-12s %s\n' TOOL KIND LICENCE PIN RESOLVES-TO
  lock state | while IFS=$'\t' read -r slug kind status note; do
    local where lic sha up
    lic="$(pin_field "$slug" license)"; sha="$(pin_field "$slug" sha)"; up="$(pin_field "$slug" upstream)"
    case "$kind" in
      source)   where="bundled ($status)" ;;
      pin)      if [ -d "$SRC/$slug/.git" ]; then where="$SRC/$slug"; else where="not bundled; github.com/$up with DOD_OFFLINE=0"; fi ;;
      excluded) where="not shipped; waiver or explicit fetch" ;;
      pkg)      where="host package ${up#pkg:}" ;;
      local)    where="supply your own copy" ;;
    esac
    printf '%-24s %-9s %-14s %-12s %s\n' "$slug" "$kind" "${lic:-?}" "${sha:0:12}" "$where"
  done
}

need_network() {
  [ "$OFFLINE" = "1" ] && die "$1 needs the network; this skill is local by default. Allow it on purpose with DOD_OFFLINE=0" 4
  have git || die "git is required for $1" 2
}

check_checkout() {
  local slug="$1" sha="$2" got
  got="$(git -C "$SRC/$slug" rev-parse HEAD 2>/dev/null)"
  [ "$got" = "$sha" ] || die "$slug is at ${got:-nothing}, pin says $sha" 2
  info "$slug checkout matches the pin"
}

fetch_one() {
  local slug="$1" mode="${2:-fetch}"
  local repo sha kind status note
  repo="$(pin_field "$slug" upstream)"
  [ -n "$repo" ] || { warn "$slug is not in the pin table"; return 2; }
  sha="$(pin_field "$slug" sha)"
  IFS=$'\t' read -r kind status note <<<"$(state_of "$slug")"

  case "$kind" in
    pkg)
      local pkg="${repo#pkg:}"
      [ "$mode" = "bump" ] && die "$slug is a distro package; its version follows the host" 2
      local bin
      bin="$(type -P "$slug" 2>/dev/null || type -P "$pkg" 2>/dev/null)"
      if [ -n "$bin" ]; then
        info "$slug is a distro package and is installed ($bin)"
        return 0
      fi
      warn "$slug is a distro package, not vendored: $(install_hint "$pkg")"
      return 3
      ;;
    local)
      warn "$slug is not bundled and has no download: put your own copy on PATH or set DOD_$(printf '%s' "$slug" | tr 'a-z-' 'A-Z_')_BIN"
      return 3
      ;;
    excluded)
      if [ "$mode" != "fetch" ] || [ "${DOD_FETCH_EXCLUDED:-0}" != "1" ]; then
        warn "$slug is pinned at ${sha:0:12} but deliberately not shipped in this package"
        warn "record a waiver in toolchain.yaml, or fetch it on purpose: DOD_OFFLINE=0 DOD_FETCH_EXCLUDED=1 tool-fetch.sh $slug"
        [ "$mode" = "bump" ] || return 3
      fi
      ;;
    source)
      case "$mode" in
        check|fetch)
          [ "$status" = "ok" ] || die "$slug bundled source failed verification ($status): $note" 2
          if [ "$mode" = "check" ]; then info "$slug: $note"; return 0; fi
          lock unpack "$slug" "$SRC" || die "$slug could not be unpacked" 2
          action tool.unpack "tool=$slug" "sha=$sha"
          return 0
          ;;
      esac
      ;;
  esac

  [ -n "$sha" ] || die "no pinned commit for $slug" 2
  case "$mode" in
    check)
      [ -d "$SRC/$slug/.git" ] || die "$slug is not bundled and not fetched" 2
      check_checkout "$slug" "$sha"
      ;;
    bump)
      need_network "bump"
      local head
      head="$(git ls-remote "https://github.com/$repo" HEAD 2>/dev/null | cut -f1)"
      [ -n "$head" ] || die "cannot reach $repo" 2
      printf '%s\n' "$head"
      info "this only reports the upstream commit; moving a pin means rebuilding the bundle"
      ;;
    fetch)
      if [ -d "$SRC/$slug/.git" ]; then
        check_checkout "$slug" "$sha"
        return $?
      fi
      need_network "fetching $slug"
      mkdir -p "$SRC"
      info "cloning $repo at ${sha:0:12} into $SRC/$slug"
      git clone --quiet --filter=blob:none --no-checkout "https://github.com/$repo" "$SRC/$slug" \
        || { rm -rf "${SRC:?}/${slug:?}"; die "clone failed: $repo" 2; }
      git -C "$SRC/$slug" checkout --quiet "$sha" \
        || { rm -rf "${SRC:?}/${slug:?}"; die "checkout failed: $sha" 2; }
      check_checkout "$slug" "$sha"
      action tool.fetch "tool=$slug" "sha=$sha" "upstream=$repo"
      ;;
    *) die "unknown mode: $mode" 2 ;;
  esac
}

case "${1:-}" in
  ""|-h|--help) sed -n '2,13p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
  --list) list_pins; exit 0 ;;
  --verify-cache) lock verify; exit $? ;;
  --all)
    rc=0; done_n=0; held=0; skipped=0
    while IFS=$'\t' read -r slug kind status note; do
      case "$kind" in
        source) (fetch_one "$slug" fetch >/dev/null) && done_n=$((done_n + 1)) || rc=1 ;;
        pin)
          if [ "$OFFLINE" = "1" ] && [ ! -d "$SRC/$slug/.git" ]; then held=$((held + 1))
          else (fetch_one "$slug" fetch) && done_n=$((done_n + 1)) || rc=1; fi ;;
        *) skipped=$((skipped + 1)) ;;
      esac
    done < <(lock state)
    info "--all: $done_n resolved; $held not bundled (left alone, local mode); $skipped host, local or excluded"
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
