#!/usr/bin/env bash
# Is the tool layer complete? Every registry tool is mandatory.
#
#   tool-doctor.sh                 every tool: present, missing, waived
#   tool-doctor.sh SLUG            one tool, in detail
#   tool-doctor.sh --strict        exit 1 on any unwaived gap (CI and engagement start)
#   tool-doctor.sh --md            the same report as a Markdown table
#
# Present means one of:
#   bundled    source packed in this skill, pin and digest verified offline
#   fetched    git checkout in $DOD_TOOLS_DIR/SLUG
#   installed  distro package whose binary is on PATH (override: DOD_<SLUG>_BIN=/path)
# Waived means toolchain.yaml names the tool with reason, approver, date and expiry, and
# the waiver has not expired. A cached tree whose digest no longer matches VENDOR-LOCK.json
# is TAMPERED and counts as missing until the skill is reinstalled.
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

MATRIX="$ASSETS_DIR/capability-matrix.csv"
CONF="${TOOLCHAIN_CONF:-$PWD/toolchain.yaml}"

STRICT=0
AS_MD=0
ONLY=""
for arg in "$@"; do
  case "$arg" in
    --strict) STRICT=1 ;;
    --md) AS_MD=1 ;;
    -h|--help) sed -n '2,12p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) die "unknown flag: $arg" 2 ;;
    *) ONLY="$arg" ;;
  esac
done

[ -f "$MATRIX" ] || die "no capability matrix at $MATRIX" 2

# ---------------------------------------------------------------- waivers
waiver_for() {
  # prints the reason line when SLUG has a live waiver, nothing otherwise
  [ -f "$CONF" ] || return 1
  python3 - "$CONF" "$1" <<'PY'
import datetime, sys
path, slug = sys.argv[1], sys.argv[2]
try:
    text = open(path, encoding="utf-8").read()
except OSError:
    sys.exit(1)
# Minimal reader for the waivers block: one mapping per list item.
block, items, cur = [], [], None
for raw in text.splitlines():
    line = raw.rstrip()
    if line.startswith("waivers:"):
        block.append(True); continue
    if not block:
        continue
    if line.strip().startswith("- "):
        if cur: items.append(cur)
        cur = {}
        line = "  " + line.strip()[2:]
    if cur is None:
        continue
    if ":" in line:
        k, _, v = line.partition(":")
        k = k.strip(); v = v.strip().strip('"').strip("'")
        if k: cur[k] = v
if cur: items.append(cur)
today = datetime.date.today().isoformat()
for it in items:
    if it.get("tool") != slug:
        continue
    missing = [k for k in ("tool","reason","approved_by","date","expires") if not it.get(k)]
    if missing:
        print(f"incomplete waiver (missing {','.join(missing)})", flush=True); sys.exit(1)
    if it["expires"] < today:
        print(f"expired waiver (expired {it['expires']})", flush=True); sys.exit(1)
    print(f"waived to {it['expires']}: {it['reason']} [{it['approved_by']}]", flush=True)
    sys.exit(0)
sys.exit(1)
PY
}

# One pass over the cache: slug -> kind, status, note.
declare -A KIND STATUS NOTE
while IFS=$'\t' read -r _s _k _st _n; do
  KIND[$_s]="$_k"; STATUS[$_s]="$_st"; NOTE[$_s]="$_n"
done < <(SKILL_DIR="$SKILL_DIR" ASSETS_DIR="$ASSETS_DIR" VENDOR_DIR="$VENDOR_DIR" \
         python3 "$SCRIPTS_DIR/vendor-lock.py" state ${ONLY:+"$ONLY"})

bin_var() { printf 'DOD_%s_BIN' "$(printf '%s' "$1" | tr 'a-z-' 'A-Z_')"; }

install_hint() {
  local pkg="$1" g
  for g in "$SKILL_DIR"/scripts/defense/install/groups/*.txt; do
    [ -f "$g" ] || continue
    if awk -v p="$pkg" '!/^#/ && $2==p {f=1} END{exit !f}' "$g"; then
      printf 'install: scripts/defense/install.sh --profile %s' "$(basename "$g" .txt)"; return 0
    fi
  done
  printf 'install the distro package %s on the host' "$pkg"
}

# present SLUG NAME UPSTREAM -> rc 0 with $how set, rc 1 with $how naming the fix
present() {
  local slug="$1" name="$2" upstream="$3" bv b
  case "${KIND[$slug]:-}" in
    source)
      if [ "${STATUS[$slug]}" = "ok" ]; then how="bundled, ${NOTE[$slug]}"; return 0; fi
      how="${STATUS[$slug]^^}: ${NOTE[$slug]}; reinstall this skill"; return 1 ;;
    pkg|local)
      bv="$(bin_var "$slug")"
      for b in "${!bv:-}" "$slug" "$name" "${upstream#*:}"; do
        [ -n "$b" ] && type -P "$b" >/dev/null 2>&1 && { how="installed ($(type -P "$b"))"; return 0; }
      done
      if [ "${KIND[$slug]}" = "local" ]; then how="supply your own copy: put it on PATH or set $bv"
      else how="$(install_hint "${upstream#pkg:}")"; fi
      return 1 ;;
    excluded)
      how="excluded from this package; record a waiver, or DOD_OFFLINE=0 DOD_FETCH_EXCLUDED=1 tool-fetch.sh $slug"; return 1 ;;
    *)
      if [ -d "$TOOLS_DIR/$slug/.git" ]; then how="fetched at $TOOLS_DIR/$slug"; return 0; fi
      how="not bundled; optional online fetch: DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh $slug"
      return 1 ;;
  esac
}

key_for() { printf 'DOD_%s_KEY' "$(printf '%s' "$1" | tr 'a-z-' 'A-Z_')"; }
lic_for() { printf 'DOD_%s_LICENCE' "$(printf '%s' "$1" | tr 'a-z-' 'A-Z_')"; }

missing=0
tampered=0
waived=0
gap=0
present_n=0
rows=()

# shellcheck disable=SC2034  # only some CSV fields are used here
while IFS=, read -r num slug name module transport tier gate upstream licence size_kb vendored sha ref; do
  [ "$num" = "num" ] && continue
  [ -n "$ONLY" ] && [ "$slug" != "$ONLY" ] && continue
  key="$(key_for "$slug")"
  lic="$(lic_for "$slug")"
  state="ok"
  detail=""
  how=""
  if present "$slug" "$name" "$upstream"; then
    present_n=$((present_n + 1))
    detail="$how"
  else
    w="$(waiver_for "$slug")"; wrc=$?
    if [ "$wrc" -eq 0 ] && [ -n "$w" ]; then
      state="waived"; waived=$((waived + 1)); detail="$w"
    else
      case "$how" in
        TAMPERED*|MISMATCH*|UNLOCKED*) state="TAMPERED"; tampered=$((tampered + 1)) ;;
        *) state="MISSING" ;;
      esac
      missing=$((missing + 1))
      detail="$how${w:+; $w}"
    fi
  fi
  case "$tier" in
    licensed) [ -n "${!lic:-}" ] || { detail="$detail; needs \$$lic (licence you already hold)"; gap=$((gap + 1)); } ;;
    api)      [ -n "${!key:-}" ] || { detail="$detail; needs \$$key (API key, never logged)"; gap=$((gap + 1)); } ;;
  esac
  [ "$upstream" = "UNRESOLVED" ] && detail="$detail; upstream unresolved — record it in toolchain.yaml"
  rows+=("$state|$num|$slug|$name|$tier|$gate|$licence|$detail")
done <"$MATRIX"

if [ "$AS_MD" = "1" ]; then
  printf '| State | # | Tool | Tier | Gate | Licence | Note |\n|---|---|---|---|---|---|---|\n'
  for r in "${rows[@]}"; do
    IFS='|' read -r st num slug name tier gate lic det <<<"$r"
    printf '| %s | %s | %s | %s | %s | %s | %s |\n' "$st" "$num" "$name" "$tier" "$gate" "$lic" "$det"
  done
else
  printf '%-9s %-3s %-26s %-9s %-4s %-13s %s\n' STATE '#' TOOL TIER GATE LICENCE NOTE
  for r in "${rows[@]}"; do
    IFS='|' read -r st num slug name tier gate lic det <<<"$r"
    printf '%-9s %-3s %-26s %-9s %-4s %-13s %s\n' "$st" "$num" "$name" "$tier" "$gate" "$lic" "$det"
  done
  printf '\n%d present, %d waived, %d missing (%d failed verification) of %d tools\n' \
    "$present_n" "$waived" "$missing" "$tampered" "$((present_n + waived + missing))"
fi

if [ "$missing" -gt 0 ]; then
  warn "$missing tool(s) missing; each row names its fix (install, supply, fetch or waiver)"
  exit 1
fi
if [ "$STRICT" = "1" ] && [ "$gap" -gt 0 ]; then
  warn "$gap tool(s) present but missing a licence or API key — strict mode fails"
  exit 1
fi
info "tool layer complete"
exit 0
