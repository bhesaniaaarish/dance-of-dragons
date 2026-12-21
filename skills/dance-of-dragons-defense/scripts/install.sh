#!/usr/bin/env bash
# Install tool groups. Idempotent, dry-runnable, logged, pinned.
#
#   install.sh --list
#   install.sh --profile base
#   install.sh --profile base,network
#   DRY_RUN=1 install.sh --profile cloud
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

GROUPS_DIR="$SCRIPTS_DIR/install/groups"

usage() {
  cat <<'USAGE'
usage: install.sh --list
       install.sh --profile GROUP[,GROUP...] [--dry-run]

Groups: base, network, http, cloud, container, docs,
        posture, detection, cloud-posture, vuln, hardening, privacy
  base          python3, jq, curl, git, openssl, ca-certificates
  network       nmap, tcpdump, dnsutils, whois, netcat-openbsd
  http          httpie, mitmproxy, ffuf
  cloud         awscli, azure-cli, gcloud (via vendor installers, documented)
  container     docker cli, trivy, syft, grype, cosign
  docs          pandoc, graphviz
  posture       checkdmarc, dnstwist, zlint, zonemaster
  detection     suricata, yara, yargen, loki, detection-rules, loldrivers, guardduty-tester
  cloud-posture scubagoggles, maester
  vuln          vuls
  hardening     ansible-hardening
  privacy       presidio

Every group is idempotent. DRY_RUN=1 prints what would happen.
Versions are pinned in scripts/install/groups/<group>.txt and mirrored in
references/10-tooling.md.
USAGE
}

list_groups() {
  [ -d "$GROUPS_DIR" ] || { printf 'no groups directory: %s\n' "$GROUPS_DIR"; return 1; }
  local f
  for f in "$GROUPS_DIR"/*.txt; do
    [ -e "$f" ] || continue
    printf '%-12s %s entries\n' "$(basename "$f" .txt)" "$(grep -vc '^#' "$f" 2>/dev/null || echo 0)"
  done
}

PROFILES=""
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --list) list_groups; exit 0 ;;
    --profile) PROFILES="${2:-}"; shift 2 ;;
    --profile=*) PROFILES="${1#*=}"; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    *) usage; exit 2 ;;
  esac
done
[ -n "$PROFILES" ] || { usage; exit 2; }

DRY_RUN="${DRY_RUN:-0}"
export DRY_RUN

IFS=',' read -r -a WANTED <<<"$PROFILES"
RC=0
for group in "${WANTED[@]}"; do
  group="${group// /}"
  [ -n "$group" ] || continue
  FILE="$GROUPS_DIR/$group.txt"
  if [ ! -f "$FILE" ]; then
    warn "unknown group: $group (see --list)"
    RC=1
    continue
  fi
  info "group: $group"
  while IFS= read -r line; do
    case "$line" in ''|\#*) continue ;; esac
    # format: kind<TAB>name<TAB>version<TAB>note
    KIND="$(printf '%s' "$line" | cut -f1)"
    NAME="$(printf '%s' "$line" | cut -f2)"
    VERSION="$(printf '%s' "$line" | cut -f3)"
    NOTE="$(printf '%s' "$line" | cut -f4)"
    case "$KIND" in
      apt) need_apt "$NAME" ;;
      pipx) need_pin "$NAME" "$VERSION" ;;
      pipx-latest) need_pipx "$NAME" ;;
      go) need_go "$NAME" "$VERSION" ;;
      git) need_git "$NAME" "$VERSION" "" ;;
      manual) manual "$NAME" "$NOTE" ;;
      *) warn "unknown kind '$KIND' for $NAME" ;;
    esac
  done <"$FILE"
  info "group done: $group"
done

if [ -f "$SCRIPTS_DIR/install/log/manual.txt" ]; then
  info "manual steps recorded in $SCRIPTS_DIR/install/log/manual.txt"
fi
exit $RC
