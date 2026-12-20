#!/usr/bin/env bash
# Disposable lab lifecycle with verified rollback.
#
#   lab.sh snapshot NAME --image IMAGE [--env K=V]... [-p HOST:CONTAINER]... [-- CMD...]
#   lab.sh restore NAME
#   lab.sh list
#   lab.sh drop NAME
#
# restore removes the container and recreates it from the recorded image digest,
# then asserts the container id changed and the image digest matches.
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

STATE_DIR="${EVIDENCE_DIR}/lab/state"
LAB_CONF="${LAB_CONF:-$PWD/lab.conf}"

usage() {
  cat <<'USAGE'
usage: lab.sh snapshot NAME --image IMAGE [--env K=V]... [-p H:C]... [-- CMD...]
       lab.sh restore NAME
       lab.sh list
       lab.sh drop NAME
       lab.sh driver

snapshot  start a container from IMAGE and record everything needed to recreate it
restore   remove the container, recreate from the recorded digest, verify
list      show recorded assets for this engagement
drop      remove container and state

Environment: EVIDENCE_DIR, DRY_RUN, LAB_CONF (driver config, optional)
USAGE
}

state_file() { printf '%s/%s.json' "$STATE_DIR" "$1"; }

check_name() {
  case "$1" in
    ""|*[!A-Za-z0-9_.-]*) die "bad asset name: '$1' (letters, digits, _ . - only)" 2 ;;
  esac
}

driver() {
  if [ -f "$LAB_CONF" ]; then
    sed -n 's/^driver:[[:space:]]*//p' "$LAB_CONF" | head -n1
  else
    printf 'docker\n'
  fi
}

require_docker() {
  require_cmd docker
  docker info >/dev/null 2>&1 || die "docker is installed but not reachable; is the daemon running?"
}

cmd="${1:-}"
[ -n "$cmd" ] || { usage; exit 2; }
shift || true

case "$cmd" in
  -h|--help|help) usage; exit 0 ;;

  driver)
    printf '%s\n' "$(driver)"
    if [ "$(driver)" = "libvirt" ]; then
      warn "libvirt mode is a documented stub: take VM snapshots with your platform"
      warn "tooling and record them with: evidence.sh record lab.snapshot vm=<name> id=<id>"
    fi
    ;;

  snapshot)
    NAME="${1:-}"
    [ -n "$NAME" ] || { usage; exit 2; }
    shift
    check_name "$NAME"
    IMAGE=""
    ENVS=()
    PORTS=()
    CMD_ARGS=()
    while [ $# -gt 0 ]; do
      case "$1" in
        --image) IMAGE="${2:-}"; shift 2 ;;
        --image=*) IMAGE="${1#*=}"; shift ;;
        --env) ENVS+=("-e" "${2:-}"); shift 2 ;;
        -p) PORTS+=("-p" "${2:-}"); shift 2 ;;
        --) shift; CMD_ARGS=("$@"); break ;;
        *) die "unknown argument: $1" 2 ;;
      esac
    done
    [ -n "$IMAGE" ] || die "--image is required" 2
    require_docker
    mkdir -p "$STATE_DIR"
    [ -f "$(state_file "$NAME")" ] && die "asset '$NAME' already recorded; drop it first" 1

    OLD_ID="$(docker ps -aq -f "name=^dod-${NAME}$" || true)"
    if [ -n "$OLD_ID" ]; then
      die "a container named dod-${NAME} exists but is not recorded; lab.sh drop ${NAME} or rename" 1
    fi

    info "starting dod-${NAME} from ${IMAGE}"
    run docker run -d --name "dod-${NAME}" \
      --label "dod.engagement=${ENGAGEMENT:-unknown}" \
      --label "dod.asset=${NAME}" \
      "${ENVS[@]}" "${PORTS[@]}" "$IMAGE" "${CMD_ARGS[@]}" >/dev/null || die "docker run failed"

    CID="$(docker inspect -f '{{.Id}}' "dod-${NAME}")"
    IMGID="$(docker inspect -f '{{.Image}}' "dod-${NAME}")"
    IMGREF="$(docker inspect -f '{{.Config.Image}}' "dod-${NAME}")"
    json_write "$(state_file "$NAME")" \
      "name=$NAME" "container=dod-${NAME}" "container_id=$CID" "image_id=$IMGID" \
      "image_ref=$IMGREF" "engagement=${ENGAGEMENT:-unknown}" "created=$(now_utc)" \
      "envs=${ENVS[*]:-}" "ports=${PORTS[*]:-}" "cmd=${CMD_ARGS[*]:-}"
    action lab.snapshot "asset=$NAME" "container_id=$CID" "image_id=$IMGID"
    info "recorded $(state_file "$NAME")"
    info "now prove rollback once: lab.sh restore ${NAME}"
    ;;

  restore)
    NAME="${1:-}"
    [ -n "$NAME" ] || { usage; exit 2; }
    check_name "$NAME"
    F="$(state_file "$NAME")"
    [ -f "$F" ] || die "no state for '$NAME'; snapshot it first" 1
    require_docker

    OLD_CID="$(json_get "$F" container_id || true)"
    IMGID="$(json_get "$F" image_id || true)"
    IMGREF="$(json_get "$F" image_ref || true)"
    CNAME="$(json_get "$F" container || true)"
    ENVS_STR="$(json_get "$F" envs || true)"
    PORTS_STR="$(json_get "$F" ports || true)"
    CMD_STR="$(json_get "$F" cmd || true)"

    info "restoring $NAME from image ${IMGID:0:19}"
    run docker rm -f "$CNAME" >/dev/null 2>&1 || true

    # shellcheck disable=SC2206
    ENVS=($ENVS_STR)
    # shellcheck disable=SC2206
    PORTS=($PORTS_STR)
    # shellcheck disable=SC2206
    CMD_ARGS=($CMD_STR)

    run docker run -d --name "$CNAME" \
      --label "dod.engagement=${ENGAGEMENT:-unknown}" \
      --label "dod.asset=${NAME}" \
      "${ENVS[@]}" "${PORTS[@]}" "$IMGID" "${CMD_ARGS[@]}" >/dev/null || die "docker run failed"

    NEW_CID="$(docker inspect -f '{{.Id}}' "$CNAME")"
    NEW_IMG="$(docker inspect -f '{{.Image}}' "$CNAME")"

    [ "$NEW_CID" != "$OLD_CID" ] || die "restore did not replace the container (same id)" 1
    [ "$NEW_IMG" = "$IMGID" ] || die "restore landed on a different image digest ($NEW_IMG != $IMGID)" 1

    json_write "$F" \
      "name=$NAME" "container=$CNAME" "container_id=$NEW_CID" "image_id=$IMGID" \
      "image_ref=$IMGREF" "engagement=${ENGAGEMENT:-unknown}" "created=$(now_utc)" \
      "envs=$ENVS_STR" "ports=$PORTS_STR" "cmd=$CMD_STR" "restored=$(now_utc)" \
      "restore_proof=id-changed+digest-matched"

    action lab.restore "asset=$NAME" "old=$OLD_CID" "new=$NEW_CID" "image_id=$IMGID" "proof=ok"
    info "restored: container id changed, image digest matched"
    info "gate G2 satisfied for '$NAME'"
    ;;

  list)
    [ -d "$STATE_DIR" ] || { info "no assets recorded"; exit 0; }
    printf '%-20s %-20s %-14s %s\n' ASSET CONTAINER CREATED RESTORED
    for f in "$STATE_DIR"/*.json; do
      [ -e "$f" ] || continue
      printf '%-20s %-20s %-14s %s\n' \
        "$(json_get "$f" name || echo '?')" \
        "$(json_get "$f" container || echo '?')" \
        "$(json_get "$f" created || echo '-')" \
        "$(json_get "$f" restored || echo 'never')"
    done
    ;;

  drop)
    NAME="${1:-}"
    [ -n "$NAME" ] || { usage; exit 2; }
    check_name "$NAME"
    F="$(state_file "$NAME")"
    if have docker && [ -f "$F" ]; then
      run docker rm -f "dod-${NAME}" >/dev/null 2>&1 || true
    fi
    run rm -f "$F"
    action lab.drop "asset=$NAME"
    info "dropped $NAME"
    ;;

  *) usage; exit 2 ;;
esac
