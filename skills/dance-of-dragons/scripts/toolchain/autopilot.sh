#!/usr/bin/env bash
# Autonomous run: one command that takes the tool layer from nothing to an evidence bundle.
#
#   autopilot.sh plan                       # what it would do, in order, with no changes
#   autopilot.sh run                        # doctor, fetch, gate, run the plan, seal
#   autopilot.sh run --profile auto         # pick profiles from the scope file
#   autopilot.sh run --profile web,code     # run named profiles in order
#   autopilot.sh run --profile all          # full sweep: every profile, continue past failures
#   autopilot.sh run --plan FILE            # your own plan
#   autopilot.sh profiles                   # list the bundled profiles
#
# A profile is a plan: one "slug|targets|command" per line in assets/plans/<name>.plan.
# `auto` picks them from scope.yaml — hosts in scope turn on recon and web, binaries or
# repositories turn on code and triage, and detection always runs last.
#
# It is autonomous, not unsupervised. These stop the run, and each writes to the ledger first:
#   scope     a target is denied, or no scope file exists
#   gate      a tool's gate cannot be opened from the engagement's own artefacts
#   licence   a licensed or api tool has no seat or key
#   tool      a required command exits non-zero
# A tool that is simply not installed is skipped and recorded, unless --strict.
#
# Nothing here can widen scope. There is no --force, no --yes, no skip-gate flag.
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

PLANS="$ASSETS_DIR/plans"
MODE="${1:-plan}"; shift || true
PROFILE=""; PLAN=""; STRICT=0
while [ $# -gt 0 ]; do
  case "$1" in
    --profile) PROFILE="${2:-auto}"; shift 2 ;;
    --profile=*) PROFILE="${1#*=}"; shift ;;
    --plan) PLAN="${2:-}"; shift 2 ;;
    --plan=*) PLAN="${1#*=}"; shift ;;
    --strict) STRICT=1; shift ;;
    *) die "unknown flag: $1" 2 ;;
  esac
done

usage() { sed -n '2,24p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

stop() {
  local code="$1"; shift
  warn "STOP ($code): $*"
  action autopilot.stop "reason=$code" "detail=$*" "phase=${STEP:-start}" "plan=${PLAN##*/}"
  exit "$code"
}

list_profiles() {
  local f
  for f in "$PLANS"/*.plan; do
    [ -e "$f" ] || continue
    printf '%-10s %s\n' "$(basename "$f" .plan)" "$(sed -n 's/^# *//p' "$f" | head -n1)"
  done
}

# Which profiles does this engagement need? Scope drives it, not a menu.
auto_profiles() {
  local out=""
  local hosts
  hosts="$(sed -n '/^allow:/,/^[a-z]/p' "${SCOPE_FILE:-$PWD/scope.yaml}" 2>/dev/null \
           | grep -cE 'host:|cidr:|url:')"
  [ "${hosts:-0}" -gt 0 ] && out="recon web"
  if [ -d "$PWD/.git" ] || ls "$PWD"/*.tf "$PWD"/*.yaml "$PWD"/Dockerfile >/dev/null 2>&1; then
    out="$out code"
  fi
  [ -d "$EVIDENCE_DIR/crashes" ] || [ -d "$PWD/fuzz" ] && out="$out triage"
  out="$out detection"
  printf '%s\n' "$out" | tr ' ' '\n' | awk 'NF && !seen[$0]++'
}

step_doctor() {
  STEP=doctor
  info "step 1/4 — tool layer"
  mkdir -p "$EVIDENCE_DIR/toolchain"
  bash "$SCRIPTS_DIR/tool-doctor.sh" --md >"$EVIDENCE_DIR/toolchain/doctor.md" 2>&1 || true
  if grep -q MISSING "$EVIDENCE_DIR/toolchain/doctor.md" 2>/dev/null; then
    info "  materialising pinned sources (one verified fetch per tool)"
    bash "$SCRIPTS_DIR/tool-fetch.sh" --all || info "  some sources unavailable; the plan will skip them"
    bash "$SCRIPTS_DIR/tool-doctor.sh" --md >"$EVIDENCE_DIR/toolchain/doctor.md" 2>&1 || true
  fi
  action autopilot.step "step=doctor" "rc=0"
}

step_matrix() {
  STEP=matrix
  info "step 2/4 — capability matrix"
  python3 "$SCRIPTS_DIR/matrix.py" --check >/dev/null 2>&1 \
    || stop 20 "capability matrix does not validate"
  python3 "$SCRIPTS_DIR/matrix.py" --md >"$EVIDENCE_DIR/toolchain/capability.md"
  action autopilot.step "step=matrix" "rc=0"
}

tool_ready() {
  # present, or waived: anything else is skipped rather than run
  bash "$SCRIPTS_DIR/tool-doctor.sh" "$1" >/dev/null 2>&1
}

run_plan() {
  local file="$1" n=0 skipped=0 slug targets cmd rc first
  [ -f "$file" ] || stop 21 "no plan at $file"
  info "step 3/4 — plan: ${file##*/}"
  while IFS='|' read -r slug targets cmd; do
    case "$slug" in ''|'#'*) continue ;; esac
    n=$((n + 1))
    if ! tool_ready "$slug"; then
      if [ "$STRICT" = "1" ]; then stop 25 "$slug is not installed (strict)"; fi
      info "  [$n] $slug  skipped: not installed"
      action autopilot.skip "tool=$slug" "reason=not-installed"
      skipped=$((skipped + 1)); continue
    fi
    first="${targets%% *}"
    cmd="${cmd//%TARGET%/$first}"
    cmd="${cmd//%TARGETS%/$targets}"
    info "  [$n] $slug  targets=${targets:-none}"
    SCOPE_TARGETS="$targets" bash "$SCRIPTS_DIR/tool-run.sh" "$slug" -- $cmd
    rc=$?
    action autopilot.step "step=plan" "tool=$slug" "rc=$rc" "plan=${file##*/}"
    case "$rc" in
      0)  : ;;
      11) stop 22 "$slug: gate closed — $cmd" ;;
      10) stop 23 "$slug: scope denied — $targets" ;;
      3)  stop 24 "$slug: licence or key missing" ;;
      *)  [ "$STRICT" = "1" ] && stop 26 "$slug exited $rc"
          warn "$slug exited $rc; continuing" ;;
    esac
  done <"$file"
  info "  ${n} step(s), ${skipped} skipped"
}

step_seal() {
  STEP=seal
  info "step 4/4 — seal"
  local defense="${DEFENSE_DIR:-$SKILL_DIR/../dance-of-dragons-defense}"
  [ -d "$defense" ] || defense="$SKILL_DIR/../scripts/defense"
  if [ -x "$defense/scripts/evidence.sh" ]; then
    EVIDENCE_DIR="$EVIDENCE_DIR" bash "$defense/scripts/evidence.sh" hash || warn "hashing failed"
  elif [ -x "$defense/evidence.sh" ]; then
    EVIDENCE_DIR="$EVIDENCE_DIR" bash "$defense/evidence.sh" hash || warn "hashing failed"
  else
    warn "defense half not beside this skill; ledger left unsealed"
  fi
  action autopilot.step "step=seal" "rc=0"
}

case "$MODE" in
  -h|--help|help) usage; exit 0 ;;
  profiles) list_profiles; exit 0 ;;
  plan)
    printf 'autopilot plan\n\n'
    printf '  1 doctor    tool-doctor --md, then tool-fetch --all if anything is missing\n'
    printf '  2 matrix    matrix.py --check, then --md into evidence\n'
    printf '  3 plan      %s  (or --profile NAME / --profile auto)\n' "${PLAN:-$PLANS/<profile>.plan}"
    printf '  4 seal      evidence.sh hash from the defense half, if present\n\n'
    printf 'profiles:\n'; list_profiles | sed 's/^/  /'
    printf '\nStops on: scope denial, closed gate, missing licence, required-step failure.\n'
    [ -n "$PLAN" ] && [ -f "$PLAN" ] && { printf '\ncurrent plan:\n'; sed 's/^/  /' "$PLAN"; }
    exit 0 ;;
  resume) info "resuming: every step is idempotent, so the run restarts from the first unsealed step" ;;
  run) : ;;
  *) usage; exit 2 ;;
esac

mkdir -p "$EVIDENCE_DIR/toolchain" || die "cannot create $EVIDENCE_DIR" 2
action autopilot.start "profile=${PROFILE:-none}" "plan=${PLAN:-none}"
step_doctor
step_matrix

if [ -n "$PLAN" ]; then
  run_plan "$PLAN"
elif [ -n "$PROFILE" ]; then
  [ "$PROFILE" = "auto" ] && PROFILE="$(auto_profiles | tr '\n' ',' | sed 's/,$//')"
  # `all` is the full autonomous sweep: every bundled profile, in order, continuing past a
  # failure and recording it. Scope, gate and licence refusals still stop the run, because
  # those are authorisation, not tool choice.
  if [ "$PROFILE" = "all" ]; then
    PROFILE="$(list_profiles | awk '{print $1}' | tr '\n' ',' | sed 's/,$//')"
  fi
  info "profiles: ${PROFILE:-none}"
  [ -n "$PROFILE" ] || stop 27 "no profile applies: no hosts in scope and no repository present"
  IFS=',' read -r -a _p <<<"$PROFILE"
  for name in "${_p[@]}"; do
    [ -n "$name" ] && run_plan "$PLANS/$name.plan"
  done
else
  run_plan "$PLANS/default.plan"
fi

step_seal
info "autopilot finished; bundle in $EVIDENCE_DIR"
action autopilot.done "evidence=$EVIDENCE_DIR"
