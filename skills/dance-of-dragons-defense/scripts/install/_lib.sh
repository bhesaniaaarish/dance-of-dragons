#!/usr/bin/env bash
# Shared helpers for the install fragments. Sourced, never executed.
# shellcheck shell=bash
#
# Every helper is idempotent and honours DRY_RUN=1. Nothing here uses sudo for
# a whole group: individual helpers escalate only when they must.

DRY="${DRY_RUN:-0}"
LOG_DIR="${LOG_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/log}"
mkdir -p "$LOG_DIR" 2>/dev/null || true
LOG="$LOG_DIR/install.log"

log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*" | tee -a "$LOG" >&2; }
have() { command -v "$1" >/dev/null 2>&1; }

run() {
  if [ "$DRY" = "1" ]; then
    log "  DRY: $*"
    return 0
  fi
  "$@" >>"$LOG" 2>&1 || { log "  FAIL: $*"; return 1; }
}

aptable() { apt-cache show "$1" >/dev/null 2>&1; }

need_apt() {
  local missing=() p
  for p in "$@"; do
    dpkg -s "$p" >/dev/null 2>&1 && continue
    if aptable "$p"; then missing+=("$p"); else log "  skip (not packaged): $p"; fi
  done
  [ ${#missing[@]} -eq 0 ] && return 0
  log "  apt: ${missing[*]}"
  run sudo apt-get install -y "${missing[@]}"
}

need_pipx() {
  local spec bin
  for spec in "$@"; do
    bin="${spec%%[=<>]*}"
    have "$bin" && continue
    log "  pipx: $spec"
    run pipx install "$spec"
  done
}

need_pin() {
  # need_pin NAME VERSION  -> fails loudly rather than installing a float
  local name="$1" version="$2"
  [ -n "$version" ] || { log "  ERROR: no pinned version for $name"; return 1; }
  log "  pinned: $name==$version"
  run pipx install "$name==$version"
}

need_go() {
  local mod="$1" bin="$2"
  have "$bin" && return 0
  log "  go: $bin"
  run go install "$mod"
}

need_git() {
  local url="$1" dest="$2" pin="$3"
  shift 3
  if [ -d "$dest/.git" ]; then
    log "  have: $dest"
    return 0
  fi
  log "  git: $url -> $dest (pin ${pin:-HEAD})"
  run git clone "$url" "$dest"
  if [ -n "${pin:-}" ]; then
    run git -C "$dest" checkout "$pin"
  else
    log "  WARN: no pin recorded for $dest; reproducibility is reduced"
  fi
  [ $# -gt 0 ] && run bash -c "cd '$dest' && $*"
  return 0
}

manual() {
  log "  MANUAL: $1 ($2)"
  printf '%s|%s\n' "$1" "$2" >>"$LOG_DIR/manual.txt"
}

done_() { log "done: $(basename "$0" .sh)"; }
