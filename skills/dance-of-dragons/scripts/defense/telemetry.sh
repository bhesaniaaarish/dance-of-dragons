#!/usr/bin/env bash
# Capture telemetry for the engagement: pcap, journal slice, action log.
#
#   telemetry.sh start | stop [--force] | status
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

TEL_DIR="${EVIDENCE_DIR}/telemetry"
PID_DIR="${TEL_DIR}/.pids"

usage() {
  cat <<'USAGE'
usage: telemetry.sh start
       telemetry.sh stop [--force]
       telemetry.sh status

start   begin pcap (needs CAP_NET_RAW) and note the journal cursor
stop    close the pcap and write a journal slice for the capture window
status  show what is running and where the files are
USAGE
}

running() {
  local pidfile="$1"
  [ -f "$pidfile" ] || return 1
  local pid
  pid="$(cat "$pidfile" 2>/dev/null || true)"
  [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null
}

cmd="${1:-}"
[ -n "$cmd" ] || { usage; exit 2; }
shift || true

case "$cmd" in
  -h|--help|help) usage; exit 0 ;;

  start)
    need_evidence_dir
    mkdir -p "$TEL_DIR" "$PID_DIR"
    TS="$(date -u +%Y%m%dT%H%M%SZ)"
    json_write "$TEL_DIR/session.json" "started=$(now_utc)" "engagement=${ENGAGEMENT:-unknown}" "ts=$TS"
    action telemetry.start "ts=$TS"

    if have tcpdump; then
      if tcpdump -D >/dev/null 2>&1; then
        IFACE="${TEL_IFACE:-any}"
        tcpdump -i "$IFACE" -U -w "$TEL_DIR/${TS}.pcap" >/dev/null 2>&1 &
        printf '%s\n' "$!" >"$PID_DIR/tcpdump.pid"
        info "pcap -> $TEL_DIR/${TS}.pcap (iface $IFACE)"
      else
        warn "tcpdump needs CAP_NET_RAW or root; capture skipped"
      fi
    else
      warn "tcpdump not installed; capture skipped"
    fi

    if have journalctl && journalctl -n0 >/dev/null 2>&1; then
      journalctl -n0 -o short-iso --no-pager 2>/dev/null | tail -n1 >"$TEL_DIR/.journal_cursor" || true
      info "journal cursor recorded"
    else
      warn "journalctl not usable; journal slice will be skipped"
    fi

    info "telemetry started at $(now_utc)"
    ;;

  stop)
    FORCE=0
    [ "${1:-}" = "--force" ] && FORCE=1
    TS="$(date -u +%Y%m%dT%H%M%SZ)"
    if running "$PID_DIR/tcpdump.pid"; then
      PID="$(cat "$PID_DIR/tcpdump.pid")"
      kill -TERM "$PID" 2>/dev/null || true
      for _ in 1 2 3 4 5 6 7 8 9 10; do
        kill -0 "$PID" 2>/dev/null || break
        sleep 0.2
      done
      if kill -0 "$PID" 2>/dev/null; then
        [ "$FORCE" = "1" ] && kill -KILL "$PID" 2>/dev/null || warn "tcpdump still running (pid $PID); use --force"
      fi
      rm -f "$PID_DIR/tcpdump.pid"
      info "pcap closed"
    else
      info "no pcap process to stop"
    fi

    if [ -f "$TEL_DIR/.journal_cursor" ] && have journalctl; then
      SINCE="$(json_get "$TEL_DIR/session.json" started 2>/dev/null || true)"
      [ -n "$SINCE" ] || SINCE="-1 hour"
      journalctl -o short-iso --no-pager --since "$SINCE" >"$TEL_DIR/${TS}.journal" 2>/dev/null \
        && info "journal slice -> $TEL_DIR/${TS}.journal" \
        || warn "journal slice unavailable"
    fi

    action telemetry.stop "ts=$TS"
    for f in "$TEL_DIR"/*.pcap "$TEL_DIR"/*.journal; do
      [ -e "$f" ] || continue
      info "  $(basename "$f") $(wc -c <"$f" | tr -d ' ') bytes"
    done
    ;;

  status)
    if running "$PID_DIR/tcpdump.pid"; then
      info "pcap: running (pid $(cat "$PID_DIR/tcpdump.pid"))"
    else
      info "pcap: not running"
    fi
    if [ -f "$TEL_DIR/session.json" ]; then
      info "session started: $(json_get "$TEL_DIR/session.json" started || echo unknown)"
    else
      info "session: none"
    fi
    if [ -d "$TEL_DIR" ]; then
      find "$TEL_DIR" -maxdepth 1 -type f ! -name '.*' -printf '  %f\n' 2>/dev/null || true
    fi
    ;;

  *) usage; exit 2 ;;
esac
