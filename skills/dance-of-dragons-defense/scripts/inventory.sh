#!/usr/bin/env bash
# Build the asset inventory as JSONL. Every entry is scope-checked first.
#
#   inventory.sh hosts [--source active|passive|manual]
#   inventory.sh ports HOST --ports 22,443,8000-8010 [--timeout 2]
#   inventory.sh endpoints --from openapi.json
#   inventory.sh identities        # reads JSON objects on stdin
#   inventory.sh show
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

INV_DIR="${EVIDENCE_DIR}/inventory"
SCOPE_FILE="${SCOPE_FILE:-$PWD/scope.yaml}"

usage() {
  cat <<'USAGE'
usage: inventory.sh hosts [--source S]      read hostnames on stdin, resolve, record
       inventory.sh ports HOST --ports LIST  TCP connect scan of LIST, record state
       inventory.sh endpoints --from FILE    parse an OpenAPI document into endpoints
       inventory.sh identities               append JSON objects read on stdin
       inventory.sh show                     counts per inventory file

Every host is checked against the scope file before it is recorded or scanned.
Out-of-scope hosts are dropped with a note on stderr.
USAGE
}

need_evidence_dir
mkdir -p "$INV_DIR"

in_scope() {
  # prints the target if allowed, nothing if not
  printf '%s\n' "$1" | python3 "$SCRIPTS_DIR/scope.py" --scope "$SCOPE_FILE" filter 2>/dev/null
}

cmd="${1:-}"
[ -n "$cmd" ] || { usage; exit 2; }
shift || true

case "$cmd" in
  -h|--help|help) usage; exit 0 ;;

  hosts)
    SOURCE="active"
    while [ $# -gt 0 ]; do
      case "$1" in
        --source) SOURCE="${2:-active}"; shift 2 ;;
        *) die "unknown argument: $1" 2 ;;
      esac
    done
    COUNT=0
    while IFS= read -r host; do
      host="$(printf '%s' "$host" | tr -d '\r' | sed 's/[[:space:]]*$//')"
      [ -n "$host" ] || continue
      case "$host" in \#*) continue ;; esac
      ALLOWED="$(in_scope "$host")"
      if [ -z "$ALLOWED" ]; then
        warn "out of scope, not recorded: $host"
        continue
      fi
      ADDDRS="$(python3 - "$host" <<'PY'
import socket, sys
host = sys.argv[1]
try:
    infos = socket.getaddrinfo(host, None)
except OSError:
    print("")
    raise SystemExit
seen = []
for info in infos:
    addr = info[4][0]
    if addr not in seen:
        seen.append(addr)
print(" ".join(seen))
PY
)"
      printf '{"ts":"%s","host":"%s","addrs":"%s","source":"%s","verified":%s}\n' \
        "$(now_utc)" "$host" "$ADDDRS" "$SOURCE" \
        "$([ -n "$ADDDRS" ] && echo true || echo false)" >>"$INV_DIR/hosts.jsonl"
      COUNT=$((COUNT + 1))
    done
    action inventory.hosts "count=$COUNT" "source=$SOURCE"
    info "recorded $COUNT host(s) in $INV_DIR/hosts.jsonl"
    ;;

  ports)
    HOST="${1:-}"
    [ -n "$HOST" ] || { usage; exit 2; }
    shift
    PORTS=""
    TIMEOUT="2"
    while [ $# -gt 0 ]; do
      case "$1" in
        --ports) PORTS="${2:-}"; shift 2 ;;
        --timeout) TIMEOUT="${2:-2}"; shift 2 ;;
        *) die "unknown argument: $1" 2 ;;
      esac
    done
    [ -n "$PORTS" ] || die "--ports is required (e.g. 22,80,443,8000-8010)" 2
    ALLOWED="$(in_scope "$HOST")"
    [ -n "$ALLOWED" ] || die "out of scope: $HOST" 10
    python3 - "$HOST" "$PORTS" "$TIMEOUT" "$INV_DIR/ports.jsonl" <<'PY'
import json, socket, sys, time
host, spec, timeout, out = sys.argv[1], sys.argv[2], float(sys.argv[3]), sys.argv[4]
ports = []
for item in spec.split(","):
    item = item.strip()
    if "-" in item:
        low, _, high = item.partition("-")
        ports.extend(range(int(low), int(high) + 1))
    elif item:
        ports.append(int(item))
ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
try:
    addr = socket.gethostbyname(host)
except OSError:
    addr = ""
with open(out, "a", encoding="utf-8") as fh:
    for port in ports:
        state, banner = "closed", ""
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                state = "open"
                try:
                    sock.settimeout(0.5)
                    banner = sock.recv(128).decode("utf-8", "replace").strip()
                except OSError:
                    banner = ""
        except (ConnectionRefusedError, socket.timeout, OSError):
            state = "closed"
        fh.write(json.dumps({"ts": ts, "host": host, "addr": addr, "port": port,
                             "proto": "tcp", "state": state, "banner": banner}) + "\n")
print(f"scanned {len(ports)} port(s) on {host}")
PY
    action inventory.ports "host=$HOST" "ports=$PORTS"
    ;;

  endpoints)
    FROM=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --from) FROM="${2:-}"; shift 2 ;;
        *) die "unknown argument: $1" 2 ;;
      esac
    done
    [ -f "$FROM" ] || die "--from needs a readable OpenAPI file" 2
    python3 - "$FROM" "$INV_DIR/endpoints.jsonl" <<'PY'
import json, sys, time
src, out = sys.argv[1], sys.argv[2]
doc = json.load(open(src, encoding="utf-8"))
base = ""
for server in doc.get("servers", []) or []:
    if server.get("url"):
        base = server["url"].rstrip("/")
        break
ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
count = 0
with open(out, "a", encoding="utf-8") as fh:
    for path, methods in (doc.get("paths") or {}).items():
        for method, spec in methods.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete", "head", "options"):
                continue
            security = spec.get("security", doc.get("security") or [])
            auth = "none"
            if security:
                names = list(security[0].keys()) if isinstance(security[0], dict) else []
                auth = names[0] if names else "unknown"
            fh.write(json.dumps({"ts": ts, "origin": base, "method": method.upper(),
                                 "path": path, "auth": auth, "source": "openapi"}) + "\n")
            count += 1
print(f"recorded {count} endpoint(s)")
PY
    action inventory.endpoints "from=$FROM"
    ;;

  identities)
    n=0
    while IFS= read -r line; do
      case "$line" in
        \{*) printf '%s\n' "$line" >>"$INV_DIR/identities.jsonl"; n=$((n + 1)) ;;
      esac
    done
    action inventory.identities "count=$n"
    info "recorded $n identit(ies)"
    ;;

  show)
    for f in "$INV_DIR"/*.jsonl; do
      [ -e "$f" ] || continue
      printf '%-18s %s lines\n' "$(basename "$f")" "$(wc -l <"$f" | tr -d ' ')"
    done
    ;;

  *) usage; exit 2 ;;
esac
