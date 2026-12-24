#!/usr/bin/env bash
# Evidence handling: structured events, hash manifest, verification, sealed bundle.
#
#   evidence.sh record EVENT [k=v ...]
#   evidence.sh hash
#   evidence.sh verify
#   evidence.sh bundle
#   evidence.sh list
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

MANIFEST="$EVIDENCE_DIR/MANIFEST.sha256"

usage() {
  cat <<'USAGE'
usage: evidence.sh record EVENT [k=v ...]
       evidence.sh hash
       evidence.sh verify
       evidence.sh bundle
       evidence.sh list

record  append one JSONL line to actions.log
hash    write MANIFEST.sha256 over every file in the evidence directory
verify  recompute and report drift against MANIFEST.sha256.
        The ledger is append-only and is inside the manifest, so verifying writes one
        line and a second verify will report actions.log as changed. Verify once per
        seal, then re-hash if the ledger must keep growing.
bundle  write a sealed tar.gz containing the tree and the manifest
list    counts by directory
USAGE
}

cmd="${1:-}"
[ -n "$cmd" ] || { usage; exit 2; }
shift || true

case "$cmd" in
  -h|--help|help) usage; exit 0 ;;

  record)
    [ $# -ge 1 ] || { usage; exit 2; }
    EVENT="$1"
    shift
    need_evidence_dir
    action "$EVENT" "$@"
    printf '%s\n' "$EVENT"
    ;;

  hash)
    [ -d "$EVIDENCE_DIR" ] || die "no evidence directory: $EVIDENCE_DIR"
    # Log first: the manifest must cover the final state of actions.log.
    action evidence.hash "phase=start"
    TMP="$(mktemp)"
    find "$EVIDENCE_DIR" -type f ! -name 'MANIFEST.sha256' ! -path '*/.pids/*' -print0 \
      | sort -z \
      | while IFS= read -r -d '' f; do
          printf '%s  %s\n' "$(sha256_file "$f")" "${f#"$EVIDENCE_DIR"/}"
        done >"$TMP"
    mv "$TMP" "$MANIFEST"
    info "manifest: $MANIFEST ($(wc -l <"$MANIFEST" | tr -d ' ') files)"
    ;;

  verify)
    [ -f "$MANIFEST" ] || die "no manifest; run evidence.sh hash first"
    FAIL=0
    while IFS= read -r line; do
      [ -n "$line" ] || continue
      WANT="${line%%  *}"
      REL="${line#*  }"
      FILE="$EVIDENCE_DIR/$REL"
      if [ ! -f "$FILE" ]; then
        printf 'missing  %s\n' "$REL"
        FAIL=$((FAIL + 1))
        continue
      fi
      GOT="$(sha256_file "$FILE")"
      if [ "$GOT" != "$WANT" ]; then
        printf 'changed  %s\n' "$REL"
        FAIL=$((FAIL + 1))
      fi
    done <"$MANIFEST"
    NEW="$(find "$EVIDENCE_DIR" -type f ! -name 'MANIFEST.sha256' ! -path '*/.pids/*' \
      | sed "s|^$EVIDENCE_DIR/||" | sort)"
    while IFS= read -r rel; do
      [ -n "$rel" ] || continue
      grep -qF "  $rel" "$MANIFEST" || { printf 'added    %s\n' "$rel"; FAIL=$((FAIL + 1)); }
    done <<<"$NEW"
    if [ "$FAIL" -eq 0 ]; then
      info "verified: $(wc -l <"$MANIFEST" | tr -d ' ') files match the manifest"
      action evidence.verify "result=ok"
      exit 0
    fi
    warn "$FAIL file(s) differ from the manifest; record why before continuing"
    action evidence.verify "result=drift" "count=$FAIL"
    exit 1
    ;;

  bundle)
    [ -f "$MANIFEST" ] || die "hash the evidence before bundling"
    TS="$(date -u +%Y%m%dT%H%M%SZ)"
    NAME="evidence-${ENGAGEMENT:-engagement}-${TS}.tar.gz"
    OUT="$PWD/$NAME"
    tar -czf "$OUT" -C "$(dirname "$EVIDENCE_DIR")" "$(basename "$EVIDENCE_DIR")"
    info "bundle: $OUT"
    info "sha256: $(sha256_file "$OUT")"
    action evidence.bundle "file=$NAME" "sha256=$(sha256_file "$OUT")"
    ;;

  list)
    [ -d "$EVIDENCE_DIR" ] || die "no evidence directory: $EVIDENCE_DIR"
    for d in "$EVIDENCE_DIR"/*/; do
      [ -d "$d" ] || continue
      printf '%-14s %s files\n' "$(basename "$d")" "$(find "$d" -type f | wc -l | tr -d ' ')"
    done
    printf '%-14s %s files\n' "(root)" "$(find "$EVIDENCE_DIR" -maxdepth 1 -type f | wc -l | tr -d ' ')"
    ;;

  *) usage; exit 2 ;;
esac
