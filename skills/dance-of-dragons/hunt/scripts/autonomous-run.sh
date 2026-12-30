#!/usr/bin/env bash
# Local-only orchestration. Does not execute target code or contact networks.
set -euo pipefail
if [[ $# -lt 1 ]]; then echo "usage: $0 REPOSITORY [OUTPUT_DIR]" >&2; exit 2; fi
repo="$(realpath "$1")"
out="${2:-${repo}-autonomous}"
[[ -d "$repo" ]] || { echo "not a directory: $repo" >&2; exit 2; }
mkdir -p "$out"
base="$(cd "$(dirname "$0")" && pwd)"
python3 "$base/vuln-finder.py" scan "$repo" --all --out "$out/classic"
python3 "$base/autonomous.py" scan "$repo" --out "$out/autonomous"
python3 "$base/autonomous.py" verify "$out/autonomous/autonomous-manifest.json" > "$out/provenance-verification.json"
python3 "$base/dragon.py" "$repo" --out "$out/hunt" || true
printf 'Reports: %s/hunt/dragon.md, %s/classic and %s/autonomous\n' "$out" "$out" "$out"
printf 'All outputs are candidate leads until independently verified.\n'
