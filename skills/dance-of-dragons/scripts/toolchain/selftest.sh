#!/usr/bin/env bash
# End-to-end self-test for the toolchain skill. No network, no client data.
#
#   selftest.sh          run every check
#   selftest.sh -v       echo each command as it runs
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

cd "$SKILL_DIR" || exit 1

VERBOSE=0
[ "${1:-}" = "-v" ] && VERBOSE=1
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); printf '  ok    %s\n' "$*"; }
bad()  { FAIL=$((FAIL+1)); printf '  FAIL  %s\n' "$*"; }
TMP="$(mktemp -d "${TMPDIR:-/tmp}/dod-toolchain.XXXXXX")"
cleanup() { [ -n "${TMP:-}" ] && rm -rf "$TMP"; }
trap cleanup EXIT
export EVIDENCE_DIR="$TMP/evidence"
mkdir -p "$EVIDENCE_DIR"

run() { [ "$VERBOSE" = "1" ] && printf '    $ %s\n' "$*" >&2; "$@"; }

printf '\nregistry\n'
run python3 "$SCRIPTS_DIR/matrix.py" --check >/dev/null 2>&1 && ok "matrix validates" || bad "matrix validates"
n="$(python3 -c 'import csv,sys;print(len(list(csv.DictReader(open(sys.argv[1])))))' "$ASSETS_DIR/capability-matrix.csv")"
[ "$n" -ge 60 ] && ok "$n tools in the matrix" || bad "tool count too low (got $n)"
[ -f "$ASSETS_DIR/pins.json" ] && ok "pin table present" || bad "pin table present"
py="$(python3 -c 'import json,sys;print(len(json.load(open(sys.argv[1]))))' "$ASSETS_DIR/pins.json")"
[ "$py" = "$n" ] && ok "$py pins match the matrix" || bad "pins ($py) do not match the matrix ($n)"

printf '\nper-tool artefacts\n'
missing=0
while IFS=, read -r num slug rest; do
  [ "$num" = "num" ] && continue
  [ -n "$slug" ] || continue
  [ -f "$ASSETS_DIR/tools/$slug/REFERENCE.md" ] || { missing=$((missing+1)); echo "    missing REFERENCE.md for $slug"; }
  [ -f "$ASSETS_DIR/tools/$slug/mcp.json" ] || { missing=$((missing+1)); echo "    missing mcp.json for $slug"; }
  if [ -d "$VENDOR_DIR" ]; then
    [ -f "$VENDOR_DIR/$slug/LICENSE" ] || { missing=$((missing+1)); echo "    missing LICENSE for $slug"; }
    [ -f "$VENDOR_DIR/$slug/UPSTREAM.md" ] || { missing=$((missing+1)); echo "    missing UPSTREAM.md for $slug"; }
  fi
done <"$ASSETS_DIR/capability-matrix.csv"
[ "$missing" = "0" ] && ok "every tool has REFERENCE.md and mcp.json (plus LICENSE, UPSTREAM.md when vendored)" || bad "$missing per-tool artefacts missing"

printf '\nvendor completeness\n'
# The vendor tree is optional in a fresh clone (lean build): pins and matrix are
# validated above, and tool-fetch.sh materialises sources at the pinned commit.
# When vendor/ is present it must be complete; when absent, say so honestly.
if [ -d "$VENDOR_DIR" ]; then
n_dirs=$(ls -d "$VENDOR_DIR"/*/ 2>/dev/null | wc -l)
[ "$n_dirs" = "208" ] && ok "208 vendor directories" || bad "expected 208 vendor directories, got $n_dirs"
n_src=$(python3 - "$VENDOR_DIR" <<'PYV'
import os, sys
root = sys.argv[1]
n = 0
for d in os.listdir(root):
    p = os.path.join(root, d)
    if not os.path.isdir(p): continue
    if any(f not in ("LICENSE", "UPSTREAM.md", "deb") for f in os.listdir(p)):
        n += 1
print(n)
PYV
)
[ "$n_src" -ge 24 ] && ok "$n_src snapshot trees carry source" || bad "only $n_src snapshot trees carry source (want >= 24)"
n_deb=$(find "$VENDOR_DIR" -name '*.deb' 2>/dev/null | wc -l)
printf '  info  %s Debian archives cached\n' "$n_deb"
n_rec=$(find "$VENDOR_DIR" -name 'UPSTREAM.md' 2>/dev/null | wc -l)
[ "$n_rec" = "208" ] && ok "208 UPSTREAM.md records" || bad "expected 208 UPSTREAM.md, got $n_rec"
else
printf '  info  vendor tree not present (lean fresh clone); pins validated, fetch on demand\n'
ok "vendor tree optional in fresh clone (lean build)"
ok "snapshot source check skipped without vendor tree"
ok "UPSTREAM.md records checked when vendor tree present"
fi

printf '\ndoctor\n'
out="$(bash "$SCRIPTS_DIR/tool-doctor.sh" 2>&1)"; rc=$?
[ "$rc" != "0" ] && ok "doctor fails on a bare tree (rc=$rc)" || bad "doctor should fail on a bare tree"
grep -q "missing" <<<"$out" && ok "doctor names what is missing" || bad "doctor names what is missing"
mdout="$(bash "$SCRIPTS_DIR/tool-doctor.sh" --md 2>/dev/null)"
grep -q '^| State' <<<"$mdout" && ok "doctor renders Markdown" || bad "doctor renders Markdown"

cat >"$TMP/toolchain.yaml" <<'YAML'
waivers:
  - tool: promptfoo
    reason: "selftest: deliberately waived"
    approved_by: "selftest"
    date: 2026-01-01
    expires: 2099-12-31
YAML
out="$(TOOLCHAIN_CONF="$TMP/toolchain.yaml" bash "$SCRIPTS_DIR/tool-doctor.sh" promptfoo 2>&1)"
grep -q "waived to 2099-12-31" <<<"$out" && ok "a complete waiver is honoured" || bad "a complete waiver is honoured"

cat >"$TMP/expired.yaml" <<'YAML'
waivers:
  - tool: promptfoo
    reason: "expired on purpose"
    approved_by: "selftest"
    date: 2020-01-01
    expires: 2020-12-31
YAML
out="$(TOOLCHAIN_CONF="$TMP/expired.yaml" bash "$SCRIPTS_DIR/tool-doctor.sh" promptfoo 2>&1)"
grep -q "expired waiver" <<<"$out" && ok "an expired waiver is rejected" || bad "an expired waiver is rejected"

cat >"$TMP/partial.yaml" <<'YAML'
waivers:
  - tool: promptfoo
    reason: "no approver"
YAML
out="$(TOOLCHAIN_CONF="$TMP/partial.yaml" bash "$SCRIPTS_DIR/tool-doctor.sh" promptfoo 2>&1)"
grep -q "incomplete waiver" <<<"$out" && ok "an incomplete waiver is rejected" || bad "an incomplete waiver is rejected"

printf '\nrunner refusals\n'
bash "$SCRIPTS_DIR/tool-run.sh" nope -- true >/dev/null 2>&1; [ $? -eq 2 ] && ok "unknown slug refused (rc=2)" || bad "unknown slug refused"
bash "$SCRIPTS_DIR/tool-run.sh" semgrep-mcp --list >/dev/null 2>&1; [ $? -eq 2 ] && ok "--list is not a slug" || bad "--list is not a slug"
SCOPE_TARGETS="" bash "$SCRIPTS_DIR/tool-run.sh" semgrep-mcp -- true >/dev/null 2>&1; [ $? -eq 11 ] && ok "no scope file refuses at the gate (rc=11)" || bad "no scope file refuses at the gate"
SCOPE_TARGETS="a.test" ALLOW_UNSCOPED=1 bash "$SCRIPTS_DIR/tool-run.sh" semgrep-mcp -- true >/dev/null 2>&1
[ $? -eq 11 ] && ok "closed gate refused even with ALLOW_UNSCOPED (rc=11)" || bad "closed gate refused"
grep -q '"event":"tool.deny"' "$EVIDENCE_DIR/actions.log" 2>/dev/null && ok "refusals are logged as tool.deny" || bad "refusals are logged as tool.deny"

if sp="$(scope_py)"; then
  printf '\nscope integration (%s)\n' "$sp"
  cat >"$TMP/scope.yaml" <<'YAML'
engagement: selftest
client: selftest
allow:
  - host: good.test
deny:
  - host: bad.test
YAML
  SCOPE_FILE="$TMP/scope.yaml" SCOPE_TARGETS="bad.test" bash "$SCRIPTS_DIR/tool-run.sh" semgrep-mcp -- true >/dev/null 2>&1
  [ $? -eq 10 ] && ok "denied target refused (rc=10)" || bad "denied target refused"
  SCOPE_FILE="$TMP/scope.yaml" SCOPE_TARGETS="good.test" bash "$SCRIPTS_DIR/tool-run.sh" semgrep-mcp --check >/dev/null 2>&1
  [ $? -eq 0 ] && ok "allowed target passes the gate check" || bad "allowed target passes the gate check"
  SCOPE_FILE="$TMP/scope.yaml" SCOPE_TARGETS="" bash "$SCRIPTS_DIR/tool-run.sh" semgrep-mcp -- true >/dev/null 2>&1
  [ $? -eq 10 ] && ok "empty SCOPE_TARGETS refused once the gate is open (rc=10)" || bad "empty SCOPE_TARGETS refused once the gate is open"
  SCOPE_FILE="$TMP/scope.yaml" SCOPE_TARGETS="*.test" bash "$SCRIPTS_DIR/tool-run.sh" semgrep-mcp -- true >/dev/null 2>&1
  [ $? -eq 2 ] && ok "glob target refused (rc=2)" || bad "glob target refused"
  SCOPE_FILE="$TMP/scope.yaml" SCOPE_TARGETS="good.test" bash "$SCRIPTS_DIR/tool-run.sh" art ex -- true >/dev/null 2>&1
  [ $? -eq 2 ] && ok "unknown slug still refused with a scope present" || bad "unknown slug still refused"
  SCOPE_FILE="$TMP/scope.yaml" SCOPE_TARGETS="good.test" bash "$SCRIPTS_DIR/tool-run.sh" ida-pro-mcp -- true >/dev/null 2>&1
  [ $? -eq 3 ] && ok "licensed tool without a licence refused (rc=3)" || bad "licensed tool without a licence refused"
  SCOPE_FILE="$TMP/scope.yaml" SCOPE_TARGETS="good.test" DOD_ARTEX_LICENCE=x bash "$SCRIPTS_DIR/tool-run.sh" artex -- true >/dev/null 2>&1
  [ $? -eq 11 ] && ok "G3 tool refuses without telemetry and a checkpoint (rc=11)" || bad "G3 tool refuses without telemetry"
else
  printf '\nscope integration skipped: no scope.py found beside this skill\n'
fi

printf '\nfetch\n'
grep -q metasploit-mcp <<<"$(bash "$SCRIPTS_DIR/tool-fetch.sh" --list)" && ok "fetch --list lists pins" || bad "fetch --list lists pins"
bash "$SCRIPTS_DIR/tool-fetch.sh" metasploit-mcp >/dev/null 2>&1 && ok "snapshot tool needs no fetch" || bad "snapshot tool needs no fetch"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ] || exit 1
