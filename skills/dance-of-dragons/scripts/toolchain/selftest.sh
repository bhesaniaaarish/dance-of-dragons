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
export DOD_TOOLS_DIR="$TMP/tools" TOOLS_DIR="$TMP/tools"
unset DOD_OFFLINE
mkdir -p "$EVIDENCE_DIR"

run() { [ "$VERBOSE" = "1" ] && printf '    $ %s\n' "$*" >&2; "$@"; }

printf '\nregistry\n'
run python3 "$SCRIPTS_DIR/matrix.py" --check >/dev/null 2>&1 && ok "matrix validates" || bad "matrix validates"
n="$(python3 -c 'import csv,sys;print(len(list(csv.DictReader(open(sys.argv[1])))))' "$ASSETS_DIR/capability-matrix.csv")"
[ "$n" -ge 60 ] && ok "$n tools in the matrix" || bad "tool count too low (got $n)"
[ -f "$ASSETS_DIR/pins.json" ] && ok "pin table present" || bad "pin table present"
py="$(python3 -c 'import json,sys;print(len(json.load(open(sys.argv[1]))))' "$ASSETS_DIR/pins.json")"
[ "$py" = "$n" ] && ok "$py pins match the matrix" || bad "pins ($py) do not match the matrix ($n)"

LEAN=0; [ -d "$VENDOR_DIR" ] || LEAN=1          # a copy without vendor/, as in the public repository

printf '\nper-tool artefacts\n'
missing="$(python3 - "$ASSETS_DIR" "$VENDOR_DIR" <<'PY2'
import csv, json, os, sys
assets, vendor = sys.argv[1], sys.argv[2]
rows = list(csv.DictReader(open(os.path.join(assets, "capability-matrix.csv"), encoding="utf-8")))
mcp = json.load(open(os.path.join(assets, "mcp.json"), encoding="utf-8"))
notices = open(os.path.join(vendor, "NOTICES.md"), encoding="utf-8").read() if os.path.isfile(os.path.join(vendor, "NOTICES.md")) else ""
bad = []
for r in rows:
    s = r["slug"]
    page = os.path.join(assets, "tools", r["module"] + ".md")
    if not os.path.isfile(page) or f'<a id="{s}"></a>' not in open(page, encoding="utf-8").read():
        bad.append(f"no section for {s} in tools/{r['module']}.md")
    if s not in mcp:
        bad.append(f"no mcp.json entry for {s}")
    if os.path.isdir(vendor) and f"| {s} |" not in notices:
        bad.append(f"{s} missing from NOTICES.md")
for b in bad:
    print("    " + b, file=sys.stderr)
print(len(bad))
PY2
)"
[ "$missing" = "0" ] && ok "every tool has a module section, an mcp.json entry and a NOTICES row" || bad "$missing per-tool artefacts missing"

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
bash "$SCRIPTS_DIR/tool-fetch.sh" metasploit-mcp >/dev/null 2>&1
[ $? -eq 3 ] && ok "excluded upstream is reported, not faked (rc=3)" || bad "excluded upstream is reported, not faked"
out="$(bash "$SCRIPTS_DIR/tool-fetch.sh" hydra 2>&1)"; rc=$?
{ [ "$rc" = "0" ] || grep -q "install" <<<"$out"; } && ok "distro package resolves to PATH or an install hint" || bad "distro package resolves to PATH or an install hint"
bash "$SCRIPTS_DIR/tool-fetch.sh" trivy >/dev/null 2>&1; rc=$?
[ "$rc" -eq 4 ] && ok "network refused by default (rc=4)" || bad "network refused by default (rc=$rc)"
bash "$SCRIPTS_DIR/tool-fetch.sh" artex >/dev/null 2>&1; rc=$?
[ "$rc" -eq 3 ] && ok "a local-only tool is never downloaded (rc=3)" || bad "a local-only tool is never downloaded (rc=$rc)"

printf '\nbundled sources\n'
if [ "$LEAN" = "1" ]; then
  printf '  note  no vendor/ in this copy: the 24 bundled sources are fetched when a tool is wanted\n'
else
LOCK_PY="$SCRIPTS_DIR/vendor-lock.py"
bash "$SCRIPTS_DIR/tool-fetch.sh" --verify-cache >/dev/null 2>&1 && ok "every bundled source matches its pin and digest" || bad "bundled sources fail verification"
small="$(python3 -c 'import json,sys;t=json.load(open(sys.argv[1]))["tools"];print(min(t,key=lambda k:t[k]["bytes"]))' "$VENDOR_DIR/VENDOR-LOCK.json")"
path="$(bash "$SCRIPTS_DIR/tool-fetch.sh" "$small" 2>/dev/null)"
[ -f "$path/UPSTREAM.md" ] && ok "$small unpacks offline and prints its path" || bad "$small unpacks offline"
[ "$(bash "$SCRIPTS_DIR/tool-fetch.sh" "$small" 2>/dev/null)" = "$path" ] && ok "a second unpack reuses the verified copy" || bad "a second unpack reuses the verified copy"
printf 'x\n' >>"$path/UPSTREAM.md"
bash "$SCRIPTS_DIR/tool-fetch.sh" "$small" >/dev/null 2>&1 && bad "an edited unpacked copy is caught" || ok "an edited unpacked copy is caught"
mkdir -p "$TMP/vendor/packs"; cp "$VENDOR_DIR/VENDOR-LOCK.json" "$TMP/vendor/"; cp "$VENDOR_DIR/packs/$small.tar.xz" "$TMP/vendor/packs/"
printf 'x' >>"$TMP/vendor/packs/$small.tar.xz"
st="$(VENDOR_DIR="$TMP/vendor" python3 "$LOCK_PY" state "$small" | cut -f3)"
[ "$st" = "tampered" ] && ok "an edited archive is caught (tampered)" || bad "an edited archive is caught (got $st)"
fi

printf '\nOS and AI/MCP coverage\n'
python3 - "$SKILL_DIR/assets/os-ai-coverage.csv" <<'PY3'
import csv, sys
rows = list(csv.DictReader(open(sys.argv[1], encoding="utf-8")))
targets = {r["platform_or_component"] for r in rows if r["surface"] == "os"}
assert {"iOS", "Android", "Windows", "Linux", "Unix-BSD", "macOS"} <= targets
assert {"MCP", "LLM-agent"} <= {r["platform_or_component"] for r in rows if r["surface"] == "ai"}
assert {r["status"] for r in rows} == {"not-assessed"}
binary = [r for r in rows if r["surface"] == "binary"]
assert len(binary) == 1 and all(x in binary[0]["platform_or_component"] for x in ("APK", "IPA", "EXE", "ELF", "Mach-O"))
PY3
[ "$?" -eq 0 ] && ok "platform and AI/MCP coverage is explicit and unassessed by default" || bad "platform and AI/MCP coverage is explicit"
[ -s "$SKILL_DIR/references/os-ai-toolchain.md" ] && ok "OS/AI toolchain guidance is present" || bad "OS/AI toolchain guidance is present"

printf '\nautopilot seal\n'
printf '# empty\n' >"$TMP/empty.plan"
EVIDENCE_DIR="$TMP/seal" bash "$SCRIPTS_DIR/autopilot.sh" run --plan "$TMP/empty.plan" >/dev/null 2>&1; rc=$?
[ "$rc" = "0" ] && [ -s "$TMP/seal/MANIFEST.sha256" ] && ok "autopilot seals the evidence bundle" || bad "autopilot seals the evidence bundle (rc=$rc)"
(cd "$TMP/seal" && sha256sum -c MANIFEST.sha256 >/dev/null 2>&1) && ok "the sealed manifest verifies" || bad "the sealed manifest verifies"

printf "\ndescription\n"
desc=$(sed -n 's/^description: "\(.*\)"$/\1/p' "$SKILL_DIR/SKILL.md" | head -1)
[ "${#desc}" -le 1024 ] && ok "description is within 1024 characters (${#desc})" || bad "description is ${#desc} characters (limit 1024)"
miss=""
for t in iOS Android Windows Linux macOS firmware APK IPA EXE MCP; do
  case "$desc" in *"$t"*) ;; *) miss="$miss $t" ;; esac
done
[ -z "$miss" ] && ok "description names all ten new targets" || bad "description misses:$miss"

printf '\nfusion\n'
mkdir -p "$TMP/src"; printf 'import os\nos.system(x)\n' > "$TMP/src/a.py"
printf '{"results":[{"test_id":"B605","issue_cwe":{"id":78},"filename":"a.py","line_number":2,"issue_text":"shell"}]}' > "$TMP/b.json"
printf '{"runs":[{"tool":{"driver":{"name":"CodeQL","rules":[{"id":"py/command-line-injection","properties":{"tags":["external/cwe/cwe-078"]}}]}},"results":[{"ruleId":"py/command-line-injection","message":{"text":"command"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.py"},"region":{"startLine":2}}}]},{"ruleId":"x","message":{"text":"out"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"../../etc/passwd"},"region":{"startLine":1}}}]}]}]}' > "$TMP/c.sarif"
out="$(python3 "$SCRIPTS_DIR/fuse.py" merge "$TMP/b.json" "$TMP/c.sarif" --root "$TMP/src" 2>&1)"
case "$out" in *"2 results became 1 rows; 1 outside"*medium*) ok "two methods on one line become one row; a path outside is dropped" ;; *) bad "fuse merge: $out" ;; esac
python3 "$SCRIPTS_DIR/fuse.py" registry >/dev/null && ok "no two tools share a number or a slug" || bad "registry collisions"
python3 "$SCRIPTS_DIR/fuse.py" pick --repo "$TMP/src" --want CWE-78 | grep "data-flow" >/dev/null && ok "pick prefers a method that has not spoken" || bad "fuse pick"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ] || exit 1
