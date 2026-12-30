#!/usr/bin/env bash
# End-to-end exercise of the skill in a throwaway directory.
#
#   selftest.sh [-v]
#
# Creates a temporary engagement, runs every non-destructive script, asserts the
# expected outcomes, and removes the directory. Exit non-zero on first failure.
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

VERBOSE=0
[ "${1:-}" = "-v" ] && VERBOSE=1

PASS=0
FAIL=0
TMP="$(mktemp -d "${TMPDIR:-/tmp}/dod-selftest.XXXXXX")"
cleanup_tmp() { [ -n "${TMP:-}" ] && rm -rf "$TMP"; }
trap cleanup_tmp EXIT

ok()   { PASS=$((PASS + 1)); printf '  ok    %s\n' "$1"; }
bad()  { FAIL=$((FAIL + 1)); printf '  FAIL  %s\n' "$1"; }
step() { printf '\n%s\n' "$1"; }

expect_rc() {
  local want="$1" got="$2" label="$3"
  if [ "$want" = "$got" ]; then ok "$label (rc=$got)"; else bad "$label (want rc=$want, got $got)"; fi
}

export EVIDENCE_DIR="$TMP/evidence"
export SCOPE_FILE="$TMP/scope.yaml"
export ENGAGEMENT="selftest"

step "1. doctor"
bash "$SCRIPTS_DIR/doctor.sh" --quiet >/dev/null 2>&1
expect_rc 0 $? "required tooling present"

step "2. scope lifecycle"
bash "$SCRIPTS_DIR/scope-init.sh" acme selftest >/dev/null 2>&1
expect_rc 0 $? "scope-init writes a scope file"
[ -f "$SCOPE_FILE" ] && ok "scope file exists" || bad "scope file missing"

python3 - "$SCOPE_FILE" <<'PY'
import sys
path = sys.argv[1]
text = open(path, encoding="utf-8").read()
text = text.replace("allow:\n  - host: api.example.test",
                    "allow:\n  - host: api.example.test\n  - host: 10.20.0.0/24")
open(path, "w", encoding="utf-8").write(text)
PY

python3 "$SCRIPTS_DIR/scope.py" --scope "$SCOPE_FILE" validate >/dev/null 2>&1
expect_rc 0 $? "scope validates"

python3 "$SCRIPTS_DIR/scope.py" --scope "$SCOPE_FILE" check api.example.test >/dev/null 2>&1
expect_rc 0 $? "in-scope host allowed"

python3 "$SCRIPTS_DIR/scope.py" --scope "$SCOPE_FILE" check not-in-scope.test >/dev/null 2>&1
expect_rc 10 $? "out-of-scope host denied"

printf 'api.example.test\nout-of-scope.test\n' | python3 "$SCRIPTS_DIR/scope.py" \
  --scope "$SCOPE_FILE" filter >"$TMP/filtered.txt" 2>/dev/null
if grep -q '^api.example.test$' "$TMP/filtered.txt" && ! grep -q 'out-of-scope' "$TMP/filtered.txt"; then
  ok "filter keeps only allowed targets"
else
  bad "filter output wrong"
fi

step "2b. deny parsing"
cat >"$TMP/deny.yaml" <<'YAML'
engagement: deny-regression
client: selftest
authorised_by: selftest
allow:
  - host: "*.example"
deny:
  - payments.example
  - "*.client.example"
YAML
python3 "$SCRIPTS_DIR/scope.py" --scope "$TMP/deny.yaml" validate >/dev/null 2>&1
expect_rc 0 $? "deny scope validates"
python3 "$SCRIPTS_DIR/scope.py" --scope "$TMP/deny.yaml" check payments.example >/dev/null 2>&1
expect_rc 10 $? "exact deny host is denied"
python3 "$SCRIPTS_DIR/scope.py" --scope "$TMP/deny.yaml" check x.client.example >/dev/null 2>&1
expect_rc 10 $? "quoted wildcard deny is denied"
cat >"$TMP/deny-bad.yaml" <<'YAML'
engagement: deny-regression
client: selftest
authorised_by: selftest
allow:
  - host: "*.example"
deny:
  - "not a host!!"
YAML
python3 "$SCRIPTS_DIR/scope.py" --scope "$TMP/deny-bad.yaml" validate >/dev/null 2>&1
expect_rc 11 $? "malformed deny entry is rejected"
cat >"$TMP/deny-cidr.yaml" <<'YAML'
engagement: deny-regression
client: selftest
authorised_by: selftest
allow:
  - host: "*.example"
deny:
  - cidr: 10.0.0.0/99
YAML
python3 "$SCRIPTS_DIR/scope.py" --scope "$TMP/deny-cidr.yaml" validate >/dev/null 2>&1
expect_rc 11 $? "bad deny cidr is rejected"

step "3. guard"
bash "$SCRIPTS_DIR/scope-guard.sh" check api.example.test >/dev/null 2>&1
expect_rc 0 $? "guard check allows"
bash "$SCRIPTS_DIR/scope-guard.sh" check out-of-scope.test >/dev/null 2>&1
expect_rc 10 $? "guard check denies"
SCOPE_TARGETS="out-of-scope.test" bash "$SCRIPTS_DIR/scope-guard.sh" exec -- true >/dev/null 2>&1
expect_rc 10 $? "guard exec refuses out-of-scope command"
SCOPE_TARGETS="api.example.test" bash "$SCRIPTS_DIR/scope-guard.sh" exec -- true >/dev/null 2>&1
expect_rc 0 $? "guard exec runs in-scope command"
[ -f "$EVIDENCE_DIR/scope.log" ] && ok "scope decisions logged" || bad "scope.log missing"

step "4. checkpoint and burn-down"
bash "$SCRIPTS_DIR/checkpoint.sh" init --window 2d >/dev/null 2>&1
expect_rc 0 $? "checkpoint init"
bash "$SCRIPTS_DIR/checkpoint.sh" phase baseline >/dev/null 2>&1
bash "$SCRIPTS_DIR/checkpoint.sh" require baseline >/dev/null 2>&1
expect_rc 0 $? "require passes for a recorded phase"
bash "$SCRIPTS_DIR/checkpoint.sh" require restore >/dev/null 2>&1
expect_rc 1 $? "require blocks an unrecorded phase"
bash "$SCRIPTS_DIR/checkpoint.sh" status >/dev/null 2>&1
expect_rc 0 $? "status reports remaining time"

step "5. findings"
bash "$SCRIPTS_DIR/finding.sh" new --title "Missing object authorisation" \
  --asset api.example.test --category api1-bola --severity high >/dev/null 2>&1
expect_rc 0 $? "finding created"
FID="$(find "$EVIDENCE_DIR/findings" -maxdepth 1 -type d -name 'F-*' -printf '%f\n' | head -n1)"
[ -n "$FID" ] && ok "finding id assigned ($FID)" || bad "no finding id"
echo "request" >"$EVIDENCE_DIR/findings/$FID/repro/request.http"
bash "$SCRIPTS_DIR/finding.sh" update "$FID" --add-evidence "repro/request.http" >/dev/null 2>&1
bash "$SCRIPTS_DIR/finding.sh" validate >/dev/null 2>&1
expect_rc 0 $? "finding validates with evidence"
bash "$SCRIPTS_DIR/finding.sh" new --title "Missing object authorisation" \
  --asset api.example.test --category api1-bola --severity high >/dev/null 2>&1
python3 "$SCRIPTS_DIR/dedupe.py" --dir "$EVIDENCE_DIR/findings" --check >/dev/null 2>&1
expect_rc 1 $? "duplicate detected"
python3 "$SCRIPTS_DIR/dedupe.py" --dir "$EVIDENCE_DIR/findings" --apply >/dev/null 2>&1
expect_rc 0 $? "duplicate collapsed"
python3 "$SCRIPTS_DIR/dedupe.py" --dir "$EVIDENCE_DIR/findings" --check >/dev/null 2>&1
expect_rc 0 $? "no duplicates remain"

step "6. scoring"
SCORE="$(python3 "$SCRIPTS_DIR/score.py" --vector 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' 2>/dev/null)"
case "$SCORE" in
  *'"base_score": 9.8'*) ok "CVSS vector scores 9.8" ;;
  *) bad "CVSS scoring wrong: $SCORE" ;;
esac
python3 "$SCRIPTS_DIR/score.py" --dir "$EVIDENCE_DIR/findings" >/dev/null 2>&1
expect_rc 0 $? "score table renders"

step "7. evidence"
bash "$SCRIPTS_DIR/evidence.sh" record selftest.run "note=selftest" >/dev/null 2>&1
expect_rc 0 $? "event recorded"
bash "$SCRIPTS_DIR/evidence.sh" hash >/dev/null 2>&1
expect_rc 0 $? "manifest written"
bash "$SCRIPTS_DIR/evidence.sh" verify >/dev/null 2>&1
expect_rc 0 $? "manifest verifies"
echo "tamper" >>"$EVIDENCE_DIR/actions.log"
bash "$SCRIPTS_DIR/evidence.sh" verify >/dev/null 2>&1
expect_rc 1 $? "tamper detected"
bash "$SCRIPTS_DIR/evidence.sh" hash >/dev/null 2>&1

step "8. report"
bash "$SCRIPTS_DIR/report.sh" init Acme selftest >/dev/null 2>&1
bash "$SCRIPTS_DIR/report.sh" build >/dev/null 2>&1
expect_rc 0 $? "report builds"
if [ -s "$EVIDENCE_DIR/report.md" ] && grep -q "$FID" "$EVIDENCE_DIR/report.md"; then
  ok "report contains the finding"
else
  bad "report missing the finding"
fi

step "9. teardown"
bash "$SCRIPTS_DIR/cleanup.sh" --check >/dev/null 2>&1
expect_rc 0 $? "cleanup check passes on a clean tree"

step "10. reference names"
short=$(grep -rnoE '(^|[^A-Za-z0-9_-])[0-9]{2}-[a-z0-9-]+\.md' "$SKILL_DIR/references" "$SKILL_DIR/assets/defense/asset-selector.md" 2>/dev/null | grep -vE 'defense-[0-9]|forge-[0-9]|toolchain-[0-9]|review-[0-9]' | wc -l | tr -d ' ')
[ "$short" = "0" ] && ok "no short reference name is left" || bad "$short short reference name(s) left"
missing=0
for f in $(grep -rhoE '(defense|forge|toolchain)-[0-9]{2}-[a-z0-9-]+\.md' "$SKILL_DIR/references" "$SKILL_DIR/assets/defense/asset-selector.md" 2>/dev/null | sort -u); do
  [ -f "$SKILL_DIR/references/$f" ] || missing=$((missing + 1))
done
[ "$missing" = "0" ] && ok "every reference name resolves to a file" || bad "$missing reference name(s) do not resolve"

step "description"
desc=$(sed -n 's/^description: "\(.*\)"$/\1/p' "$SKILL_DIR/SKILL.md" | head -1)
[ "${#desc}" -le 1024 ] && ok "description is within 1024 characters (${#desc})" || bad "description is ${#desc} characters (limit 1024)"
miss=""
for t in iOS Android Windows Linux macOS firmware APK IPA EXE MCP; do
  case "$desc" in *"$t"*) ;; *) miss="$miss $t" ;; esac
done
[ -z "$miss" ] && ok "description names all ten new targets" || bad "description misses:$miss"

printf '\nadvisor\n'
A="$TMP/advisor"; mkdir -p "$A/findings"
cat > "$A/findings/a.json" <<'J'
{"id":"F-1","title":"SQL injection","asset":"a.example.test","category":"injection","severity":"high","cvss":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","remediation":"use parameters","status":"open"}
J
out="$(python3 "$SCRIPTS_DIR/advisor.py" check --dir "$A" 2>&1)"; rc=$?
[ "$rc" = "1" ] && case "$out" in *"9.8 (critical)"*) ok "advisor sees a severity that does not fit its vector" ;; *) bad "advisor severity check" ;; esac || bad "advisor check exit code (rc=$rc)"
case "$out" in *"no evidence"*) ok "advisor sees a finding without evidence" ;; *) bad "advisor evidence check" ;; esac
out="$(python3 "$SCRIPTS_DIR/advisor.py" plan --dir "$A")"; [ "${out%1 root causes}" != "$out" ] && ok "advisor plans one fix for each root cause" || bad "advisor plan"
python3 "$SCRIPTS_DIR/advisor.py" next --dir "$A" | grep "^scope" >/dev/null && ok "advisor starts with the scope" || bad "advisor next"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$VERBOSE" = "1" ] && printf 'workdir was %s\n' "$TMP"
[ "$FAIL" -eq 0 ]
