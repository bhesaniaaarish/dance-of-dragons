#!/usr/bin/env bash
# Self-test for the review half. No network, no targets, throwaway directory.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); printf '  ok    %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf '  FAIL  %s\n' "$1"; }
step() { printf '\n%s\n' "$1"; }
expect_rc() { local want="$1" got="$2" label="$3"; [ "$want" = "$got" ] && ok "$label (rc=$got)" || bad "$label (want rc=$want, got $got)"; }

V="$HERE/validator.py"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/dod-review.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

step "1. assets present"
for f in references/review-00-doctrine.md references/review-01-roles.md \
         references/review-02-runbook.md references/review-03-ladder.md \
         references/review-04-operations.md references/review-05-target-finder.md \
         references/review-06-weakness-taxonomy.md references/review-07-expert-panel.md \
         references/review-08-invariant-hunting.md \
         scripts/review/vuln-finder.py assets/review/preamble.md \
         assets/review/finding-note.schema.json assets/review/ledger.sql \
         assets/review/report-template.md assets/review/cwe-index.csv assets/review/rc/discover.rc; do
  [ -f "$ROOT/$f" ] && ok "have $f" || bad "missing $f"
done
n_rc=$(ls "$ROOT"/assets/review/rc/*.rc 2>/dev/null | wc -l)
[ "$n_rc" = "7" ] && ok "seven resource scripts" || bad "expected 7 rc scripts, got $n_rc"

step "2. validator accepts a good message"
cat >"$TMP/good.txt" <<'EOF'
src/parse.c:118 reads a 16-bit length into an int and copies it with memcpy.

TOOL_RECEIPTS
TOOL: sed -n '110,125p' src/parse.c
EXIT: 0
BYTES: 412
TOOL: rg -n 'parse_len' src/
EXIT: 0
BYTES: 96
EOF
python3 "$V" "$TMP/good.txt" >/dev/null 2>&1
expect_rc 0 $? "good message accepted"

step "3. validator rejects"
printf 'no receipts here at all\n' >"$TMP/norec.txt"
python3 "$V" "$TMP/norec.txt" >/dev/null 2>&1
expect_rc 10 $? "no TOOL_RECEIPTS rejected"

cat >"$TMP/one.txt" <<'EOF'
TOOL_RECEIPTS
TOOL: rg -n foo src/
EXIT: 0
BYTES: 10
EOF
python3 "$V" "$TMP/one.txt" >/dev/null 2>&1
expect_rc 10 $? "single receipt rejected"

cat >"$TMP/off.txt" <<'EOF'
TOOL_RECEIPTS
TOOL: nmap -sV 127.0.0.1
EXIT: 0
BYTES: 10
TOOL: python3 -c 'print(1)'
EXIT: 0
BYTES: 2
EOF
python3 "$V" "$TMP/off.txt" >/dev/null 2>&1
expect_rc 10 $? "off-whitelist command rejected"

cat >"$TMP/zero.txt" <<'EOF'
TOOL_RECEIPTS
TOOL: rg -n zzzz src/
EXIT: 1
BYTES: 0
TOOL: rg -n foo src/
EXIT: 0
BYTES: 10
EOF
python3 "$V" "$TMP/zero.txt" >/dev/null 2>&1
expect_rc 10 $? "BYTES: 0 rejected"

cat >"$TMP/hedge.txt" <<'EOF'
This would typically be a problem.

TOOL_RECEIPTS
TOOL: rg -n foo src/
EXIT: 0
BYTES: 10
TOOL: sed -n '1,5p' src/a.c
EXIT: 0
BYTES: 20
EOF
python3 "$V" "$TMP/hedge.txt" >/dev/null 2>&1
expect_rc 10 $? "hedge verb rejected"

python3 - "$TMP/long.txt" <<'PY'
words = " ".join(["w"] * 401)
open(__import__("sys").argv[1], "w").write(
    words + "\n\nTOOL_RECEIPTS\nTOOL: rg -n foo src/\nEXIT: 0\nBYTES: 10\n"
    "TOOL: sed -n '1,5p' src/a.c\nEXIT: 0\nBYTES: 20\n")
PY
python3 "$V" "$TMP/long.txt" >/dev/null 2>&1
expect_rc 10 $? "prose over 400 words rejected"

python3 - "$TMP/buried.txt" <<'PY'
lead = " ".join(["w"] * 61)
open(__import__("sys").argv[1], "w").write(
    lead + "\n\nTOOL_RECEIPTS\nTOOL: rg -n foo src/\nEXIT: 0\nBYTES: 10\n"
    "TOOL: sed -n '1,5p' src/a.c\nEXIT: 0\nBYTES: 20\n")
PY
python3 "$V" "$TMP/buried.txt" >/dev/null 2>&1
expect_rc 10 $? "receipt buried after 60 prose tokens rejected"

step "4. schemas"
python3 - "$ROOT/assets/review/finding-note.schema.json" <<'PY'
import json, sys
s = json.load(open(sys.argv[1]))
need = {"id", "repo", "sha", "lens", "file", "line", "function", "flow",
        "breaks_at", "what_goes_wrong", "impact", "test", "reachability", "status"}
missing = need - set(s["required"])
assert not missing, missing
assert s["properties"]["flow"]["minItems"] == 2
print("schema ok")
PY
[ $? = 0 ] && ok "finding-note schema requires the note fields and a 2-hop flow" || bad "finding-note schema"

grep -q 'REVOKE UPDATE, DELETE' "$ROOT/assets/review/ledger.sql" && ok "ledger is append-only (REVOKE UPDATE, DELETE)" || bad "ledger.sql has no revoke"

step "5. engine"
mkdir -p "$TMP/demo/src"
cd "$TMP/demo" || exit 1
git init -q . 2>/dev/null
cat > src/a.c <<'CEOF'
#include <string.h>
#include <stdlib.h>
int parse(char *s) { char buf[16]; strcpy(buf, s); return atoi(s); }
CEOF
cat > src/b.py <<'PEOF'
def run(x):
    try:
        eval(x)
    except:
        pass
PEOF
git add -A >/dev/null 2>&1; git -c user.email=a@b -c user.name=a commit -qm init >/dev/null 2>&1
python3 "$HERE/vuln-finder.py" "$TMP/demo" --out "$TMP/out" --dracarys --forensic --learn >/dev/null 2>&1
[ $? = 0 ] && ok "vuln-finder --dracarys runs" || bad "vuln-finder --dracarys failed"
[ -f "$TMP/out/leads.md" ] && ok "leads.md written" || bad "leads.md missing"
grep -q '^## DRACARYS' "$TMP/out/leads.md" && ok "DRACARYS header present" || bad "no DRACARYS header"
grep -q 'strcpy-fixed-field' "$TMP/out/leads.md" && ok "strcpy lead found" || bad "strcpy lead missing"
grep -q 'swallowed-error' "$TMP/out/leads.md" && ok "swallowed-error lead found" || bad "swallowed-error lead missing"
grep -q 'CWE coverage' "$TMP/out/leads.md" && ok "CWE coverage section present" || bad "CWE coverage missing"
grep -q 'no CWE' "$TMP/out/leads.md" && ok "CWE-less leads kept" || bad "no CWE-less leads"
python3 - "$TMP/out/leads.json" <<'PY2'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["dracarys"] is True
assert d["cwe"]["taxonomy"] > 50
assert any(not L["cwe"] for L in d["leads"]), "no CWE-less rule kept"
assert d["forensic"] is not None
print("leads.json ok")
PY2
[ $? = 0 ] && ok "leads.json carries dracarys, CWE coverage and forensic" || bad "leads.json shape"
mkdir -p "$TMP/demo/tests"; printf 'void f(char *s){ char b[8]; strcpy(b, s); }\n' > "$TMP/demo/tests/t.c"
python3 "$HERE/vuln-finder.py" "$TMP/demo" --out "$TMP/out-noise" --dracarys >/dev/null 2>&1
grep -q 'tests/t.c' "$TMP/out-noise/leads.md" && bad "noise path not filtered by default" || ok "test paths filtered by default"
python3 "$HERE/vuln-finder.py" "$TMP/demo" --out "$TMP/out-all" --dracarys --all >/dev/null 2>&1
grep -q 'tests/t.c' "$TMP/out-all/leads.md" && ok "--all keeps test paths" || bad "--all did not keep test paths"
[ -f "$TMP/out/learning.md" ] && ok "learning.md written (--learn)" || bad "learning.md missing"
grep -q "uncovered CWEs" "$TMP/out/learning.md" && ok "learning.md lists uncovered CWEs" || bad "learning.md gap list missing"
cd - >/dev/null 2>&1 || exit 1

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" = "0" ]
