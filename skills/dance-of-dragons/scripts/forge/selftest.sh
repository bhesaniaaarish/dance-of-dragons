#!/usr/bin/env bash
# End-to-end exercise of the forge skill in a throwaway project.
#
#   selftest.sh [-v]
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

VERBOSE=0
[ "${1:-}" = "-v" ] && VERBOSE=1

PASS=0
FAIL=0
TMP="$(mktemp -d "${TMPDIR:-/tmp}/forge-selftest.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

ok()  { PASS=$((PASS + 1)); printf '  ok    %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf '  FAIL  %s\n' "$1"; }
step() { printf '\n%s\n' "$1"; }
expect_rc() {
  local want="$1" got="$2" label="$3"
  if [ "$want" = "$got" ]; then ok "$label (rc=$got)"; else bad "$label (want $want, got $got)"; fi
}

step "1. doctor"
bash "$SCRIPTS_DIR/doctor.sh" --quiet >/dev/null 2>&1
RC=$?
if [ "$RC" -le 1 ]; then ok "doctor runs (rc=$RC)"; else bad "doctor failed to run (rc=$RC)"; fi

step "2. harness lint"
cat >"$TMP/good.c" <<'C'
#include <stddef.h>
#include <stdint.h>
int parse_thing(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8 || size > (1u << 20)) return 0;
    parse_thing(data, size);
    return 0;
}
C
cat >"$TMP/bad.c" <<'C'
#include <stdlib.h>
#include <time.h>
int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned int size) {
    srand(time(NULL));
    char buf[16];
    strcpy(buf, (const char *)data);
    return 0;
}
C
python3 "$SCRIPTS_DIR/harness-lint.py" "$TMP/good.c" --quiet >/dev/null 2>&1
expect_rc 0 $? "clean harness passes"
python3 "$SCRIPTS_DIR/harness-lint.py" "$TMP/bad.c" --quiet >/dev/null 2>&1
expect_rc 1 $? "flawed harness fails"
COUNT="$(python3 "$SCRIPTS_DIR/harness-lint.py" "$TMP/bad.c" --json 2>/dev/null \
  | python3 -c 'import json,sys;print(len(json.load(sys.stdin)["findings"]))')"
if [ "${COUNT:-0}" -ge 3 ]; then ok "bad harness reports $COUNT findings"; else bad "lint found only $COUNT issues"; fi

step "3. scaffold"
OUT_DIR="$TMP/fuzz" bash "$SCRIPTS_DIR/forge-init.sh" c parse_thing "$TMP/good.c" >/dev/null 2>&1
expect_rc 0 $? "forge-init scaffolds"
for f in "$TMP/fuzz/parse_thing_fuzz.c" "$TMP/fuzz/parse_thing.dict" "$TMP/fuzz/ANALYSIS.md" \
         "$TMP/fuzz/README.md" "$TMP/fuzz/Dockerfile.fuzz" "$TMP/fuzz/env.sh"; do
  [ -f "$f" ] && ok "created $(basename "$f")" || bad "missing $(basename "$f")"
done
[ -d "$TMP/fuzz/corpus" ] && ok "corpus directory" || bad "corpus directory missing"
python3 "$SCRIPTS_DIR/harness-lint.py" "$TMP/fuzz/parse_thing_fuzz.c" --quiet >/dev/null 2>&1
expect_rc 0 $? "scaffolded harness lints clean"
OUT_DIR="$TMP/fuzz" bash "$SCRIPTS_DIR/forge-init.sh" c parse_thing "$TMP/good.c" >/dev/null 2>&1
expect_rc 1 $? "scaffold refuses to overwrite"

step "4. dictionary"
printf 'MAGIC PARS version records trailer checksum header footer\n' >"$TMP/seed.txt"
python3 "$SCRIPTS_DIR/dict-build.py" "$TMP/seed.txt" --from-source -o "$TMP/parse.dict" >/dev/null 2>&1
expect_rc 0 $? "dictionary built"
if [ -s "$TMP/parse.dict" ] && grep -q 'MAGIC' "$TMP/parse.dict"; then
  ok "dictionary contains the magic value"
else
  bad "dictionary content wrong"
fi

step "5. seed generation"
python3 "$SCRIPTS_DIR/seed-gen.py" "$SKILL_DIR/assets/forge/grammar.example.json" \
  -n 5 -o "$TMP/seeds1" --seed 7 >/dev/null 2>&1
expect_rc 0 $? "seeds generated"
N="$(find "$TMP/seeds1" -type f | wc -l | tr -d ' ')"
[ "$N" = "5" ] && ok "5 seeds written" || bad "expected 5 seeds, got $N"
python3 "$SCRIPTS_DIR/seed-gen.py" "$SKILL_DIR/assets/forge/grammar.example.json" \
  -n 5 -o "$TMP/seeds2" --seed 7 >/dev/null 2>&1
if diff -rq "$TMP/seeds1" "$TMP/seeds2" >/dev/null 2>&1; then
  ok "seed generation is deterministic"
else
  bad "same seed produced different files"
fi
FIRST_SEED="$(ls "$TMP/seeds1" | head -n1)"
MAGIC="$(head -c 4 "$TMP/seeds1/$FIRST_SEED")"
[ "$MAGIC" = "PARS" ] && ok "seed starts with the grammar magic" || bad "seed content wrong"

step "6. corpus minimisation"
mkdir -p "$TMP/corpus"
printf 'aaa' >"$TMP/corpus/a1"
printf 'aaa' >"$TMP/corpus/a2"
printf 'bbbb' >"$TMP/corpus/b1"
python3 "$SCRIPTS_DIR/corpus-min.py" "$TMP/corpus" --apply >/dev/null 2>&1
expect_rc 0 $? "corpus minimised"
REMAIN="$(find "$TMP/corpus" -type f | wc -l | tr -d ' ')"
[ "$REMAIN" = "2" ] && ok "duplicates collapsed to 2 seeds" || bad "expected 2 seeds, got $REMAIN"

step "7. triage"
mkdir -p "$TMP/crashes"
cat >"$TMP/crashes/c1" <<'C'
==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1
    #0 0xaaa in parse_record /src/parse.c:142:9
    #1 0xbbb in parse_document /src/parse.c:88:5
C
sed 's/0xaaa/0xccc/' "$TMP/crashes/c1" >"$TMP/crashes/c2"
cat >"$TMP/crashes/c3" <<'C'
==2==ERROR: AddressSanitizer: use-after-free on address 0x2
    #0 0xddd in free_record /src/record.c:33:2
C
python3 "$SCRIPTS_DIR/triage.py" "$TMP/crashes" --json >"$TMP/triage.json" 2>/dev/null
expect_rc 0 $? "triage ran"
GROUP_COUNT="$(grep -c '"group":' "$TMP/triage.json")"
[ "$GROUP_COUNT" = "2" ] && ok "3 crashes grouped into 2 bugs" || bad "expected 2 groups, got $GROUP_COUNT"

step "8. benchmark"
bash "$SCRIPTS_DIR/bench.sh" --runs 2 --max-variance 200 -- python3 -c 'print("ok")' >/dev/null 2>&1
expect_rc 0 $? "bench reports a stable run"

step "9. coverage gate"
cat >"$TMP/cov.info" <<'LCOV'
SF:/src/parse.c
DA:1,1
DA:2,1
DA:3,0
DA:4,0
end_of_record
LCOV
bash "$SCRIPTS_DIR/cov-report.sh" --lcov "$TMP/cov.info" --threshold 40 >/dev/null 2>&1
expect_rc 0 $? "coverage above threshold passes"
bash "$SCRIPTS_DIR/cov-report.sh" --lcov "$TMP/cov.info" --threshold 80 >/dev/null 2>&1
expect_rc 1 $? "coverage below threshold fails"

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

printf '\ncampaign\n'
printf '#2\tINITED cov: 10 ft: 11 corp: 1/1b exec/s: 0 rss: 26Mb\n#1000\tNEW    cov: 40 ft: 60 corp: 5/20b lim: 4 exec/s: 500 rss: 27Mb\n#2000000\tpulse  cov: 40 ft: 60 corp: 5/20b lim: 4096 exec/s: 5000 rss: 30Mb\n' > "$TMP/parse.log"
python3 "$SCRIPTS_DIR/campaign.py" add "$TMP/parse.log" --db "$TMP/c.json" | grep "1 targets known" >/dev/null && ok "campaign reads a libFuzzer log" || bad "campaign add"
out="$(python3 "$SCRIPTS_DIR/campaign.py" advise --db "$TMP/c.json" --budget 4 2>&1)"
case "$out" in *"stuck near the door"*"No target here is shown to be safe"*) ok "campaign sees a plateau and never calls it safe" ;; *) bad "campaign advise" ;; esac
printf 'SF:a.c\nFN:3,used\nFN:9,unused\nFNDA:4,used\nFNDA:0,unused\nend_of_record\n' > "$TMP/m.info"
out="$(python3 "$SCRIPTS_DIR/campaign.py" missing --lcov "$TMP/m.info")"
case "$out" in *"a.c:9 unused"*) ok "campaign lists functions that no input reached" ;; *) bad "campaign missing" ;; esac

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$VERBOSE" = "1" ] && printf 'workdir was %s\n' "$TMP"
[ "$FAIL" -eq 0 ]
