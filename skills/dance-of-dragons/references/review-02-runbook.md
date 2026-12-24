# Review — stage runbook and tool inventory

Nine stages, in order. Each one gates the next; nothing reads code before the build passes.

## 1. Intake

```bash
git clone --depth=1 --no-single-branch "$URL" /work/repo
cd /work/repo
git fetch --unshallow
SHA=$(git rev-parse HEAD)
git checkout -q "$SHA"
```

Record `SHA`. Everything downstream uses it. Never `HEAD`.

## 2. Build, before any reading

```bash
cd /work/repo
# devcontainer from .devcontainer/, or:
{ [ -f build.sh ] && ./build.sh; } || \
{ [ -f configure ] && ./configure && make -j"$(nproc)"; } || \
{ [ -f CMakeLists.txt ] && cmake -B build -S . && cmake --build build -j"$(nproc)"; } || \
{ [ -f Makefile ] && make -j"$(nproc)"; }
```

Build fails → the Coordinator produces the minimal build fix, a human approves, restart. **No agent
reads code before the build passes.** A finding you cannot run is a rumour.

## 3. Tests

```bash
ctest --test-dir build --output-on-failure 2>/dev/null || \
make test 2>/dev/null || \
{ [ -f tox.ini ] && tox; } || \
{ [ -f package.json ] && npm test; }
```

Record pass/fail counts in the ledger. You need the baseline to know whether your patch breaks
anything.

## 4. Index and surface

```bash
ctags -R --output-format=json -f artifacts/index.json .
rg -n --type-add 'src:*.{c,cc,cpp,h,hpp,rs,go}' -tsrc \
  'int main\s*\(|LLVMFuzzerTestOneInput|EXPORT|__attribute__\(\(visibility' .
rg -n 'getenv|argv\[|fopen|open\(|read\(|recv|fread|sscanf|strtol|atoi' -tsrc .
```

Feed the results into `surface.md`. Surface entries are the only legal flow origins. Chunk the
source into review units of 200–800 lines, split on function boundaries where possible, and write
the chunk list to `chunks.json`.

## 5. Past fixes

```bash
git log --oneline --since="4 years" --grep='fix\|overflow\|underflow\|bounds\|length\|size\|oob\|uaf\|use-after\|double free\|truncat\|integer' -i
```

Every hit → Historian. This runs **before** fresh review, every time. It is the highest-yield step
and the cheapest.

## 6. Static pass (feeds reviewers, never replaces them)

```bash
semgrep --config=p/c --config=p/cpp --json -o artifacts/semgrep.json .
codeql database create artifacts/db --language=cpp --command=./build.sh
codeql database analyze artifacts/db codeql/cpp-queries:codeql-suites/cpp-security-extended.qls \
  --format=sarifv2.1.0 --output=artifacts/codeql.sarif
```

Convert to finding-note stubs with `flow` pre-filled and `test` blank. Reviewers must fill `test`
before the note is valid — that is what stops static output being taken on faith.

## 7. Confirm

```bash
CFLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer -g -O1" \
CXXFLAGS="$CFLAGS" LDFLAGS="-fsanitize=address,undefined" make -j"$(nproc)"
./target < input
cvise ./crash.sh input
gdb --batch -ex run -ex bt --args ./target input
```

Require: ASan trace · top project frame matching the cited line · reduced input under 4 KB · a
plain `-O2` result recorded either way.

## 8. Dedup

```bash
rg -n "$FUNCTION" .github/ docs/ CHANGELOG* 2>/dev/null
git log --all --oneline -S "$FUNCTION"
curl -s "https://api.osv.dev/v1/query" -d "{\"package\":{\"name\":\"$PKG\",\"ecosystem\":\"$ECO\"}}"
git tag --contains "$SHA"
```

Duplicate → keep it, tag `variant-of: CVE-XXXX-YYYY`, and feed the fix diff to the Historian as a
new seed.

## 9. Patch and report

Patch, rebuild, rerun the suite, confirm the ASan run is now clean, add the regression test. The
Reporter writes from the ledger only.

---

## Tool inventory

| Tool | Stage | Used for | Required |
|---|---|---|---|
| `git` | 1, 5, 8 | clone at pin, history search, tag containment | yes |
| `ctags` | 4 | symbol index | yes |
| `rg` | 4, 8 | surface enumeration, duplicate search | yes |
| `semgrep` | 6 | C/C++ static rules, note stubs | recommended |
| `codeql` | 6 | security-extended suite, SARIF | optional |
| `cmake` / `make` / `ninja` | 2, 3 | build | yes |
| `gcc` / `clang` | 2, 7 | build, `-fsanitize=address,undefined` | yes |
| `cvise` (or `creduce`) | 7 | shrink the crashing input | yes |
| `gdb` | 7 | batch backtrace | yes |
| `valgrind` | 7 | fallback where ASan cannot run | optional |
| `afl++` | 7 | corpus generation for the entrypoint | optional |
| `tree-sitter` | 4 | chunking on function boundaries | optional |
| `api.osv.dev` | 8 | CVE lookup by package | network, once |

Sanitizer build is mandatory and both builds must exist:

```bash
CFLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer -g -O1" \
CXXFLAGS="$CFLAGS" LDFLAGS="-fsanitize=address,undefined" <build>
# and a plain -O2 build with no sanitizer
```

## Sandbox contract

Rootless podman · gVisor runtime · no egress except the package mirror · `--memory=2g --cpus=2
--pids-limit=512` · 300s job timeout · read-only repo mount plus a writable `/out`.

## Artifacts

| Path | Stage | Content |
|---|---|---|
| `artifacts/{sha}/index.json` | 4 | ctags symbol index |
| `artifacts/{sha}/surface.md` | 4 | entrypoints with `file:line` |
| `artifacts/{sha}/chunks.json` | 4 | 200–800 line review units |
| `artifacts/semgrep.json` | 6 | static pass |
| `artifacts/codeql.sarif` | 6 | optional static pass |
| ledger `finding` / `evidence` / `verdict` | 5–9 | append-only record |
