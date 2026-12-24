# Review — forensic playbook (history-driven + stream army, all languages)

Added after the Hyperledger Fabric run (2026-12-24): 18 subsystem streams + 8 forensic
streams, 36 new findings (34 confirmed with a reproducer), at HEAD `a064d2d6...`.

Use this when the fast pass and the static sweep have found the obvious things and you
want the ones the maintainers left behind. Section 8 covers Go, C/C++, Rust, Python, Java/Kotlin,
JS/TS, PHP, Ruby, C#, Swift, SQL and shell.

## 1. The forensic angle

- **History is a lead generator.** `git log --oneline -300`, then `git show` on fix-shaped
  commits (`fix|harden|bound|panic|nil|overflow|reject|validate|cap|leak|check`).
- **Incomplete fixes are the highest-yield pattern.** The fix touched one call site or one
  validator; check the siblings.
  - PR #5562 guarded `Store.Load/Delete` → `ChaincodePackageLocator` and
    `ccprovider.GetChaincodePackageFromPath` still unguarded (F45/F49).
  - PR #5676 added `validateConfigTxIsAlone` to the v20 validator only → v14 has no guard (F55).
  - nginx revert `52f869b` backed out the #1836 guard → zero-length read at HEAD (F12).
- **Reverts / back-outs** at HEAD re-open old bugs.
- **Find the sibling of a just-fixed class**: same function, same file, same message type.
- **Check the other validator / other version** (v14 vs v20, cluster vs consensus).

## 2. The stream army

One sub-agent per subsystem, each gets: the shared brief (`stream_brief.md`), the finder
script, the Go/C toolchain recipe, **the list of already-found findings with file:line**
(so 18 streams compose without re-reporting), and the JSON answer contract
(`confirmed` only with reproducer + observed output).

- Ask for **confirmed only** in forensic rounds; unconfirmed leads go in `verdicts`.
- Run in waves (6–8 at a time). Each stream: 5–25 min.
- The main agent re-runs every candidate (go test / node / python / zig-cc ASan harness)
  before counting it. `go test -run X` that prints "no tests to run" is not a pass.
- Dedup against `gh api search/issues?q=repo:OWNER/REPO+is:issue+<term>` and `is:pr`.
  OSV (`api.osv.dev`) is blocked by the sandbox egress allowlist — say so.

## 3. What the forensic streams found (pattern → example)

| Pattern | Example |
|---|---|
| client-supplied protobuf/policy expands | F20 endorsement permutation blowup; F22 interest fan-out; F25 digest amplification; F39 goroutine-per-tx |
| nil deref / slice-bounds on malformed config | F28 ProcessConfigMsg; F29 GetPolicy; F32 ImplicitMetaPolicy fail-open; F34 smartbft |
| incomplete fix | F49 (PR #5562), F55 (PR #5676), F12 (nginx revert) |
| unbounded map keyed by attacker string | F30 CommitStatus listeners; F40 pendingInvalidTxs; F53 broadcast metric labels |
| missing bound on copy/decompress | F48 externalbuilder Untar (1 MB → 1 GiB) |
| request field not validated | F41 deliver Stop oneof |
| data race (`go test -race`) | F42 DeliverWithPrivateData; F59 gateway channelMembers |
| recursion through a String()/format path | F57 nested MembershipRequest |
| config-supplied identity/string | F33 privdata nil deserializer; F35–F37 cryptogen |
| state-query validator arithmetic | F56 range-query merkle summary panic |
| malformed local state file | F21 blockfile varint; F58 CouchDB version string |

## 4. Toolchain that made it possible (no gcc/make in the sandbox)

C: `pip install ziglang` → `zig cc`; UBSan works out of the box; ASan needs libasan8 from
the Debian pool + `-L asanlib -lasan -Wl,-rpath` + `ulimit -v unlimited`.
Go: `go1.27.5` from dl.google.com, `GOFLAGS=-mod=vendor` (repo vendors deps),
`GOMEMLIMIT=700MiB GOGC=20 GOMAXPROCS=1`, `ulimit -v unlimited`; `-race` needs
`CGO_ENABLED=1 CC=<zig cc wrapper>`.
meson/ninja via pip for libxml2; npm for js-yaml; `pip install -e .` for Python-Markdown.
Full recipes: `TOOLCHAIN.md` in the learning pack.

## 5. Numbers make a finding

Quote measured numbers, not adjectives: "658 B → 287,496 principal sets, 241 MiB, 0.81 s";
"1.04 MB → 1 GiB extracted"; "50,000 entries → 20.9 MB"; "200k tx → 88,719 goroutines".

## 6. Failure modes

- test name mismatch → "no tests to run"; always read the `--- PASS` line.
- a test that passes is not a bug — read what it asserts.
- duplicates: open PRs (#5669, #5613), issues (#5602).
- RLIMIT_NPROC zombies after ~2400 zig invocations (FFmpeg stream died).
- 1.6 GiB pod: Go linker OOMs without `GOMEMLIMIT`; big test binaries OOM — use `go run`.
- give each stream the exact already-found list, else they re-report F20/F25.

## 7. Reporting

- Hyperledger SECURITY.md: do NOT report security issues via public GitHub issues,
  discussions or PRs. Use the private advisory page or security@lists.lfdecentralizedtrust.org.
- `POST /repos/{owner}/{repo}/security-advisories/reports` needs the
  "Repository security advisories: write" permission (App token got 403).
- Prepare the advisory text and hand the user the link.

## 8. Every language — the same forensic angle

The method is language-independent: **history → incomplete fix → sibling → proof**. Only the
build, the test runner and the proof tool change. Pick the row for the language the repo is in.

| Language | Build / test | Proof tool | Forensic cue in history |
|---|---|---|---|
| **Go** | `go build ./...`, `go test ./...`, `go test -race ./...` | `go test -run X -v`, `GOMEMLIMIT` + `GOGC` for big binaries | `nil`, `panic`, `goroutine`, `context`, `bounds`, `validate`, `reject` |
| **C / C++** | `cmake -B build && cmake --build build`, `make`, `meson` | `zig cc` + ASan/UBSan, `gdb -batch -ex run -ex bt` | `overflow`, `underflow`, `bounds`, `oob`, `uaf`, `use-after`, `double free`, `leak`, `truncat` |
| **Rust** | `cargo build`, `cargo test` | `cargo test`, `RUST_BACKTRACE=1`, `cargo fuzz` | `panic`, `unwrap`, `overflow`, `bounds`, `unsafe`, `slice` |
| **Python** | `pip install -e .`, `pytest -q` | `python3 -X faulthandler`, `pytest`, `hypothesis` | `except`, `None`, `KeyError`, `recursion`, `decode`, `encode`, `path`, `eval` |
| **Java / Kotlin** | `mvn -q test`, `./gradlew test` | `java -ea`, JUnit, `-Xmx` for OOM | `NullPointer`, `ClassCast`, `deserial`, `XPath`, `regex`, `XML`, `zip`, `inflate` |
| **JS / TS / Node** | `npm ci && npm test`, `pnpm test` | `node --stack-size`, `jest`, `node --test` | `prototype`, `prototype pollution`, `JSON.parse`, `path`, `ReDoS`, `sanitize`, `escape` |
| **PHP** | `composer install`, `phpunit` | `php -d memory_limit=256M`, `phpunit` | `unserialize`, `eval`, `include`, `path`, `header`, `XSS`, `SQL` |
| **Ruby** | `bundle install`, `rspec` | `ruby -w`, `rspec` | `Marshal.load`, `YAML.load`, `eval`, `regex`, `path`, `ERB` |
| **C# / .NET** | `dotnet build`, `dotnet test` | `dotnet test`, `dotnet fuzz` | `Deserialize`, `TypeNameHandling`, `Path`, `regex`, `NullReference` |
| **Swift** | `swift build`, `swift test` | `swift test` | `force unwrap`, `Array index`, `decode`, `path` |
| **SQL / DB layer** | the project's migration + test DB | run the query, show the plan | `LIKE`, `%`, `ORDER BY`, `LIMIT`, `escape`, `quote`, `concat` |
| **Shell / CI** | `bash -n`, `shellcheck` | run with `set -x` | `unquoted`, `eval`, `$@`, `rm -rf`, `curl | sh` |

### Per-language history grep

The same idea in every language: read the last N commits, find the fix-shaped ones, look for the
sibling that was not fixed.

```bash
# all languages — fix-shaped commit subjects
git log --oneline -300 --grep='fix\|harden\|bound\|panic\|nil\|overflow\|reject\|validate\|cap\|leak\|check\|CVE' -i

# then per language, the sibling search
rg -n 'panic\(|nil\)|err != nil' --type go
rg -n 'strcpy|memcpy|sprintf|alloca|free\(' --type c
rg -n 'unwrap\(|expect\(|as usize|\[.*\.\.' --type rust
rg -n 'except:|eval\(|pickle|yaml\.load|subprocess' --type py
rg -n 'readObject|ObjectInputStream|XPath|Runtime\.exec|ClassLoader' --type java
rg -n 'innerHTML|eval\(|JSON\.parse|__proto__|child_process' --type js
rg -n 'unserialize|eval\(|include\(|\$_GET|\$_POST' --type php
rg -n 'Marshal\.load|YAML\.load|eval\(|system\(' --type ruby
rg -n 'Deserialize|TypeNameHandling|Process\.Start|Regex' --type cs
```

### The five forensic moves, in any language

1. **Incomplete fix** — the fix guarded one call site; `rg` the function name across the tree and
   check every sibling. Works in Go, C, Java, JS, Python, Rust, PHP, Ruby, C# alike.
2. **Revert / back-out** — `git log --grep='revert' -i`; a reverted guard is an open bug at HEAD.
3. **Other version / other validator** — v14 vs v20, cluster vs consensus, strict vs lenient
   parser, old vs new API. The fix landed in one; the other is untouched.
4. **Same message type, different handler** — a protobuf / DTO / schema field validated in one
   handler and not the next. `rg` the field name.
5. **Malformed local state** — a file, cache, config or DB row the code assumes was written by
   itself: varint, length prefix, version string, serialized blob. Feed it garbage.

### Proof per language

Every language needs the same three things: the **input**, the **observed output** (verbatim), and
a **test that fails before the fix and passes after**. In Go: `go test -run TestRepro -v`; in C:
ASan/UBSan trace; in Python: `pytest` + traceback; in JS: `node --test`; in Java: JUnit
stack trace; in Rust: `cargo test` panic; in PHP: phpunit failure. If the language has no
sanitizer, the trace or the assertion is the proof.

### Numbers still make the finding

The same rule as section 5, in every language: measure. "N bytes → M objects, X MiB, Y seconds".
A number is language-independent.
