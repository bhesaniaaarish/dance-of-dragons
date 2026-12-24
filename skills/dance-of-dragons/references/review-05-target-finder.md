# Review — target finder (proven PR-hunt patterns)

Added after a sweep of 50+ public targets where the 2-rule `p/c` semgrep pack returned 0
confirmed findings. Every pattern below produced at least one real candidate in that sweep.
**Only add a pattern here once it has found something** — an unproven pattern is noise.

## The rule

After the static pass returns nothing, run a targeted code-reading pass over the same trees
using the pattern families below. For each hit: read the surrounding code with `sed -n`, write
a verdict — `not a defect` with a one-line reason, or `candidate` with the exact fix. A
candidate is a `file:line` plus a one-line fix; never claim a vulnerability without a
sanitizer trace.

## The script

`scripts/review/vuln-finder.py REPO [--out DIR] [--semgrep] [--max N]` runs the surface map and
every pattern family below with rg, and writes `leads.md` + `leads.json` to the out dir.
`--semgrep` also runs `p/c` and `p/security-audit` (run `ulimit -v unlimited` first). By default
hits under `tests/ spec/ vendor/ third_party/ contrib/ docs/ examples/ fixtures/ testdata/` are
filtered out; `--all` keeps them. A lead is a `file:line` + pattern id — not a finding; read it
and write a verdict.

## Pattern families that produced candidates

| Pattern | rg to use | Example found in the sweep |
|---|---|---|
| `strtol`/`strtoul` without an `end == val` check (empty string accepted) | `rg -n 'strto(l\|ul\|ll)\s*\('` | MongoDB `initialize_server_global_state.cpp:522` |
| wrong length passed to a copy (`x - start` with `start = 0`) | `rg -n 'strndup\|memcpy'` | MariaDB `client/mysql_plugin.c:193` — OOB read + negative index write |
| byte-order mismatch (`s_port`) | `rg -n 's_port'` | OpenVPN `src/openvpn/socks.c:326` — `getservbyname()` returns network order, caller packs host order |
| copy-paste wrong variable in an error message | read error paths | BIND9 `bin/tools/named-makejournal.c:161` (prints `file1` for a `file2` failure) |
| `case '?'` → `usage()` that exits 0 | `rg -n "case '\?'"` | BIND9 `bin/tools/named-rrchecker.c:154` |
| `%sn` format typo | `rg -n '%[0-9.]*[a-z]sn"'` | BIND9 `bin/tools/named-rrchecker.c:334` |
| dead NULL check after a result-returning call | `rg -n 'reserve\('` | BIND9 `bin/tools/dnstap-read.c:162` — `isc_buffer_reserve(b, n); if (b == NULL)` |
| `atoi` into a narrow integer, no range check | `rg -n 'atoi\('` | BIND9 `bin/dig/host.c:816` (port is `uint16_t`) |
| `panic(err)` after `json.Unmarshal` | `rg -n -A2 'json\.Unmarshal'` | Terraform `internal/command/jsonformat/plan.go:613` (also `schema.go:183/264`) |
| off-by-one scan loop that discards the last byte | read loops | ImageMagick `coders/meta.c:1708` |
| `strcpy` into a fixed-size struct field | `rg -n 'strcpy\('` | MongoDB `ftdc_system_stats_linux.cpp:395` (IFNAMSIZ) |
| `size() - 1` underflow in a loop bound | `rg -n 'size\(\) - 1'` | MongoDB `expression_const_eval.cpp:688` |

## Where the sweep found the best hits

- small CLI tools / helper code inside big trees — BIND9 `bin/tools/`, MariaDB `client/`,
  OpenVPN `src/openvpn/socks.c`
- error paths in big projects — Terraform `internal/command/jsonformat/`
- the newest commits — read the last ~60 commits' code for fresh defects

## The wider ruleset (runs here, no confirmed defect yet)

`semgrep --config=p/security-audit` runs in the sandbox (98–104 rules) and yields many
`insecure-use-string-copy-fn` / `double-free` hits. The ones spot-checked were false positives
(OpenVPN `ssl.c:2408` free-then-reassign; Unbound `localzone.c`, `dnstap` test code). Use it
as a lead generator, then triage every hit with `sed -n`.

## Fuzzing — NOT proven here (do not add as a rule yet)

Build a libFuzzer target (clang + `-fsanitize=fuzzer,address`) from an in-tree harness:
libxml2 `fuzz/`, zstd `tests/fuzz/`, xz `tests/ossfuzz/`, Samba `lib/fuzzing/`,
PHP `sapi/fuzzer/`, OpenSSL `fuzz/driver.c`, Node `test/fuzzers/`,
CPython `Modules/_xxtestfuzz`. This sandbox has no clang and no libFuzzer, so the path is
unproven — add it only once a fuzz run actually produces a confirmed defect.

### ASan via gcc — proven to work (not libFuzzer, but tier-2 capable)

`gcc -fsanitize=address` works after three steps: `apt-get download libasan8 libubsan1`
(into the apt cache), `dpkg-deb -x` into `/scratch/work/tc`, and point the `libc.so` linker
script at the tc copies (`libc_nonshared.a`, `libc.so.6` under `tc/lib/x86_64-linux-gnu`).
Then run the binary with `ulimit -v unlimited` or ASan cannot map shadow memory.
Verified: a 4-byte stack buffer + strcpy produced a `stack-buffer-overflow` report.

---

## How it worked — the run that proved this rule

Sweep of 50+ public targets (read-only). The 2-rule `p/c` semgrep pass returned 0 findings
everywhere; the pattern families above then produced these candidates:

- Terraform `internal/command/jsonformat/plan.go:613` — `panic(err)` after `json.Unmarshal` → patch
- MariaDB `client/mysql_plugin.c:193` — `line_len - start` length bug → patch
- OpenVPN `src/openvpn/socks.c:326` — `s_port` byte order → patch
- BIND9 `bin/tools/named-makejournal.c:161`, `named-rrchecker.c:154/334` → patch
- Wireshark `epan/osi-utils.c:123/247` (dead branch), `packet-dvb-s2-table.c:1539` (off-by-one),
  `wiretap/json_log.c:75` (doubling loop)
- MongoDB `initialize_server_global_state.cpp:522` (strtoul empty), `ftdc_system_stats_linux.cpp:395` (strcpy IFNAMSIZ)
- ImageMagick `coders/meta.c:1708` (off-by-one), libtiff `contrib/iptcutil/iptcutil.c:433` (argv[++i])

### Steps that worked (in order)

1. clone at pinned SHA → ctags index → rg surface map (stages 1, 4 of review-02-runbook)
2. `semgrep --config=p/c` → expect 0 findings (2 rules; record it)
3. run the pattern families from the table with rg over the C/H sources (+ .go, .java where relevant)
4. for each hit: `sed -n` read → verdict (`not a defect` + reason, or `candidate` + one-line fix)
5. where cheap, confirm with a standalone gcc `-fsanitize=address` harness of the extracted function
   (Wireshark osi-utils.c was confirmed this way: dead branch, 0 hits over lengths 1..15)
6. `git diff` from the clone → patch file; `git apply --check --reverse` to verify it matches

### What did NOT work

- `semgrep --config=p/security-audit` (98–104 rules): runs, but every hit spot-checked was a false
  positive (openvpn ssl.c:2408 free-then-reassign, unbound localzone.c, dnstap test code).
- fuzzing: no clang/libFuzzer in the sandbox, no fuzz run has produced a confirmed defect — do not
  add it as a rule yet.

### Red-team round — JDK harness reproduction

For Java targets a JDK can be fetched as .deb (`openjdk-17-jdk-headless` / Temurin tarball from
github.com/adoptium) and the suspect class compiled alone with `javac` + a small probe main to
confirm the behaviour (Spring ScriptUtils / XmlValidationModeDetector, Jackson InetAddressValidator
/ StdDateFormat, Log4j2 SerializationUtil were all reproduced this way). Same idea for pure-Python
targets: `python3` repro script. No sanitizer needed for logic defects — "reproduced" ≠ "vulnerability".
