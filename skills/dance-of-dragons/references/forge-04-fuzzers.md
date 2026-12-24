# 04 — Fuzzers

Purpose: pick the engine, and know the flags you will actually use.

## 1. Comparison

| Engine | Languages | Strengths | Weaknesses |
|---|---|---|---|
| libFuzzer | C, C++, Rust, Swift | in-process, fastest, coverage-guided, minimal setup | one process, so state leaks between inputs; no persistent corpus protocol |
| AFL++ | anything with a binary | strong mutations, cmplog, persistent mode, great corpus tooling | needs a compiler wrapper or QEMU; more moving parts |
| honggfuzz | C, C++, Go, Rust | hardware counters, easy multi-thread, good crash triage | smaller ecosystem |
| Jazzer | JVM | coverage-guided for Java/Kotlin, finds real bugs in libraries | JVM startup cost per worker |
| Atheris | Python | coverage-guided for Python and native extensions | slow per execution |
| go test -fuzz | Go | built in, no setup | less mature mutation, panics only |
| cargo-fuzz | Rust | libFuzzer wrapper with sane defaults | requires nightly |
| Jazzer.js | JavaScript | coverage-guided for Node | young, fewer integrations |

Default choice: **libFuzzer** for C/C++/Rust, **AFL++** when you need persistent mode or
binary-only targets, **Jazzer** for JVM, **Atheris** for Python, **native** for Go.

## 2. libFuzzer essentials

```bash
./fuzzer corpus/ -max_len=65536 -timeout=10 -rss_limit_mb=2048 \
                 -artifact_prefix=crashes/ -dict=parse.dict -jobs=8 -workers=8
```

| Flag | Meaning | Typical value |
|---|---|---|
| `-max_len` | input size cap | 4x your largest valid seed |
| `-timeout` | per-input seconds | 10, or 2x the slowest valid seed |
| `-rss_limit_mb` | memory cap | 2048 |
| `-artifact_prefix` | where crashes are written | `crashes/` |
| `-dict` | dictionary file | `fuzz/x.dict` |
| `-jobs`/`-workers` | parallel processes | cores available |
| `-runs` | stop after N | `-runs=0` for a benchmark, omit for a campaign |
| `-fork=1` | fork per batch, isolates state | use when the target has globals |
| `-print_final_stats=1` | summary at the end | always in CI |

## 3. AFL++ essentials

```bash
# build
CC=afl-clang-fast CXX=afl-clang-fast++ ./configure --disable-shared && make

# run
AFL_LLVM_CMPLOG=1 afl-fuzz -i corpus -o out -x parse.dict \
  -m none -t 2000+ -- ./fuzzer @@
```

| Concept | Meaning |
|---|---|
| persistent mode | `__AFL_LOOP(n)` keeps the process alive; 10-100x speed |
| deferred forkserver | start the forkserver after expensive init |
| cmplog | comparison logging, huge win on magic-byte checks |
| `-m none` | no memory limit; needed for ASan builds |
| `-t 2000+` | timeout, `+` allows auto-calibration above it |

Persistent mode in C:

```c
__AFL_INIT();
while (__AFL_LOOP(1000)) {
    ssize_t len = read(0, buf, sizeof buf);   /* or @@ file */
    if (len <= 0) continue;
    parse_document(buf, (size_t)len);
}
```

## 4. JVM — Jazzer

```bash
jazzer --cp=target/classes:target/dependency/* \
       --target_class=ParseFuzzer \
       --instrumentation_includes=com.mycorp.** \
       -- -max_total_time=3600
```

Jazzer also ships regression-style bug detectors (SQL injection, path traversal, OS command
injection) that fire on real API misuse. Those are findings too.

## 5. Python — Atheris

```bash
python3 -m atheris --instrumented mypkg  fuzz/fuzz_parse.py -max_total_time=3600
```

Catch only documented exceptions, keep the harness small, and prefer fuzzing a native
extension if one exists: the Python layer is slow.

## 6. Go

```bash
go test ./... -fuzz=FuzzParseDocument -fuzztime=30m
go test ./... -run=FuzzParseDocument/seed_corpus -v     # replay only
```

Go writes new crashers to `testdata/fuzz/FuzzParseDocument/` — commit them.

## 7. Choosing by target shape

| Target | Engine | Why |
|---|---|---|
| Single-threaded parser | libFuzzer | simplest, fastest |
| Binary blob with no source | AFL++ with QEMU mode | no rebuild needed |
| Large app with expensive init | AFL++ persistent + deferred forkserver | amortises startup |
| Library with global state | libFuzzer with `-fork=1` | isolates state |
| JVM service | Jazzer | coverage + bug detectors |
| Python glue over C | Atheris with instrumentation | catches native crashes |
| Go handler | native fuzzing | zero setup |

## 8. Multi-engine strategy

Run two engines on the same corpus when the budget allows. They mutate differently and find
different bugs; the corpus is interchangeable. Merge with `afl-cmin` or `libFuzzer -merge=1`
before switching.

## 9. Anti-patterns

- Parallel jobs writing to the same corpus directory without `-jobs`/`-workers` coordination.
- A timeout so high that a hang costs an hour of budget.
- `-rss_limit_mb` unset on a target with length fields (the machine swaps and dies).
- Switching engines before the coverage report says the harness is exhausted.
