# 11 — Troubleshooting

Purpose: the failures you will actually hit.

## Nothing crashes

| Cause | Check | Fix |
|---|---|---|
| Mutations never pass a magic check | coverage of the header parse | add the magic to the dictionary |
| Checksum rejects every mutation | coverage after the checksum | custom mutator that recomputes it, or a seed with valid checksum |
| Harness never calls the parser | `harness-lint.py` | fix the call |
| Sanitizer not linked | `ldd ./fuzzer | grep asan` | rebuild with `-fsanitize=address` |
| Input truncated by `-max_len` | seed sizes vs max_len | raise `-max_len` |
| Only shallow code reached | coverage report | new entry point |

## Everything crashes

| Cause | Check | Fix |
|---|---|---|
| Harness bug (free of a stack buffer) | first frame in the harness | fix the harness |
| Uninitialised read in a library | MSan report frame | suppress or fix upstream |
| Global state from a previous input | crash disappears with `-fork=1` | reset state |
| Leak reported as a crash | `detect_leaks=1` | `detect_leaks=0` during fuzzing |

## Slow

| Cause | Check | Fix |
|---|---|---|
| Corpus bloat | file count | minimise |
| `-O0` build | flag string | `-O1` |
| Sanitizer on a huge target | profile | ASan only, drop UBSan if needed |
| Expensive init per input | time a single run | deferred forkserver (AFL++) or lazy init |
| Debug logging in the target | stderr size | compile out with `FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION` |

## Build failures

| Symptom | Cause | Fix |
|---|---|---|
| `undefined reference to __asan_init` | link order | put `-fsanitize=` on the link line too |
| `cannot find -lFuzzer` | clang too old | clang 14+, or link `libFuzzer.a` manually |
| MSan reports in every libc call | uninstrumented libc++ | `-stdlib=libc++` built with MSan |
| Rust: nightly required | cargo-fuzz | `rustup toolchain install nightly` |
| Go: `fuzzing requires go1.18` | toolchain | upgrade |

## Triage

| Symptom | Cause | Fix |
|---|---|---|
| `triage.py` groups everything as one | stacks lack symbols | build with `-g`, `symbolize=1` |
| Groups too granular | line numbers differ between builds | normalise with `--strip-lines` |
| Crash does not reproduce | flaky harness | `bench.sh`, then `forge-09-reproducibility.md` |
| Minimised input no longer crashes | minimiser dropped a required field | use `-minimize_crash=1` from libFuzzer, not a generic reducer |

## When a script fails

1. `scripts/forge/doctor.sh` — most failures are a missing compiler or sanitizer runtime.
2. `scripts/forge/harness-lint.py <harness>` — many "fuzzer bugs" are harness bugs.
3. `scripts/forge/bench.sh --runs 5 -- ./fuzzer -runs=10000` — proves whether it is the harness or
   the target.
4. `scripts/forge/selftest.sh` — proves whether the skill is intact.
