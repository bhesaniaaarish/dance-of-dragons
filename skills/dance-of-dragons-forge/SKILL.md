---
name: dance-of-dragons-forge
description: Build deterministic, sanitizer-instrumented fuzzing harnesses for source code you own. Use when writing or reviewing a fuzz harness, choosing between libFuzzer, AFL++, honggfuzz, Jazzer, Atheris, cargo-fuzz and native Go fuzzing, wiring AddressSanitizer, UndefinedBehaviorSanitizer, MemorySanitizer, ThreadSanitizer or KASAN, measuring and gating coverage, building and minimising a seed corpus and dictionary, generating structured seeds, triaging and deduplicating crashes, benchmarking execution rate and flakiness, and running a budgeted fuzz job in CI. Ships runnable scripts and per-language templates.
license: MIT
version: 1.3.0
---

# dance-of-dragons-forge

A harness makes code **exercisable, deterministic, instrumented and observable**. This skill
builds that for source you control, and stops there: it does not write exploits and does not
target software you do not own.

The doctrine in one line: **the harness is the vulnerability.** Most fuzzing programmes find
nothing for months because the harness reaches 4% of the code, not because the mutator is weak.
Spend the budget on reach.

## Start in five commands

```bash
scripts/doctor.sh                                   # compilers, sanitizers, fuzzers present?
scripts/forge-init.sh c parse_thing ./src/parse.c   # scaffold harness, dict, Dockerfile, CI
scripts/harness-lint.py fuzz/parse_thing_fuzz.c     # non-determinism and isolation smells
scripts/bench.sh --runs 10 -- ./build/parse_thing_fuzz -runs=0
scripts/dict-build.py ./build/parse_thing_fuzz -o fuzz/parse_thing.dict
```

If `bench.sh` reports variance, fix the harness before running a long campaign. A flaky
harness produces unreproducible crashes, and an unreproducible crash is a lost week.

## Router

| Task | Open |
|---|---|
| Doctrine, the contract, when not to fuzz | `references/00-doctrine.md` |
| Attack surface, entry points, input model, state machines | `references/01-target-analysis.md` |
| Harness patterns per language, isolation, stubbing | `references/02-harness-patterns.md` |
| ASan, UBSan, MSan, TSan, KASAN, HWASan, flags and false positives | `references/03-sanitizers.md` |
| libFuzzer vs AFL++ vs honggfuzz vs Jazzer vs Atheris vs Go | `references/04-fuzzers.md` |
| Coverage: sancov, llvm-cov, gcov, per-input maps, gates | `references/05-coverage.md` |
| Corpus design, dictionaries, grammars, structure-aware fuzzing | `references/06-corpus-dictionary.md` |
| Triage: dedup, minimisation, root cause, exploitability class | `references/07-triage.md` |
| CI: budgeted runs, regression corpus, artefacts | `references/08-ci.md` |
| Determinism, pinning, reproducibility of a crash | `references/09-reproducibility.md` |
| Metrics, budgets, and the anti-pattern list | `references/10-metrics-antipatterns.md` |
| Nothing crashes, or everything does | `references/11-troubleshooting.md` |

## Command reference

| Command | Does |
|---|---|
| `scripts/doctor.sh` | Reports compilers, sanitizers and fuzzers; exit 0 when the baseline exists |
| `scripts/forge-init.sh LANG NAME TARGET` | Scaffolds `fuzz/`, dict, Dockerfile, CI workflow, README |
| `scripts/harness-lint.py FILE...` | Flags time, randomness, network, threads, `getenv`, unbounded reads, missing size checks |
| `scripts/dict-build.py BINARY` | Extracts magic constants and string tokens into a `.dict` |
| `scripts/seed-gen.py GRAMMAR` | Generates structured seeds from a small grammar file |
| `scripts/corpus-min.py DIR` | Deduplicates by hash and, given coverage maps, keeps one seed per new edge |
| `scripts/triage.py CRASH_DIR...` | Normalises stacks, groups duplicates, ranks by reach and frequency |
| `scripts/cov-report.sh` | Coverage summary and a threshold gate |
| `scripts/bench.sh` | Execution rate, outcome variance, flake detection |
| `scripts/selftest.sh` | Exercises every script in a throwaway project |

## The harness contract

| Property | Requirement | Checked by |
|---|---|---|
| One input, one path | the fuzz entry point calls the parser, not `main()` | `harness-lint.py` |
| Deterministic | no wall clock, RNG, network, threads, locale, env | `harness-lint.py`, `bench.sh` |
| Instrumented | built with a sanitizer and coverage | `doctor.sh`, `cov-report.sh` |
| Bounded | input size capped, allocations bounded, recursion limited | `harness-lint.py` |
| Observable | a crash yields a stack, a repro file and a build id | `triage.py` |
| Seeded | corpus plus dictionary present before the first run | `doctor.sh` |
| Repeatable | the same input reproduces the same crash in a container | `bench.sh`, `09-reproducibility.md` |

## Definition of done

A fuzzing task is finished when all nine are true.

- [ ] the harness reaches the intended entry point and nothing else (verified by coverage)
- [ ] a sanitizer build exists and the harness runs clean on the seed corpus
- [ ] `harness-lint.py` is clean, or every remaining finding is explained
- [ ] `bench.sh` reports variance under 1% and an execution rate you can afford
- [ ] the corpus is committed, the dictionary is committed, both are minimal
- [ ] coverage is measured and the gate is set in CI
- [ ] every crash is triaged: grouped, minimised, root-caused or explicitly deferred
- [ ] the regression corpus contains one input per distinct bug
- [ ] a nightly job runs with a stated budget and uploads artefacts

## Anti-patterns

| Anti-pattern | Cost | Do instead |
|---|---|---|
| Fuzzing `main()` | most of the budget is spent in startup | fuzz the parser function |
| No sanitizer | finds crashes, misses silent corruption | build with ASan+UBSan first |
| Time or RNG in the harness | unreproducible crashes | inject a fixed clock and seed |
| Growing the corpus forever | slow starts, no new coverage | minimise after every session |
| "Run it longer" | the same 4% of code, for longer | read the coverage report |
| Root-causing the 40th copy | wasted weeks | `triage.py` before you read a stack |
| One giant CI job | nobody waits for it, so it gets disabled | budgeted nightly plus a fast smoke run |
