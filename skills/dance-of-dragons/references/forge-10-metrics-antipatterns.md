# 10 — Metrics and anti-patterns

Purpose: know whether the harness is working, in numbers you can defend.

## 1. The five metrics

| Metric | Definition | Healthy |
|---|---|---|
| exec/s | executions per second per worker | stable, or rising with corpus minimisation |
| edge coverage | distinct edges reached | rising then flat |
| time to first crash | from a cold corpus | days for a mature target, hours for a new one |
| bugs per Mexec | distinct bugs per million executions | the only number a manager should see |
| flake rate | runs with differing outcomes ÷ runs | under 1% |

## 2. Benchmarks that mean something

```bash
scripts/forge/bench.sh --runs 10 -- ./build/fuzz_parse -runs=100000
```

Reports: median exec/s, p95, variance, and whether the crash set differed between runs. A
variance above 1% means the harness has state, clock, or scheduling dependence.

## 3. Reading a plateau

| Observation | Diagnosis | Action |
|---|---|---|
| coverage flat 30+ min, corpus growing | mutator exploring same edges | add dictionary or structure-aware mutator |
| coverage flat, corpus flat | harness exhausted | analyse the target for a new entry point |
| exec/s falling | corpus bloat or leak | minimise, check RSS over time |
| new crashes with identical group hash | one bug | dedup, fix once |
| crashes only with `-fork=1` | global state | reset between inputs |

## 4. The anti-pattern list

| Anti-pattern | Cost | Fix |
|---|---|---|
| Fuzzing `main()` | 90% of budget in startup | extract the parser |
| No `-max_len` | allocator-dominated executions | cap at 4x largest seed |
| Sanitizer off "for speed" | silent corruption missed | keep ASan, accept 2x |
| One 24-hour run instead of 24 one-hour runs | no corpus persistence, no minimisation | persist corpus, minimise between |
| Corpus in git as a tarball | unreviewable, unmergeable | files in `fuzz/corpus/` |
| Ignoring harness-lint | chasing bugs that are harness artefacts | lint in CI |
| Triaging in file order | fixing the same bug repeatedly | triage.py grouping |
| No regression corpus | fixed bugs return | one input per bug, replayed |
| "It's a known issue" without a link | the same bug is re-found forever | link the tracker id in `fuzz/KNOWN.md` |
| Reporting every crash to upstream | burns goodwill | report distinct, minimised, reproducible bugs |

## 5. Budget arithmetic

```
executions = exec_per_second × seconds × workers
bugs_found ≈ f(coverage, not executions)
```

Doubling time doubles executions and roughly doubles cost. Doubling coverage multiplies the
bug rate. Spend on reach.

| Budget | Realistic outcome (new harness) |
|---|---|
| 10 minutes | shallow bugs: missing length checks, null derefs |
| 1 hour | + state-machine bugs reachable from seeds |
| 8 hours | + deeper format bugs, checksum-gated paths |
| 1 week (multi-core) | the target's accessible bug surface, mostly |

## 6. Reporting to a non-specialist

Three lines:

1. What was fuzzed and for how long (`parse_document`, 18M executions, 8 workers).
2. What was reached (84% of `parse.c`, all three format versions).
3. What was found (4 distinct bugs: 2 memory safety, 1 hang, 1 assertion), and what is not
   covered (the `render_*` path needs a display).

Never say "no bugs found" without the coverage number next to it.
