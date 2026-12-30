# 00 — Doctrine

Purpose: what a harness is for, the seven properties it must have, and when fuzzing is the
wrong tool.

## 1. The ten rules

1. **The harness is the vulnerability.** Reach decides results. Mutation tuning is second.
2. **Determinism beats speed.** A 300 exec/s harness with zero flakes beats 30k exec/s with 4%
   instability, because you can actually fix what it finds.
3. **Sanitizer first.** Without one you find crashes; with one you find bugs.
4. **One input, one path.** Fuzz functions, not `main()`. Isolate the parser from the dispatcher.
5. **Stub the world.** No filesystem, no network, no clock, no locale, no environment.
6. **Coverage is a map, not a trophy.** Unreached code is a to-do item, not a brag.
7. **Corpus is architecture.** Seeds encode the format; the dictionary encodes the constants.
8. **Triage is a funnel.** Dedup, classify, prioritise, then root-cause one instance.
9. **Reproduce before you explain.** A crash you cannot replay in a container is not a finding.
10. **Budget, then stop.** A fuzzing job without a stated budget runs until someone turns it off.

## 2. The seven properties

| Property | Fails when | Detected by |
|---|---|---|
| Scoped | the harness calls more than the target function | `harness-lint.py`, coverage |
| Deterministic | clock, RNG, thread scheduling, hash seed | `bench.sh` variance |
| Instrumented | no sanitizer, no coverage counters | `doctor.sh`, `cov-report.sh` |
| Bounded | unbounded read, unbounded recursion, huge alloc | `harness-lint.py`, timeout |
| Observable | crash without stack or input | `triage.py` |
| Seeded | empty corpus, no dictionary | `doctor.sh` |
| Repeatable | build not pinned, env not captured | `forge-09-reproducibility.md` |

## 3. When fuzzing is the wrong tool

| Situation | Better tool |
|---|---|
| The input space is a handful of states | unit tests with a table |
| The bug class is logic (authorisation, accounting) | property-based tests and review |
| The code is I/O bound with no pure entry point | refactor first, then fuzz |
| You need the answer today | read the code, write the test |
| The target is a third-party binary you do not own | do not. Report the vendor advisory instead |
| The format is undocumented and no seed exists | build one valid input by hand first |

## 4. Budget thinking

State the budget in exec-seconds, not hours:

```
budget = exec_per_second × seconds × workers
```

A single-core libFuzzer run at 5,000 exec/s for one hour is 18 million executions. If that
finds nothing new in the last 40 minutes, the harness is the problem, not the time.

| Signal | Reading |
|---|---|
| Coverage flat for 30+ minutes | harness reach exhausted; analyse the target again |
| Corpus grows, coverage flat | mutations explore the same edges; add a dictionary |
| Exec/s drops over time | corpus bloat or a leak; minimise and check for state |
| Crash rate high, all the same stack | one bug, dedup and move on |

## 5. Ethics and scope

- Fuzz code you own, or code whose licence and the maintainer's process allow it. Upstream
  projects usually want a minimal repro, not a 200 GB corpus.
- Never point a harness at a live service to "fuzz the API". That is a load test on someone
  else's availability.
- Report upstream responsibly: minimal repro, version, sanitizer output, no exploit.
