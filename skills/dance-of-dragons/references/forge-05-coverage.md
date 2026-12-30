# 05 — Coverage

Purpose: measure what the harness actually reaches, and turn that into a gate.

## 1. Three numbers that matter

| Number | Meaning | Good |
|---|---|---|
| Edge coverage | distinct edges executed | rising, then flat |
| Line coverage of the target module | how much code you touched | 60-90% for a mature harness |
| Uncovered blocks in the parser | where bugs hide | a to-do list |

## 2. libFuzzer and sancov

```bash
# coverage build
clang -g -O1 -fprofile-instr-generate -fcoverage-mapping \
      -o fuzzer_cov harness.c target.c
./fuzzer_cov corpus/ -runs=0 -print_coverage=1
```

For per-file reports, use llvm-cov:

```bash
LLVM_PROFILE_FILE="cov-%p.profraw" ./fuzzer_cov corpus/ -runs=0
llvm-profdata merge -sparse cov-*.profraw -o cov.profdata
llvm-cov report ./fuzzer_cov -instr-profile=cov.profdata --sources src/
llvm-cov show   ./fuzzer_cov -instr-profile=cov.profdata src/parse.c > cov.txt
```

## 3. GCC and gcov

```bash
gcc -g -O0 --coverage -o harness_cov harness.c target.c
./harness_cov corpus/*
gcov -b -c target.c
```

`--coverage` writes `.gcda` per run. Use `-O0` for readable branch data, accept the speed.

## 4. Per-input coverage maps

When the corpus minimiser needs to know which seed adds which edge:

```bash
LLVM_PROFILE_FILE="maps/%p.profraw" ./fuzzer_cov corpus/seed-001 -runs=1
llvm-profdata merge -sparse maps/*.profraw -o maps/all.profdata
llvm-cov export ./fuzzer_cov -instr-profile=maps/all.profdata -format=lcov > cov.info
```

`scripts/forge/corpus-min.py --coverage cov.info` keeps one seed per edge set.

## 5. A gate that does not rot

Set the threshold on the **target module**, not the project:

```yaml
# .github/workflows/fuzz.yml
- name: coverage gate
  run: scripts/forge/cov-report.sh --threshold 70 --sources src/parse
```

Rules:

1. A new harness starts below the gate. Set the gate to today's number plus one, then raise it.
2. Never lower the gate to make a build pass. Fix the harness or accept the coverage debt in
   writing.
3. Exclude generated code, vendored dependencies and platform shims, explicitly, in
   `fuzz/coverage.ignore`.

## 6. Reading a coverage report

| Pattern | Meaning | Action |
|---|---|---|
| Header parsed, body at 5% | mutations die at a length or checksum check | dictionary, or a seed with valid checksum |
| One branch never taken | a flag or version never set | structure-aware mutator or hand-made seed |
| 90% lines, 40% branches | only one path through each function | add seeds that flip each flag |
| New code uncovered after a change | harness did not grow with the target | extend the harness in the same PR |

## 7. Coverage is not correctness

A harness at 100% line coverage can still miss every logic bug, because coverage says "this
line ran", not "this state was reachable". Pair coverage with:

- assertions the sanitizer cannot make (`assert(invariant)` is a bug detector under fuzzing);
- property checks in a differential harness;
- state sequences in a structured harness.

## 8. Anti-patterns

- Quoting project-wide coverage (it includes code the harness never calls).
- Measuring coverage on a `-O0` build and quoting the speed of an `-O1` build.
- A gate with no baseline, which fails the first honest run and gets disabled.
- Merging coverage profiles from different builds; the line tables will not match.
