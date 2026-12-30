# 08 — CI

Purpose: run fuzzing where it survives — a fast smoke gate on every pull request and a budgeted
nightly job with artefacts.

## 1. Two jobs, not one

| Job | Trigger | Budget | Purpose |
|---|---|---|---|
| smoke | every PR | 60-120 s | the harness still builds and the seed corpus is clean |
| nightly | schedule | 2-8 h | find new bugs |
| regression | every PR | 10 s | replay `fuzz/regression/`, must be clean |

A single long job in the PR pipeline gets disabled within a month. Split it.

## 2. Smoke job

```yaml
- name: build harness
  run: |
    cmake -B build -DCMAKE_C_COMPILER=clang -DCMAKE_C_FLAGS="-fsanitize=fuzzer,address,undefined -g -O1"
    cmake --build build --target fuzz_parse
- name: seed corpus is clean
  run: ./build/fuzz_parse fuzz/corpus -runs=0 -timeout=10
- name: regression corpus is clean
  run: ./build/fuzz_parse fuzz/regression -runs=0 -timeout=10
- name: lint the harness
  run: scripts/forge/harness-lint.py fuzz/*.c
```

## 3. Nightly job

```yaml
- name: fuzz
  run: |
    ./build/fuzz_parse fuzz/corpus \
      -max_total_time=14400 -max_len=65536 -timeout=10 \
      -artifact_prefix=artifacts/ -dict=fuzz/parse.dict \
      -print_final_stats=1
  continue-on-error: true
- uses: actions/upload-artifact@v4
  with:
    name: crashes-${{ github.run_id }}
    path: artifacts/
    if-no-files-found: ignore
```

`continue-on-error: true` on the fuzz step is deliberate: a crash is a finding, not a broken
build, and the upload must still run.

## 4. Caching

| Thing | Cache key | Why |
|---|---|---|
| Corpus | `fuzz-corpus-${{ hashFiles('fuzz/seed/**') }}` | a night's growth should not be lost |
| Build | compiler + flags hash | rebuild only when the build changes |
| Coverage profile | build hash | merging stale profiles gives wrong numbers |

Cache the corpus but commit the seed subset. Cache miss costs time, not correctness.

## 5. Artefacts that make a crash actionable

| Artefact | Why |
|---|---|
| The crash input | reproducible by hand |
| The sanitizer report | the stack, without re-running |
| Build id (commit + flags) | tells you which binary |
| `harness-lint.py` output | rules out harness bugs |
| Corpus state at exit | restart without re-exploring |

## 6. Concurrency and resources

| Setting | Guidance |
|---|---|
| workers | cores on the runner, minus one |
| memory | `-rss_limit_mb` at 50% of the runner's RAM |
| timeout | 2x the slowest seed |
| disk | cap corpus growth; minimise weekly |

GitHub-hosted runners give 2-4 cores. A 4-hour nightly on 4 workers is roughly 60M executions
for a fast target — enough to find shallow bugs, not enough for a mature target. For mature
targets, run on dedicated hardware and use CI only for regression.

## 7. Failure policy

| Event | Build result | Action |
|---|---|---|
| New crash in nightly | green, artefact uploaded | triage within a week |
| Crash in regression corpus | red | a fixed bug came back: block the merge |
| Harness lint failure | red | fix before merging |
| Coverage below gate | red | fix the harness or record the debt |
| Timeout in smoke | red | the seed corpus has a slow input |

## 8. Anti-patterns

- Fuzzing in the PR job with no time budget. The queue backs up and someone disables it.
- Uploading a 5 GB corpus as an artefact. Upload crashes and a minimised corpus.
- No `-print_final_stats`. You cannot tell whether the run did anything.
- Marking the nightly red on a crash. Red means "the pipeline is broken"; a crash is data.
