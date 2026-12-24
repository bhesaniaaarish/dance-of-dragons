# Project layout

What `forge-init.sh` creates, and what each file is for.

```
fuzz/
  <name>_fuzz.c          the harness (one input, one path)
  <name>.dict            dictionary: magic values and keywords
  ANALYSIS.md            entry point, input model, reached and unreached code
  README.md              build and run commands for this harness
  Dockerfile.fuzz        pinned container, so a crash replays in a year
  env.sh                 sanitizer environment; part of the crash record
  corpus/                seed corpus, committed
  regression/            one input per fixed bug, replayed in CI
  crashes/               fuzzer artefacts, git-ignored
.github/workflows/
  fuzz.yml               smoke on every PR, budgeted nightly
```

## Rules for the layout

| Rule | Why |
|---|---|
| Corpus is files, not a tarball | reviewable, mergeable, diffable |
| Regression corpus is separate from seed corpus | a crash is not a seed; it is a test |
| `crashes/` is git-ignored | artefacts are large and are triaged, not committed |
| One harness per entry point | a harness that reaches two paths cannot be attributed |
| `ANALYSIS.md` lives with the harness | the next person should not have to rediscover the format |

## Naming

- Harness file: `<target>_fuzz.<ext>` — so `harness-lint.py fuzz/` finds it.
- Corpus seed: any name; use `seed-<feature>-<n>` for readability.
- Regression input: `<bug-id>.bin`, matching the tracker id.
- Crash record: `C-<group-hash>.json`, written by `triage.py --record`.
