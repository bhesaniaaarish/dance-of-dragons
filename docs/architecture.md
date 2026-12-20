<p align="right"><img src="../assets/brand-v2/logo-128.png" width="56" alt="Dance of Dragons"></p>

# Architecture

## Two skills, one shape

Both skills follow the same contract so that an agent which learns one can drive the other:

```
SKILL.md          frontmatter, doctrine, router table, contract, definition of done
references/NN-*.md depth, one topic per file, routed from SKILL.md
scripts/*.sh|*.py runnable, idempotent, --help on every entry point, JSONL logging
assets/*          templates the scripts copy or validate against
```

The router is the interface. `SKILL.md` never inlines a whole reference; it gives the agent
one line per task so the right file is opened for the right job. `tests/structure.py`
enforces the two-way link: every routed file exists, every file is routed.

## The harness contract

A harness, in both skills, is a thing that makes a surface **exercisable, observable,
reversible and safe**. The seven properties:

| Property | defense | forge |
|---|---|---|
| Scoped | `scope.yaml` + `scope-guard.sh` | single entry point, no dispatcher |
| Isolated | snapshot + rollback proven first | one input, one path, stubbed syscalls |
| Instrumented | pcap, journal, proxy log | ASan/UBSan/MSan/KASAN + coverage |
| Mapped | asset, identity and endpoint inventory | coverage map per input |
| Artefacted | minimal repro + evidence bundle | minimised crashing input + stack |
| Seeded | wordlists, prior findings, harvested tokens | corpus + dictionary |
| Repeatable | re-run in under 60 seconds | re-run byte-identical, no flakes |

If a step cannot be re-run from scratch in under a minute, it is not a harness — it is a
memory of a good afternoon. Both skills treat that sentence as a test.

## Data flow, defense

```
scope.yaml ──> scope.py ──> scope-guard.sh ──> any command
                                  │
                                  └──> $EVIDENCE_DIR/scope.log  (JSONL, every decision)

lab.sh snapshot ──> image digest ──> lab.sh restore ──> new container, same digest, verified

finding.sh new ──> findings/F-000N/finding.json ──> dedupe.py ──> score.py
                                                          │
                                                          └──> report.sh build
                                                                   │
evidence.sh hash ──> MANIFEST.sha256 ──────────────────────────────┘
```

## Data flow, forge

```
source ──> harness-lint.py ──> fixes ──> build (sanitizer) ──> fuzzer
                                                              │
dictionary <── dict-build.py <── binary/source                 │
seeds      <── seed-gen.py   <── grammar                       │
                                                              v
corpus-min.py <── corpus <── coverage  <──────────────  crashes ──> triage.py ──> ranked
```

## Why the evidence directory is the spine (defense)

Every script writes to one place, `${EVIDENCE_DIR:-./evidence}`:

```
evidence/
  scope.log              JSONL, one line per guard decision
  actions.log            JSONL, one line per command run
  telemetry/             pcap, journal slice, proxy flows
  inventory/             hosts.jsonl, endpoints.jsonl, identities.jsonl
  findings/F-0001/       finding.json, repro/, notes.md, shots/
  checkpoint.json        phases, timestamps, burn-down
  MANIFEST.sha256        hash of every file above, written last
  report.md              built from the findings tree
```

Because the directory is self-describing and hashed, a third party can verify the record
without rerunning the engagement. That is the difference between a report and a claim.

## Failure modes the design assumes

1. **The operator skips the gate.** Scripts that need a gate call `checkpoint.sh require
   <phase>` and refuse to run without it. Gates are code, not etiquette.
2. **The scope file is wrong.** `scope.py validate` warns on wildcard-only scopes, scopes
   with no deny list, and hosts that resolve to private ranges without being listed.
3. **The lab does not actually roll back.** `lab.sh restore` recreates the container and
   asserts the image digest and container id both changed where they should.
4. **The harness is flaky.** `bench.sh` measures outcome variance over N runs and fails on
   non-determinism before you spend a night fuzzing.
5. **The corpus is empty.** `doctor.sh` warns; `dict-build.py` and `seed-gen.py` exist so the
   answer is never "run longer".
