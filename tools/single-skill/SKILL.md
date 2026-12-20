---
name: dance-of-dragons
description: Two harness skills in one package. dance-of-dragons-defense is a repeatable, reversible, evidence-grade security assessment harness for estates you own or are authorised in writing to test, covering executable scope, a rules-of-engagement pre-flight checklist, proven rollback, telemetry, asset and identity inventory, finding validation without exploitation, deduplication, CVSS scoring, a detection coverage matrix with gap owners, evidence manifests, vendor advisories, client debriefs, report build and teardown. dance-of-dragons-forge builds deterministic, sanitizer-instrumented fuzzing harnesses for source you control, covering scaffolding for seven languages, harness lint, dictionaries, corpus minimisation, crash triage, coverage gates and CI. Use either half on its own. No exploit weaponisation, no command and control, no evasion, no persistence, no exfiltration, no anti-forensics.
license: MIT
version: 1.3.0
---

# Dance of Dragons

Two harnesses, one skill. Pick the half you need; the routers below never mix.

A harness makes a surface **exercisable, observable, reversible and safe**. That sentence is
the whole doctrine, and it is why the offensive half of a pen test is out of scope here: an
artefact that weaponises a finding is not a harness, it is a liability.

| Half | What it does | Use when |
|---|---|---|
| **defense** | Assesses an estate you own or are authorised to test | You need scope enforcement, a disposable lab, telemetry, evidence and a report |
| **forge** | Fuzzes source code you control | You need a deterministic harness, a corpus, triage and a coverage gate |

## Non-goals (both halves)

No exploit weaponisation, no working payloads, no 0-day development. No command and control,
implants, persistence or lateral movement. No evasion, obfuscation, log tampering or
anti-forensics. No exfiltration or bulk collection. No denial of service. Validation in the
defense half means proving a finding is real **without exploiting it**.

## Start here — defense

```bash
scripts/defense/doctor.sh                              # what the host has
scripts/defense/scope-init.sh acme 2026-q1             # scope.yaml from the template
$EDITOR scope.yaml                                     # allow, deny, windows, limits
scripts/defense/scope.py --scope scope.yaml validate   # gate G1
scripts/defense/lab.sh snapshot web                    # gate G2 needs a restore
scripts/defense/lab.sh restore web                     # proves rollback
scripts/defense/checkpoint.sh init --window 5d
scripts/defense/telemetry.sh start
```

Two gates are enforced in code, not etiquette:

| Gate | Check | Blocks |
|---|---|---|
| G1 scope valid | `scripts/defense/scope.py --scope scope.yaml validate` exits 0 | every command that touches a target |
| G2 rollback proven | `scripts/defense/lab.sh restore <name>` recorded | any change to a lab asset |

### Defense router

| Task | Open |
|---|---|
| Authorisation, RoE, data handling, retention, law | `references/defense-00-doctrine.md` |
| Scope file, guard, lab, telemetry, checkpoints, burn-down | `references/defense-01-foundation.md` |
| Passive OSINT, active discovery, asset and endpoint inventory | `references/defense-02-discovery.md` |
| Proving a finding without exploitation, evidence sufficiency | `references/defense-03-validation.md` |
| Cloud posture, IAM graph, logging coverage | `references/defense-04-cloud-identity.md` |
| Containers, Kubernetes, CI/CD, supply chain, SBOM | `references/defense-05-containers-cicd.md` |
| Web, API, auth matrix, rate limits, OWASP mapping | `references/defense-06-appsec.md` |
| Detection validation, purple-team runs, ATT&CK, MTTD, coverage matrix, gap owners | `references/defense-07-detection-validation.md` |
| Evidence bundle, chain of custody, finding schema, report, advisory, debrief | `references/defense-08-evidence-report.md` |
| Teardown, credential rotation, artefact purge, sign-off | `references/defense-09-cleanup.md` |
| Tool inventory, pinned versions, install groups | `references/defense-10-tooling.md` |
| Compliance mapping (ISO 27001, SOC 2, PCI DSS, NIST, India) | `references/defense-11-compliance.md` |
| When a script fails | `references/defense-12-troubleshooting.md` |
| "What am I even looking at?" | `assets/defense/asset-selector.md` |

### Defense commands

| Command | Does |
|---|---|
| `scripts/defense/scope-guard.sh check\|filter\|exec` | the only path to a target; deny wins, every decision logged |
| `scripts/defense/lab.sh snapshot\|restore\|list\|drop` | container lab; restore recreates and verifies the digest |
| `scripts/defense/telemetry.sh start\|stop\|status` | pcap, journal slice, action log |
| `scripts/defense/inventory.sh hosts\|ports\|endpoints\|identities` | JSONL inventory, scope-checked |
| `scripts/defense/finding.sh new\|list\|update\|close\|validate` | schema-validated findings |
| `scripts/defense/dedupe.py` | collapse duplicates by fingerprint |
| `scripts/defense/score.py` | CVSS v3.1 base plus business-context priority |
| `scripts/defense/evidence.sh record\|hash\|verify\|bundle` | manifest, verification, sealed bundle |
| `scripts/defense/coverage.sh record\|summary\|gaps` | detection coverage matrix, rate, median MTTD, gap owners |
| `scripts/defense/report.sh init\|build` | engagement tree and Markdown report |
| `scripts/defense/checkpoint.sh init\|phase\|require\|status` | phases and time burn-down |
| `scripts/defense/cleanup.sh [--apply]` | teardown checklist, dry-run by default |
| `scripts/defense/install.sh --profile <group>` | pinned, dry-runnable tool install |
| `scripts/defense/selftest.sh` | end-to-end exercise in a throwaway directory |

### Defense phases

```
authorise ─> baseline ─> discover ─> validate ─> evidence ─> report ─> restore
    G1          G2          │            │            │          │         │
                            └── inventory ┘            └─ dedupe ─┘         │
                                                          score             └─ sign-off
```

Done when: scope archived, every phase recorded with `restore` last, every finding has
evidence and a score, the coverage matrix is complete with an owner against every gap, the
manifest verifies, the report is built from the tree, the debrief is held, teardown is
signed, credentials are rotated and the retention date is written down.

## Start here — forge

```bash
scripts/forge/doctor.sh                                  # compilers, sanitizers, fuzzers
scripts/forge/forge-init.sh c parse_thing ./src/parse.c  # scaffold harness, dict, Dockerfile, CI
scripts/forge/harness-lint.py fuzz/parse_thing_fuzz.c    # non-determinism and isolation smells
scripts/forge/dict-build.py ./build/parse_thing -o fuzz/parse_thing.dict
scripts/forge/bench.sh --runs 10 -- ./build/parse_thing_fuzz -runs=0
```

If `bench.sh` reports variance, fix the harness before a long campaign. A flaky harness
produces unreproducible crashes, and an unreproducible crash is a lost week.

### Forge router

| Task | Open |
|---|---|
| Doctrine, the contract, when not to fuzz | `references/forge-00-doctrine.md` |
| Attack surface, entry points, input model | `references/forge-01-target-analysis.md` |
| Harness patterns per language, isolation, stubbing | `references/forge-02-harness-patterns.md` |
| ASan, UBSan, MSan, TSan, KASAN, flags, false positives | `references/forge-03-sanitizers.md` |
| libFuzzer, AFL++, honggfuzz, Jazzer, Atheris, Go | `references/forge-04-fuzzers.md` |
| Coverage: sancov, llvm-cov, gcov, per-input maps, gates | `references/forge-05-coverage.md` |
| Corpus design, dictionaries, grammars | `references/forge-06-corpus-dictionary.md` |
| Triage: dedup, minimisation, root cause, severity | `references/forge-07-triage.md` |
| CI: budgeted runs, regression corpus, artefacts | `references/forge-08-ci.md` |
| Determinism, pinning, replaying an old crash | `references/forge-09-reproducibility.md` |
| Metrics, budgets, anti-patterns | `references/forge-10-metrics-antipatterns.md` |
| Nothing crashes, or everything does | `references/forge-11-troubleshooting.md` |

### Forge commands

| Command | Does |
|---|---|
| `scripts/forge/forge-init.sh LANG NAME TARGET` | scaffold `fuzz/`, dict, Dockerfile, CI, ANALYSIS.md |
| `scripts/forge/harness-lint.py FILE...` | clock, RNG, network, threads, env, unbounded reads, missing size guard |
| `scripts/forge/dict-build.py TARGET` | dictionary from a binary or a source tree |
| `scripts/forge/seed-gen.py GRAMMAR` | deterministic structured seeds |
| `scripts/forge/corpus-min.py DIR` | collapse duplicates, or keep one seed per coverage set |
| `scripts/forge/triage.py DIR...` | normalise stacks, group duplicates, rank, write crash records |
| `scripts/forge/cov-report.sh --lcov FILE` | coverage summary and threshold gate |
| `scripts/forge/bench.sh -- CMD` | execution rate, variance, flake detection |
| `scripts/forge/selftest.sh` | end-to-end exercise in a throwaway project |

Done when: the harness reaches the intended entry point (verified by coverage), a sanitizer
build is clean on the seed corpus, the lint is clean or explained, `bench.sh` shows under 1%
variance, corpus and dictionary are committed and minimal, the coverage gate is in CI, every
crash is triaged, and the regression corpus holds one input per bug.

## Layout of this package

```
SKILL.md                  this file: both routers
references/               defense-00..12, forge-00..11
scripts/defense/          scope, lab, telemetry, inventory, findings, evidence, report, teardown
scripts/forge/            scaffold, lint, dict, corpus, triage, coverage, bench
assets/defense/           scope.yaml, lab.conf, finding schema, RoE plus pre-flight checklist,
                          report template, advisory, debrief, coverage matrix, MITRE map, selector
assets/forge/             harness templates for seven languages, Dockerfile, CI, grammar, dict
```

Every script finds the skill root by walking up to this `SKILL.md`, so the tree can be moved,
renamed or nested without editing anything.

## Verify the package

```bash
scripts/defense/selftest.sh      # 31 checks, no network, no targets touched
scripts/forge/selftest.sh        # 27 checks, throwaway project
```

Both run entirely in a temporary directory and exit non-zero on the first failure.
