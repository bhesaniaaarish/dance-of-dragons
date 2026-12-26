<p align="right"><img src="../assets/brand-v2/logo-128.png" width="56" alt="Dance of Dragons"></p>

# Architecture

## Three parts, one shape

All three parts (defense/forge, toolchain, review/hunt) follow the same contract so that an agent which learns one can drive the others:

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

## Super-army enhancement (2026-12-26)

Author: Aarish Bhesania. Additive update: nothing existing was removed.

Dance of Dragons now runs a super-army protocol by default on "find 0 day" and "full army" requests:

- **Super-army protocol:** 10 fronts by attack surface, coordinator, root-cause deduplication, sceptic board, completeness gate, second wave.
- **39-class attack taxonomy matrix:** authn/authz fail-open, policy evaluation, identity and revocation, config admission, consensus and Byzantine behaviour, gossip and discovery, serialization, resource exhaustion (CPU, memory, disk, goroutine, file descriptor, amplification ratio), panic and crash-loop, state and ledger integrity, private data, lifecycle and supply-chain duplicate entries, gateway and API pre-auth, crypto misuse, concurrency, error paths, incomplete-fix sibling variants, confused deputy, unbounded collections at trust boundaries, reflection and echo amplification, cache and registry poisoning, leak and retention, timing and lockout, tar and archive extraction, injection, SSRF and path traversal, dependency and CVE archaeology, duplicate and replay, empty/zero/overflow boundaries, state-machine abuse, parser differentials, signature verification cost and order, metric and log cardinality, stream concurrency and idle timeout. Each class carries where to look, the invariant, a proof-of-concept pattern and a severity guide.
- **Prediction intelligence engine:** 12 weighted signals (churn, complexity, recent change, author count, trust-boundary distance, input reachability, error-handling density, clone or sibling of a known CVE or prior fix, dependency age, test coverage gaps, to-do density, unsafe API density) produce a ranked hunt queue with predicted weakness class and confidence. Scores update live as findings land and calibrate after each run.
- **Upstream-review role army:** Coordinator, Reviewers A (forward from input), B (backward from call sites, sibling comparison), C (arithmetic and sizes), D (lifetime and cleanup), E (checks, config, reachability, DEFAULT versus NON-DEFAULT), Historian (past-fix sibling hunt), Skeptic, Reproducer engineer (sanitizer and plain builds, reducer, backtrace), Chair (0 to 12 scoring rubric), Scribe (append-only ledger with evidence-hash stall detection), Reporter (upstream report structure). Proposer and scorer are always different agents; consensus is never a gate; a sanitizer trace or local proof decides.
- **Tool inventory:** authorised pentest and review tool catalog by class (sanitizers, fuzzers, SAST, DAST, SCA, secrets, container and Kubernetes, mobile, firmware, web, network, identity lab, Kali and Metasploit tool classes as reference taxonomy for authorised local testing), vendored versus external, fallbacks and false-positive handling.
- **All languages, all devices:** per-language hunt packs (Go, Rust, C/C++, Java/JVM, Python, JavaScript/TypeScript, Solidity, SQL, shell, config and protobuf) and platform surfaces (server, mobile, embedded and firmware, browser and WASM, cloud, Kubernetes, containers, CI/CD supply chain, network protocols, databases, queues, AI/ML and MCP/agent surfaces), with a missing-coverage sweep over generated code, vendored dependencies, build scripts, feature flags, legacy, error, recovery, upgrade and admin paths.
- **DRACARYS MODE:** zero confirmed critical/high findings on a full run fires a second wave automatically: all lenses reversed, taxonomy cells rechecked by different agents, boundary-value probing, longer mutation fuzzing, full-history historian across branches and tags, dependency and generated code, race stress, amplification measurement on every entry point, prediction re-rank. It ends with findings or a signed completeness statement. A clean verdict is never declared on a first pass.
- **Noise forensics and forensic mode:** rejected leads, scanner output, failed proofs, flaky tests and warnings are clustered and re-examined; wrongly rejected leads are resurrected. Forensic agents provide timeline reconstruction, artifact preservation with hashes, chain of custody, diff, log, crash and artifact analysis, and exposure windows.
- **Completeness gate:** 100 percent taxonomy matrix target, coverage percent per language, device and cell, residual risk stated plainly. The gate refuses a clean verdict while any cell is unchecked.

Invoke: "Dance of Dragons, find 0 day in <target>", "full army", "super army", "dracarys", "forensic mode".

Self-test results, 2026-12-26: review selftest 278 passed, 0 failed; defense 36 passed; forge 27 passed; toolchain 35 passed. Gate on a blank matrix: INCOMPLETE, 39 cells unchecked, non-zero exit, as designed.

Full detail: [super-army.md](super-army.md) where present, and the skill references `super-army.md`, `coverage-universe.md`, `upstream-review.md`, `dracarys-forensics.md`, `prediction-engine.md`, `tool-inventory.md`.

## MCP integration and agent integration (2026-12-26)

Author: Aarish Bhesania. Any MCP-capable agent can integrate Dance of Dragons
through `mcp/server.py`: Python 3 standard library only, stdio JSON-RPC, no
dependencies, no network port. Tools: `super_army_plan`,
`completeness_gate`, `prediction_queue`, `taxonomy`, `dracarys_checklist`,
`forensic_checklist`, `finding_note_template`. Prompts: `super_army_audit`,
`dracarys`. Resources: `dod://taxonomy`, `dod://finding-template`.
Configuration for generic stdio clients, Claude Code, Cursor and VS Code,
plus non-MCP routes (skill zip, folder skill, plain prompt preamble, CLI,
HTTP bridge note) are in `mcp/README.md`. Verified 2026-12-26: initialize,
tools/list and one call per tool passed locally.
