<p align="center"><img src="../assets/brand-v2/logo-256.png" width="160" alt="Dance of Dragons"></p>

# Dance of Dragons: Harness Engineering for Autonomous Security Agents

**Whitepaper, version 1.4.0, 30 December 2026**
**Author:** Aarish Bhesania
**Licence:** MIT
**Status:** Public

A branded PDF edition of version 1.3.0 sits beside this file: [`whitepaper.pdf`](whitepaper.pdf).

## Abstract

Dance of Dragons, super-army edition, by Aarish Bhesania, is a defensive security
review harness for AI agents working on code the operator owns or is authorised
to test. Three self-contained parts carry defense (scoped, reversible,
evidence-grade assessment), forge (deterministic sanitizer-instrumented fuzzing),
toolchain (237 governed tools behind gates, licence and scope checks and an
evidence ledger) and review (upstream-review role army: coordinator, reviewers
A to E, Historian, Skeptic, Reproducer, Chair, Scribe, Reporter), plus a hunt
engine with value analysis across files, mined siblings and past fixes, checks for
agents and MCP servers, sealed proofs and a learning loop. The super-army protocol
runs 10 fronts against a 39-class taxonomy matrix with a completeness gate,
prediction intelligence ranks likely weakness locations before audit, DRACARYS
mode fires a second wave when a run finds zero, and noise and forensic modes
process rejected leads, scanner output and evidence with chain of custody. Any
agent can integrate via skill folder, MCP server, CLI or plain prompt; plain
Markdown, POSIX shell and Python 3 standard library, no service dependencies.
Limits are enforced in code: scope must validate before a target command runs,
rollback must be proven before a lab change, and a finding stands only with a
local reproduction, raw output and file:line evidence. Self-tests:
648 checks in the full package, all passing.

## 1. The problem

Three failure patterns recur when an autonomous agent does security work.

| Failure | What happens | Root cause |
|---|---|---|
| Scope drift | The agent follows a hostname, a redirect or a DNS record into a system nobody authorised | Scope lives in a PDF the agent never parses |
| Irreversible change | A test account, a firewall rule or a resource outlives the engagement | Rollback is assumed, never demonstrated |
| Unverifiable claims | The report says a finding exists; nobody can show the request that proved it | Evidence is screenshots and memory, not a hashed record |

Fuzzing has its own version: campaigns that run for weeks against a harness that reaches a small fraction of the code, produce crashes nobody can reproduce, and are judged by hours spent rather than edges covered.

Instructions alone do not fix any of these. An agent reading "stay in scope" still has to decide, at every command, what scope means. A gate that exits non-zero does not need interpretation.

## 2. Design principle: the harness contract

All parts share one definition. A harness makes a surface **exercisable, observable, reversible and safe**, and it has seven properties:

| Property | Defense | Forge |
|---|---|---|
| Scoped | `scope.yaml` plus `scope-guard.sh` | single entry point, no dispatcher |
| Isolated | snapshot and rollback proven first | one input, one path, stubbed system calls |
| Instrumented | packet capture, journal, proxy log | ASan, UBSan, MSan, KASAN plus coverage |
| Mapped | asset, identity and endpoint inventory | coverage map per input |
| Artefacted | minimal reproduction plus evidence bundle | minimised crashing input plus stack |
| Seeded | wordlists, prior findings | corpus plus dictionary |
| Repeatable | re-run in under 60 seconds | re-run byte-identical, no flakes |

The test applied to every step: if it cannot be re-run from scratch in under a minute, it is not a harness, it is a memory of a good afternoon.

Each skill has the same shape, so an agent that learns one can drive the other:

```
SKILL.md            frontmatter, doctrine, router table, contract, definition of done
references/NN-*.md  depth, one topic per file, routed from SKILL.md
scripts/*.sh|*.py   runnable, idempotent, --help on every entry point, JSONL logging
assets/*            templates the scripts copy or validate against
```

`SKILL.md` is a router, not a manual. It gives the agent one line per task and the file to open for it, which keeps the working context small and the agent on the right reference.

## 3. Defense: the assessment harness

### 3.1 Gates in code

| Gate | Check | Blocks |
|---|---|---|
| G1 scope valid | `scope.py --scope scope.yaml validate` exits 0 | every command that touches a target |
| G2 rollback proven | `lab.sh restore <name>` recorded in `checkpoint.json` | any change to a lab asset |

Scripts that need a gate call `checkpoint.sh require <phase>` and refuse to run without it. `scope.py validate` warns on wildcard-only scopes, scopes with no deny list, and hosts that resolve to private ranges without being listed. `lab.sh restore` recreates the container and asserts that the image digest and container identity changed where they should.

### 3.2 The evidence directory is the spine

Every script writes to one place:

```
evidence/
  scope.log              one JSONL line per guard decision
  actions.log            one JSONL line per command run
  telemetry/             packet capture, journal slice, proxy flows
  inventory/             hosts, endpoints, identities
  findings/F-0001/       finding.json, repro/, notes.md, shots/
  checkpoint.json        phases, timestamps, burn-down
  MANIFEST.sha256        hash of every file above, written last
  report.md              built from the findings tree
```

Because the directory is self-describing and hashed, the record can be verified without rerunning the engagement. That is the difference between a report and a claim.

### 3.3 Engagement lifecycle

```
RoE pre-flight -> scope.yaml -> validate (G1) -> lab snapshot -> restore proven (G2)
   -> telemetry on -> discovery and inventory -> findings, validated without exploitation
   -> dedupe -> CVSS score -> detection validation -> report -> teardown -> sealed evidence
```

| Phase | What the skill provides |
|---|---|
| Pre-flight | rules-of-engagement checklist: signatory per asset, blackouts, third-party consent, declared source IPs, tested SOC escalation, stop-work conditions, safe harbour |
| Discovery | passive OSINT, active discovery within scope, asset, endpoint and identity inventory |
| Posture review | cloud and IAM (AWS, Azure, GCP), containers and Kubernetes, CI/CD and supply chain, web and API |
| Validation | read-only techniques that prove a finding is real without exploiting it |
| Scoring | deduplication across tools, CVSS vector and score per finding |
| Detection | purple-team tests that are non-destructive and reversible, one technique at a time |
| Reporting | report, vendor advisory, client debrief, compliance mapping |
| Teardown | twelve-item cleanup checklist, credential rotation before record deletion, signed teardown report |

### 3.4 Detection coverage that stays honest

Most assessments skip the question clients value most: would the blue team have seen it? The skill records one row per test in `purple-coverage.csv` (technique, host, executed, detected, time to detect, rule, gap owner). `coverage.sh summary` reports the detection rate with its denominator, median time to detect and the untested count; `coverage.sh gaps` lists every gap with its owner. A technique absent from `mitre-map.csv` is reported as "not tested, by design". An honest gap is worth more than a fabricated detection rate.

### 3.5 Compliance mapping

Findings map to stable control identifiers so remediation lands where the organisation already tracks controls: ISO 27001:2022, SOC 2, PCI DSS 4.0, NIST CSF 2.0, and Indian instruments including the RBI Cyber Security Framework, SEBI CSCRF, CERT-In directions and the Digital Personal Data Protection Act, 2023. Identifiers carry their framework version, for example `iso27001:2022:A.8.5`.

## 4. Forge: the fuzzing harness builder

The doctrine in one line: **the harness is the vulnerability.** A mutator cannot find bugs in code the harness never reaches, so the budget goes to reach.

```
source -> harness-lint.py -> fixes -> sanitizer build -> fuzzer
dictionary <- dict-build.py      seeds <- seed-gen.py
corpus-min.py <- corpus <- coverage <- crashes -> triage.py -> ranked, deduplicated
```

| Capability | Detail |
|---|---|
| Scaffolding | `forge-init.sh` for C, C++, Rust, Go, Java, JavaScript and Python: harness, dictionary, Dockerfile, CI workflow |
| Engines | libFuzzer, AFL++, honggfuzz, Jazzer, Jazzer.js, Atheris, cargo-fuzz, native Go fuzzing |
| Sanitizers | ASan, UBSan, MSan, TSan, KASAN, HWASan, with flags and known false positives |
| Harness lint | flags time, randomness, network, threads, `getenv`, unbounded reads and missing size checks |
| Determinism | `bench.sh` measures outcome variance over N runs and fails on non-determinism before a long campaign |
| Corpus | `dict-build.py`, `seed-gen.py` from a grammar, `corpus-min.py` keeps one seed per new edge |
| Triage | stack normalisation, duplicate grouping, ranking by reach and frequency |
| CI | budgeted runs, regression corpus, coverage gate with a threshold |

## 5. Safety model

Both skills stop at the same boundary, and the boundary is a design decision, not an unfinished feature:

- no exploit weaponisation, working payloads or 0-day development;
- no command and control, implants, persistence or lateral movement;
- no evasion, obfuscation, anti-forensics, log tampering or defence bypass;
- no exfiltration, staging or bulk collection;
- no denial of service or load beyond the agreed rate;
- no testing of third parties; forge only targets source the operator controls.

Validation in defense means proving a finding without exploiting it. Triage in forge classifies a crash by bug class and reach, and stops there. A written scope that says "test everything" does not authorise a system outside the named estate.

## 6. Portability

Each skill is plain Markdown, POSIX shell and the Python 3 standard library, with no service dependencies.

| Host | Method |
|---|---|
| Claude Code | copy the folder to `~/.claude/skills/` or `.claude/skills/` |
| Claude projects, any LLM chat | add the single-file bundle as knowledge or system prompt |
| Cursor, Codex CLI, Gemini CLI, Windsurf, Cline, Roo | append the bundle to the host's instruction file |
| MCP-only hosts | serve the folder from a filesystem MCP server |

`tools/pack.sh --check` builds one upload archive per skill with `SKILL.md` at the archive root, a combined archive with all parts, single-file bundles and a checksum file.

## 7. Verification

| Check | Scope | Result at 1.3.0 |
|---|---|---|
| Structural tests | every routed file exists, every file is routed, frontmatter, versions | 159 checks, 0 errors |
| Unit tests | scope logic, triage, defense scripts, forge lint | 52 tests, all pass |
| Documentation checks | links and frontmatter | 39 checks, 0 errors |
| Defense self-test | end-to-end script behaviour | 31 passed, 0 failed |
| Forge self-test | end-to-end script behaviour | 27 passed, 0 failed |
| Continuous integration | shell syntax, shellcheck, ruff, Python 3.9 and 3.12, bundle build | every push and weekly |

## 8. Getting started

```bash
git clone https://github.com/bhesaniaaarish/dance-of-dragons.git
cd dance-of-dragons/skills/dance-of-dragons-defense
scripts/doctor.sh
scripts/scope-init.sh acme 2026-q1
scripts/scope.py --scope scope.yaml validate
scripts/lab.sh snapshot web && scripts/lab.sh restore web
```

```bash
cd dance-of-dragons/skills/dance-of-dragons-forge
scripts/doctor.sh
scripts/forge-init.sh c parse_thing ./src/parse.c
scripts/harness-lint.py fuzz/parse_thing_fuzz.c
scripts/bench.sh --runs 10 -- ./build/parse_thing_fuzz -runs=0
```

## 9. Conclusion

Autonomy changes who runs the procedure, not what makes it trustworthy. A scope that executes, a rollback that has been shown to work, a log of every decision and a hashed record at the end are what make an assessment defensible, whether a person or an agent performed it. Dance of Dragons packages those properties as skills any agent can load, and refuses, in code, the steps that would make it dangerous.

---

Author: **Aarish Bhesania** · [github.com/bhesaniaaarish](https://github.com/bhesaniaaarish) · MIT licence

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

Self-test results, 2026-12-26: review selftest 278 passed, 0 failed; defense 36 passed; forge 27 passed; toolchain 28 passed. Gate on a blank matrix: INCOMPLETE, 39 cells unchecked, non-zero exit, as designed.

Full detail: [super-army.md](super-army.md), and the skill references `super-army.md`, `coverage-universe.md`, `upstream-review.md`, `dracarys-forensics.md`, `prediction-engine.md`, `tool-inventory.md`.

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
