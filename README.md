<p align="center"><img src="assets/brand-v2/banner.png" alt="Dance of Dragons" width="100%"></p>

<p align="center">
<a href="https://github.com/bhesaniaaarish/dance-of-dragons/actions/workflows/validate.yml"><img src="https://github.com/bhesaniaaarish/dance-of-dragons/actions/workflows/validate.yml/badge.svg" alt="validate"></a>
<img src="https://img.shields.io/badge/version-2.43.0-E8B436" alt="version 2.43.0">
<img src="https://img.shields.io/badge/licence-MIT-0F1B3D" alt="MIT licence">
<img src="https://img.shields.io/badge/scope-defensive%20only-C99319" alt="defensive only">
</p>

# Dance of Dragons

**Author:** Aarish Bhesania · **Whitepaper:** [Markdown](docs/whitepaper.md) · [PDF](docs/whitepaper.pdf)

## About

Dance of Dragons, super-army edition, by Aarish Bhesania, is a defensive security
review harness for AI agents. It finds, proves and helps fix weaknesses in code you
own or are authorised to test, locally, with evidence a third party can verify.

**Whitepaper:** [Read the whitepaper (Markdown)](docs/whitepaper.md) · [Download the whitepaper (PDF)](docs/whitepaper.pdf)

Three self-contained parts, one repository. Drop any part into any agent and it
works, or integrate the whole package via skill, MCP server, CLI or plain prompt:
plain Markdown, POSIX shell and Python 3 standard library, no service dependencies.

What it does:
- Defense: scoped, reversible, evidence-grade security assessment. Scope enforced
  in code, rollback proven before change, hashed evidence, clean teardown.
- Forge: deterministic, sanitizer-instrumented fuzzing harnesses for your own code,
  with corpus, dictionary, triage and CI.
- Toolchain: 237 governed security tools, MCP servers and skill libraries, each
  behind a gate, licence check, scope check and evidence ledger, plus one list from
  many scanners (`fuse.py`).
- Review: upstream-review role army. Coordinator, reviewers A to E, Historian,
  Skeptic, Reproducer, Chair, Scribe, Reporter. Pinned commit, local build,
  sanitizer trace, reduced input, patch and regression test.
- Hunt engine: one command, `hunt/scripts/dragon.py REPO`. Follows outside values across
  files in Python, Java, JavaScript, TypeScript, C and C++; looks for pairs that should agree
  and do not, twins that lost a check, past mistakes that are still there and codecs that do not
  round-trip; checks AI agents, MCP servers and skills; argues against every lead; proves
  it in a sealed local run; and learns from outcomes. Rules cover more languages, containers,
  cloud and CI.
- Super-army protocol: 10 fronts by attack surface, 39-class taxonomy matrix,
  completeness gate, prediction intelligence ranking likely weakness first,
  all languages, all devices and platforms.
- Modes: DRACARYS second wave when a run finds zero, noise forensics on rejected
  leads and scanner output, forensic mode with timeline, preservation and custody.
- MCP server (`mcp/server.py`, stdio, standard library only): super_army_plan,
  completeness_gate, prediction_queue, taxonomy, dracarys_checklist,
  forensic_checklist, finding_note_template, for any MCP agent.
- Self-tests: hunt 278, defense 36, forge 27, toolchain 28, all passing.
- Invoke: "Dance of Dragons, find 0 day in <target>", "full army", "super army",
  "dracarys", "forensic mode".

Defensive only, authorised work only. No exploit weaponisation, command and
control, evasion, persistence, exfiltration or anti-forensics.

## How to do and use

Before you run it, read the [whitepaper (Markdown)](docs/whitepaper.md) or [whitepaper (PDF)](docs/whitepaper.pdf): problem, harness contract, all parts, safety model, verification. Full documentation index: [docs/README.md](docs/README.md).

Install routes, pick one:
1. Skill zip: download the complete package, unzip, load all three parts into
   your agent skills path.
2. Folder skill: `git clone https://github.com/bhesaniaaarish/dance-of-dragons.git`
   then copy `skills/dance-of-dragons/` into the agent skills directory.
   Scripts run through their interpreter (`bash script.sh`, `python3 script.py`)
   so a fresh clone works without the executable bit; `chmod +x` on the
   scripts is optional for direct invocation.
3. MCP: `claude mcp add dance-of-dragons -- python3 /path/to/dance-of-dragons/mcp/server.py`
   or generic stdio config with command `python3`, args `["/path/to/dance-of-dragons/mcp/server.py"]`.
   Verify: `printf '%s\n%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | python3 mcp/server.py`
4. CLI: run scripts directly, each has `--help`. Defense: `scripts/doctor.sh`,
   `scripts/scope-init.sh`, `scripts/scope.py validate`. Forge: `scripts/doctor.sh`,
   `scripts/forge-init.sh`. Gate: `python3 skills/dance-of-dragons/hunt/scripts/super-army-gate.py skills/dance-of-dragons/hunt/assets/super-army-matrix.csv`.
5. Prompt: paste the master preamble and role prompts from
   the super-army protocol in [`docs/super-army.md`](docs/super-army.md) into any agent.

Invoke: "Dance of Dragons, find 0 day in <target>", "full army", "super army",
"dracarys", "forensic mode".

Step-by-step run:
1. Intake: pin commit SHA, confirm authorisation and scope, build locally, record
   test baseline. No reading before build passes.
2. Surface: inventory entry points with trust level, file:line each.
3. Prediction queue: score files and entry points, hunt likeliest weakness first.
4. Army fronts: 10 fronts by attack surface against the 39-class matrix;
   reviewers A to E plus Historian past-fix sibling hunt.
5. Sceptic and Chair: sceptic tries to break each finding, Chair scores 0 to 12,
   proposer never scores own finding.
6. Reproducer: smallest local PoC, sanitizer and plain build, raw output, reduced
   input, regression test.
7. Completeness gate: every matrix cell checked, finding, rejected with reason,
   or not applicable. Blank cell means INCOMPLETE.
8. DRACARYS if zero: second wave, lenses reversed, deeper history, longer
   fuzzing, completeness statement with residual risk.
9. Noise and forensics: cluster rejected leads and scanner output, resurrect or
   confirm-reject; timeline, custody, exposure windows.
10. Report: ranked findings, CVSS, PoC evidence, suggested fix, rejected list,
    coverage percent, areas not covered. Private advisory form ready to paste.

Outputs: findings pack, evidence ledger with hashes, matrix with coverage,
prediction queue, noise report, forensic timeline, patch and regression test.

Self-tests: hunt 278, defense 36, forge 27, toolchain 28, all passing.


| Skill | What it is | Use it when |
|---|---|---|
| [`dance-of-dragons-defense`](skills/dance-of-dragons-defense/SKILL.md) | A repeatable, reversible, evidence-grade **security assessment harness** | You are assessing an estate you own or are contractually authorised to test, and you need scope enforcement, a disposable lab, telemetry, inventory, evidence, a report, and a clean teardown |
| [`dance-of-dragons-forge`](skills/dance-of-dragons-forge/SKILL.md) | A **harness engineering** skill for fuzzing and testing your own code | You want a deterministic, sanitizer-instrumented, coverage-aware fuzzing harness with corpus, dictionary, triage and CI, for software you build |

They are separate on purpose. `defense` never weaponises a finding; `forge` only ever points
at source you control. Neither ships C2, evasion, persistence, exfiltration or
anti-forensics, and neither will help you build them.

### The full package

[`skills/dance-of-dragons`](skills/dance-of-dragons/SKILL.md) is the full package at version
2.43.0: defense and forge plus the tool layer, review pipeline, hunt engine, prediction
engine and MCP server, in one package.

| Part | What it is | Use it when |
|---|---|---|
| **toolchain** | The governed tool layer — 237 security tools, MCP servers and skill libraries, each behind a gate, a licence check, a scope check and an evidence ledger | You want an agent to run real tooling without losing control of it |
| **review** | The upstream-review pipeline — twelve roles across five review lenses plus a historian, a skeptic, a reproducer, a chair and an append-only ledger; clone at a pinned commit, build locally, confirm with a sanitizer trace and a reduced input, report upstream with a patch | You want a finding that stands on a trace and an input |
| **hunt** | The discovery engine: value analysis across files, 22 shapes, sibling and history mining, relations, agent and MCP checks, a skeptic, sealed proofs, a claim gate, HackerOne and SARIF reports, a learning loop with rollback, plus the rules, fuzzing and review board | You want defects found, proven and reported, and a list of what was not looked at |

It adds `references/toolchain-*.md`, `references/review-*.md`, `scripts/toolchain/`,
`scripts/review/`, `hunt/` and the tool catalogue in `assets/toolchain/` (237 ×
`REFERENCE.md` + `mcp.json`, capability matrix, pins). The non-goals are unchanged: no exploit
weaponisation, no command and control, no evasion, no persistence, no exfiltration, no
anti-forensics.

### Hunt in one command

```bash
cd skills/dance-of-dragons
python3 hunt/scripts/dragon.py PATH/TO/REPO        # writes PATH/TO/REPO-hunt/dragon.md, resumable
```

The result is a ranked list of work: leads to settle, cells to hunt, chains to test. It never says "clean". Then
`claim.py`, `proof.py` and `export.py h1` take a lead to a report, and `evolve.py` learns from the outcome. Target code only
runs in a sealed process: no network, read-only system, empty home folder. What was measured, on which suites, and what was
not: [`benchmark.md`](skills/dance-of-dragons/hunt/references/benchmark.md).

## Build the upload packages

```bash
tools/pack.sh --check      # builds dist/ and verifies every archive
```

| Artefact | Use |
|---|---|
| `dist/dance-of-dragons.zip` | **one zip, all parts**, single `SKILL.md` at the archive root — the upload for Indus and any one-skill-per-archive host |
| `dist/dance-of-dragons-lite.zip` | defense and forge only, one `SKILL.md` |
| `dist/dance-of-dragons-defense.zip` | the defense skill alone, `SKILL.md` at the archive root |
| `dist/dance-of-dragons-forge.zip` | same, for the forge skill |
| `dist/dance-of-dragons-<version>.zip` | the whole repository, for `git init` or a fresh clone |
| `dist/<skill>.md` | single-file bundle, for agents that take one document |
| `dist/SHA256SUMS` | checksums for all of the above |

A skill zip has **no wrapping folder**: unzip it into a directory and that directory *is* the
skill. This matters — an archive whose root is `dance-of-dragons/skills/...` has no `SKILL.md`
where the uploader looks, and is rejected.

## Install into any agent

Five routes: skill zip, folder skill, MCP, CLI, prompt. Folder, bundle and project-instruction detail below; MCP and CLI detail in How to do and use above and [`mcp/README.md`](mcp/README.md).

**1. Folder skill (best).** Copy the skill directory into the agent's skills path.

```bash
git clone https://github.com/bhesaniaaarish/dance-of-dragons.git
cp -r dance-of-dragons/skills/dance-of-dragons-defense ~/.claude/skills/
```

**2. Single-file bundle.** For agents that take one file, or for pasting into a project's
instruction file:

```bash
tools/bundle.sh defense > dance-of-dragons-defense.md
```

**3. Project instructions.** Append the bundle to `AGENTS.md`, `CLAUDE.md`, `.cursorrules`
or your system prompt. See [`docs/install-any-agent.md`](docs/install-any-agent.md) for the
per-agent table.

## Five-minute start (defense)

```bash
cd skills/dance-of-dragons-defense
scripts/doctor.sh                                  # what is present, what is missing
scripts/scope-init.sh acme 2026-q1                 # writes scope.yaml from the template
$EDITOR scope.yaml                                 # fill allow / deny / windows
scripts/scope.py --scope scope.yaml validate       # schema + sanity check
scripts/scope-guard.sh check api.acme.test         # allow / deny decision, logged
scripts/lab.sh snapshot web                         # prove rollback before you touch anything
scripts/telemetry.sh start
```

No assessment step runs until `scope.py validate` passes and `lab.sh restore` has been
demonstrated once. That gate is the whole point of the skill.

## Five-minute start (forge)

```bash
cd skills/dance-of-dragons-forge
scripts/doctor.sh
scripts/forge-init.sh c parse_thing ./parse_thing   # scaffold harness + dict + Dockerfile + CI
scripts/harness-lint.py ./fuzz/parse_thing_fuzz.c   # non-determinism and isolation smells
scripts/dict-build.py ./bin/parse_thing -o fuzz/parse_thing.dict
scripts/bench.sh --runs 20 -- ./build/parse_thing_fuzz -runs=0
```

## Repository layout

```
skills/dance-of-dragons-defense/
  SKILL.md                 router + doctrine + contract + definition of done
  references/              14 domain references (00-13), incl. the defensive tool catalogue
  scripts/                 scope, lab, telemetry, inventory, findings, evidence, report, teardown
  assets/                  scope.yaml, lab.conf, finding schema, RoE, report template, tool denylist
skills/dance-of-dragons-forge/
  SKILL.md                 router + doctrine + contract + definition of done
  references/              12 references (00-11)
  scripts/                 scaffold, lint, dict, corpus, triage, coverage, bench
  assets/                  harness templates for 7 languages, Dockerfile, CI, grammar, dict
skills/dance-of-dragons/
  SKILL.md                 router + doctrine for all parts and modes
  references/              defense-*, forge-*, toolchain-*, review-* references
  scripts/                 defense, forge, toolchain and review scripts
  assets/                  the 237 tool references (assets/toolchain/tools/<slug>/), matrix, pins
  hunt/                    the discovery engine: dragon.py, sem.py, shapes.py, aimcp.py, proof.py, claim.py, evolve.py ...
tests/                     structure, shell, python, unit and end-to-end script tests
tools/bundle.sh            flatten a skill to a single Markdown file
docs/                      install guide, architecture notes
```

## Verify it yourself

```bash
tests/run.sh all      # structure + shell syntax + shellcheck + python lint + unit tests + selftest
```

CI runs the same suite on every push (`.github/workflows/validate.yml`), plus a weekly
drift check.

## Design rules this repo holds itself to

1. **No gate without a proof.** Rollback is demonstrated before exploitation-adjacent work.
2. **Deny by default.** The scope guard refuses anything not explicitly allowed, including
   private ranges that are not listed.
3. **One input, one path.** Every harness isolates the code under test from the dispatcher.
4. **Everything is logged, nothing is hidden.** Every script appends JSONL to the evidence
   directory; the manifest is hashed at the end.
5. **Idempotent.** Re-running any script converges to the same state. Installs are dry-runnable.
6. **No unpinned downloads.** Tool versions live in one table (`references/10-tooling.md`).
7. **Offensive tooling is refused by name.** `assets/tool-denylist.txt` lists exploitation,
   command-and-control, credential-theft and cracking tools; the self-test fails if any of
   them enters an install group. The optional tools the harness drives are defensive only and
   catalogued in `references/13-defensive-tooling.md`.

## Responsible use

These skills are for systems you own or are authorised in writing to test, and for source
code you control. Read [`SECURITY.md`](SECURITY.md) before your first engagement. If you are
in India, the relevant statutes include the Information Technology Act, 2000 (sections 43 and
66) and the Digital Personal Data Protection Act, 2023 — authorisation is not a formality.

## Licence

MIT. See [`LICENSE`](LICENSE).

## Documentation

| Document | What it covers |
|---|---|
| [Documentation index](docs/README.md) | every document, starting with the whitepaper |
| [Whitepaper](docs/whitepaper.md) ([PDF](docs/whitepaper.pdf)) | the problem, the harness contract, all parts, safety model, verification |
| [Architecture](docs/architecture.md) | the shared skill shape, data flows, failure modes the design assumes |
| [Install in any agent](docs/install-any-agent.md) | per-agent table, upload packages, single-file bundles |
| [Brand](docs/brand.md) | logo files, colours, type and usage |
| [Design: Opaline 3](docs/design-opaline.md) | palette, glass components, typography, banners, diagrams, whitepaper PDF |
| [Security policy](SECURITY.md) | responsible use, the boundary, legal note |
| [Contributing](CONTRIBUTING.md) | how to propose changes |
| [Changelog](CHANGELOG.md) | release history |

<p align="center"><img src="assets/brand-v2/logo-128.png" width="72" alt=""><br><sub>Built by <a href="https://github.com/bhesaniaaarish">Aarish Bhesania</a> · MIT licence</sub></p>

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

Full detail: [docs/super-army.md](docs/super-army.md), and the skill references `super-army.md`, `coverage-universe.md`, `upstream-review.md`, `dracarys-forensics.md`, `prediction-engine.md`, `tool-inventory.md`.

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

## About

Dance of Dragons by Aarish Bhesania: a defensive security review harness and
super-army audit skill for code you own or are authorised to test. Ten fronts
by attack surface, 39-class taxonomy matrix, prediction intelligence,
upstream-review role army, tool inventory, DRACARYS second wave, noise and
forensic modes, completeness gate, and an MCP server so any agent can
integrate it. Local proof only: every claim file:line, every finding an
exact local test, raw output verbatim. Invoke: find 0 day, full army,
super army, dracarys, forensic mode.

Repository About text: Defensive super-army security review harness by
Aarish Bhesania. 39-class matrix, prediction engine, DRACARYS and forensic
modes, MCP server for any agent. Authorised local review only.
