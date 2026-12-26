<p align="right"><img src="../assets/brand-v2/logo-128.png" width="56" alt="Dance of Dragons"></p>

# Installing either skill in any agent

A skill here is a directory with a `SKILL.md` at its root. `SKILL.md` carries YAML
frontmatter (`name`, `description`, `license`, `version`) and a body that acts as a router:
it tells the agent which reference to open and which script to run. Everything else is
optional depth.

If an agent supports none of the folder conventions below, use the bundle (method 3). The
bundle is a single Markdown file containing `SKILL.md`, every reference, and every script in
fenced blocks. It loses nothing except the ability to run the scripts from disk — the agent
can still write them out and run them.

## Per-agent table

| Agent | Where it looks | Method |
|---|---|---|
| Claude Code | `~/.claude/skills/<name>/SKILL.md`, or `.claude/skills/` in a project | 1 |
| Claude.ai / Claude Desktop projects | Project knowledge | 2 or 3 |
| Cursor | `.cursor/rules/*.mdc`, or project `AGENTS.md` | 3 |
| Codex CLI / OpenAI agents | `AGENTS.md` at repo root | 3 |
| Gemini CLI | `GEMINI.md`, or `~/.gemini/extensions` | 3 |
| Windsurf | `.windsurf/rules/` | 3 |
| Cline / Roo | `.clinerules` | 3 |
| Any MCP-only host | Resource served from a filesystem MCP server | 1 |
| Any other LLM chat | System prompt or project instructions | 2 or 3 |

Method 1 = copy the folder. Method 2 = paste the bundle as a document/knowledge file.
Method 3 = append the bundle to the instruction file.

## Upload packages

Build them with `tools/pack.sh`. One archive per skill, no wrapping folder:

```
dance-of-dragons.zip            <- the combined package, 91 files
├── SKILL.md                    <- one router, both halves, at the archive root
├── references/                 <- defense-00..12.md, forge-00..11.md
├── scripts/defense/            <- 17 files, executable
├── scripts/forge/              <- 11 files, executable
├── assets/defense/             <- scope, lab, schema, RoE, report template, selector
└── assets/forge/               <- seven language templates, Dockerfile, CI, grammar, dict
```

The per-skill zips keep the same shape without the `defense/` and `forge/` level:

```
dance-of-dragons-defense.zip
├── SKILL.md          <- at the archive root
├── references/       <- 13 files
├── scripts/          <- 17 files, executable
└── assets/           <- 7 templates
```

| Target | Upload | Notes |
|---|---|---|
| Indus / Sarvam skill upload | `dance-of-dragons.zip` | one archive, one `SKILL.md` at the root, both halves inside |
| Any one-skill-per-archive host | `dance-of-dragons.zip` | same archive; the router picks the half from the task |
| Host that wants one skill per upload, separately | `<skill>.zip` | the defense and forge zips, uploaded individually |
| Claude Code, Cursor, Codex | `<skill>.zip`, unzip into the skills dir | or copy the folder directly |
| Any chat UI | `<skill>.md` | single-file bundle, paste as a document |
| GitHub | `dance-of-dragons-<version>.zip` | full repository, `git init` and push |

Rules the packaging enforces, checked by `tools/pack.sh --check`:

1. `SKILL.md` exists at the archive root, exactly once.
2. `scripts/*.sh` keep their executable bit through the zip.
3. The extracted skill passes its own `scripts/selftest.sh`.
4. The repository archive passes `tests/structure.py`.
5. `dist/SHA256SUMS` covers every artefact.

If an upload is rejected, check these in order: is `SKILL.md` at the root (unzip and `ls`), is
the file under the size limit (the skill zips are ~90 KB), and does the frontmatter have
`name`, `description`, `license` and `version`.

## Method 1 — folder skill

```bash
git clone https://github.com/bhesaniaaarish/dance-of-dragons.git
cp -r dance-of-dragons/skills/dance-of-dragons-defense ~/.claude/skills/
cp -r dance-of-dragons/skills/dance-of-dragons-forge    ~/.claude/skills/
```

Make the scripts executable after copying (git preserves the bit, `cp` may not):

```bash
chmod +x ~/.claude/skills/dance-of-dragons-*/scripts/*.sh
```

Then ask the agent something that triggers the description, for example "set up the scope
file for the acme engagement". The agent loads `SKILL.md` and follows the router.

## Method 2 — single file

```bash
tools/bundle.sh defense > dance-of-dragons-defense.md
tools/bundle.sh forge   > dance-of-dragons-forge.md
```

`tools/bundle.sh --list` shows available skills. The bundle includes a header that tells the
reader to write each fenced `path:` block to disk before running it.

## Method 3 — project instructions

```bash
tools/bundle.sh defense >> AGENTS.md
```

Two caveats when you take this route:

1. **Instruction budget.** Both skills are large. Bundling both into one instruction file can
   crowd out your own project rules. Prefer one skill per file, and prefer method 1.
2. **Freshness.** A pasted bundle does not update. Re-bundle after pulling.

## Verifying the install

Any agent, any method — the skill is healthy if these pass on the host:

```bash
skills/dance-of-dragons-defense/scripts/doctor.sh
skills/dance-of-dragons-defense/scripts/selftest.sh
skills/dance-of-dragons-forge/scripts/doctor.sh
skills/dance-of-dragons-forge/scripts/selftest.sh
```

`doctor.sh` reports missing optional tools and exits 0 when the required set is present.
`selftest.sh` exercises the scripts end to end in a throwaway directory and exits non-zero
on the first failure.

## What the agent needs from the host

| Requirement | Needed by | Notes |
|---|---|---|
| `bash` 4+ | all scripts | macOS ships 3.2; `brew install bash` if a script complains |
| `python3` 3.9+ | scope, triage, lint, score, report | standard library only |
| `sha256sum` or `shasum` | evidence manifests | both handled |
| `docker` | `lab.sh` container mode | optional; libvirt mode is a stub by design |
| `nmap`, `jq`, `tcpdump` | inventory, telemetry | optional, detected at runtime |
| PyYAML | `scope.py` | optional; a built-in parser is used when absent |

Nothing in either skill phones home, and no script requires network access except the
optional installer.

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
