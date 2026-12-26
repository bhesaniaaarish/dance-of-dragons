# Dance of Dragons: Super-Army Protocol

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

Full detail: the skill references `super-army.md`, `coverage-universe.md`, `upstream-review.md`, `dracarys-forensics.md`, `prediction-engine.md`, `tool-inventory.md`.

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
