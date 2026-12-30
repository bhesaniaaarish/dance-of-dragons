# Cross-platform, AI/MCP and broad defensive toolchain routing

Use with `references/tool-inventory.md`, the 237-entry capability registry, the existing Kali and Metasploit class references, and `toolchain-05-ai-mcp-security.md`. This reference improves coverage selection and interpretation; it does not add tools, licenses, package downloads, target permissions or new execution gates. Tool presence and execution eligibility come from `tool-doctor.sh`, the capability matrix, licence/waiver, written scope and `tool-run.sh`. See Part 1 for assessment/evidence and Part 3 for source-code weakness hunting.

## 1. Define the review universe

Record authorized asset identifier, owner, platform/version/build/architecture, artifact type, support state, data class, trust boundary, supplied evidence, permitted mode and stop condition. Keep status values separate: checked, finding candidate, not applicable with reason, not assessed, unavailable, unsupported and waived. Prefer supplied images, package manifests, SBOMs, signed configuration exports, source at pinned revision and synthetic fixtures. Unknown values remain unknown. A tool wrapper can log and gate a run but does not make arbitrary arguments read-only or sandboxed; inspect each tool's side effects and input mode.

| Platform | Evidence-first tool classes already in the registry | Important blind spots to record |
|---|---|---|
| iOS | MobSF/JADX class on owned app artifacts; signing, entitlements, privacy profile and app-package inspection | App analysis is not a full OS/device audit; MDM or device evidence may be unavailable. |
| Android | MobSF, JADX, apktool, manifest/package/signature and firmware/image review | APK results do not establish OS patch, boot or runtime state. |
| Windows | Offline policy, event, registry, driver, SBOM/package and baseline artifact review where supplied; existing compatible host tools only | No runtime or configuration coverage when the relevant export/tool is absent; do not infer from Linux checks. |
| Linux | Package/SBOM/advisory, Lynis/Vuls, service/config, image and firmware review | Distribution backports and package-manager differences require vendor evidence; do not infer from package version alone. |
| Unix/BSD | Supplied package/config/service/firewall exports, filesystem image and vendor advisories | Linux-specific tooling and defaults may not apply; unsupported formats stay explicit. |
| macOS | Signed app/configuration exports, package/provenance and vendor security/update records | Shell compatibility is not macOS security coverage; require macOS-specific evidence. |
| Other/legacy/unknown | Vendor images, documented inventories, SBOMs and parsers validated for that format | No nearby OS substitution; label unsupported/unavailable and name residual risk. |

### Package and executable artifacts

For authorized APK/AAB, IPA, PE EXE/DLL, ELF, Mach-O and firmware, use `toolchain-03-reverse-engineering.md`. Start with hash, file/package metadata, signing, architecture, manifest/entitlements, imports/dependencies and archive-path validation; then trace input to privileged, network, filesystem, crypto, IPC and update sinks using existing JADX/apktool/Ghidra/IDA/radare2/capa/EMBA classes where their gates and licenses permit. Work offline on a verified copy. Do not execute, patch, re-sign, decrypt protected content, bypass controls, or treat a package result as proof of device/runtime state. Mark encrypted or unavailable contents `not assessed`.

## 2. Broad class-to-method coverage

Map every asset to relevant classes before selecting a tool. Cross-cutting lenses include memory safety, parsing and serialization, arithmetic, concurrency and lifetime; authentication, authorization and privilege; kernel/driver/IPC/sandbox boundaries; service and configuration errors; filesystem and path semantics; secrets and key handling; crypto; network/protocol state, replay and resource bounds; updates, boot, firmware and package provenance; cloud/container/identity; web/API/mobile; logging, recovery and privacy; supply-chain and build integrity; functional correctness and compatibility. Link CWE for weakness types, vendor advisories for specific affected releases, ATT&CK for observed behavior, and control baselines for expected configuration. Do not collapse these into a single score.

Use existing AFL++, libFuzzer, honggfuzz, Jazzer, Atheris, cargo-fuzz or Go fuzz workflows only on owned code/harnesses in the isolated lab; start with deterministic seed corpora, sanitizers, resource/time bounds, crash minimization and regression cases. Static analyzers and scanners produce leads. Validate root cause with source/tests and a controlled local build; no live exploit or payload workflow is added here.

## 3. AI and MCP tool routing

Existing AI/MCP tool families include SkillSpector, Promptfoo, garak, Agent Scan, MCP Scanner and the Awesome MCP Security reference index. Use exact registry slugs, pins, licenses, waivers and gates. The index is not a runnable control; an external scanner is not automatically vendored. Prefer static analysis of source/config/schema, local mocks and synthetic data. Remote model/MCP probing requires explicit permission and the designated gate; do not use live credentials or production data for routine testing.

Map checks to: prompt and indirect injection; sensitive information disclosure; model/data/skill/tool supply chain; data/model and memory poisoning; improper output handling; excessive agency; system-prompt/guardrail leakage; vector/embedding tenant and ACL boundaries; misinformation and provenance; unbounded token/context/recursion/tool/resource consumption. For MCP include server/client identity, transport/authentication and origin checks, JSON-RPC parsing/schema/version/capability negotiation, tool/resource/prompt/sampling/elicitation authority, description poisoning/shadowing/rug pulls, exact tool-call authorization, consent, OAuth audience/redirect/state/CSRF, token passthrough, confused deputy, URI/path/SSRF, session isolation/replay, cancellation/error leakage and audit identity.

For each candidate, record tested artifact and revision, exact tool version/configuration, mock or fixture, test objective, expected result, observed result, seed/budget, output hash, false-positive disposition and unavailable surfaces. A prompt scanner or heuristic does not prove resistance to prompt injection. Check the versioned [OWASP GenAI Top 10](https://genai.owasp.org/llm-top-10/), [MCP specification](https://modelcontextprotocol.io/specification/2025-11-25) and [MCP Security Best Practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices); validate which edition applies to the target.

## 4. Kali, Metasploit, ARTEX and autonomy

The Kali catalog, Metasploit modules and ARTEX remain class references in the registry, not permission to run. The safe default is inventory, offline/static/configuration review, read-only checks and test generation on owned code. Any autonomous plan must declare assets, target IDs, tool versions, allowed methods, deny-list, rate/time/resource limits, data handling, kill/stop condition, evidence destination and rollback before execution. Scope must be enforced by the existing gate; a user request for a broad review does not widen written authorization.

Do not run autonomous live recon, exploitation, payload delivery, post-exploitation, credential attacks, persistence, evasion, destructive tests, denial-of-service or exfiltration. For G2/G3 tools, require the existing lab snapshot, telemetry and evidence checkpoint, and follow the skill's restrictions. If the requested test cannot be reduced to safe local fixtures or the scope is not enforceable, mark it not assessed and explain the gap. Tool output, ARTEX plans, scanner severity and heuristic ranking are leads; independently validate, deduplicate, preserve raw evidence and record a second-review disposition.

## 5. Forensic run record

Use Part 1's chain-of-custody rules. Additionally bind each run to the target OS/build/architecture, artifact/input hash, tool pack/pin/digest, runtime/dependencies, exact command/config/arguments, scope decision, gate state, start/end timestamps and clock source, stdout/stderr/exit code, output/evidence hashes, transformations, warnings and omitted coverage. `evidence.sh verify` appends a verification event in the existing action ledger; use a sealed copy or record the verifier event and do not call the log immutable solely because it is hashed. A hash is not proof of authenticity or complete acquisition.

## 6. Reporting and completeness

Per platform and class, report checked with evidence, finding candidate, not applicable with reason, not assessed, unavailable, unsupported or waived. Report denominator, tool/test/version/source and residual blind spots. Separate vulnerability, configuration deviation, functional bug, known-CVE exposure, detection gap and prediction lead. Do not equate a complete tool catalog or full matrix with complete security. No finite suite guarantees discovery of all known or unknown weaknesses.
