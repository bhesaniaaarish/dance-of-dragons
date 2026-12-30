# OS, AI and MCP supplemental hunt map

Use with `taxonomy.md`, `assets/coverage.csv`, `references/invariants.md`, `coverage-universe.md`, `super-army.md` and `dracarys-forensics.md`. This adds platform/protocol dimensions without duplicating the existing 512 weakness classes or 39-row super-army matrix. Start with an asset and entry-point inventory; load `assets/os-ai-coverage.csv` as a supplemental matrix. Every applicable row must end with evidence-backed `checked`, reasoned `not-applicable`, `not-assessed`, `unavailable` or `unsupported`. No blank or implicit pass. The main matrix and this supplement complement, not replace, each other.

## 1. Platform-specific hunt fronts

| Platform | Distinctive seams to inspect in source/config/artifacts | Functional-bug variants |
|---|---|---|
| iOS | Signing/entitlements and provisioning; URL schemes/universal links; app extensions and IPC; privacy permissions; Keychain/data protection and backup; ATS/network policy; WebView boundaries; update/recovery | App lifecycle/background transitions, URL normalization, keychain accessibility classes, version/permission migration |
| Android | Manifest/exported components; intents/providers/services and deep links; runtime permissions; sandbox/storage/backup/debug; network-security config; Keystore; Verified Boot and update evidence | API-level behavior, permission revocation, package/intent resolution, scoped storage, process lifecycle |
| Windows | Service/driver and registry ACLs; named pipes/COM impersonation; UAC/token integrity; reparse points; signing/updater/installer; application control; event/audit policy | Case/UNC/device path, reparse-point race, ACL inheritance, service lifecycle, 32/64-bit registry/view and WOW64 differences |
| Linux | systemd/init/service units; capabilities/namespaces; PAM/sudo/polkit; LSM and seccomp; package scripts/repositories; proc/sys/devices; kernel modules | Distribution differences, mount/permission/ACL, signals, service ordering/restart, package maintainer scripts, word size |
| Unix/BSD | rc/init and service policy; jails/zones; PF/ipfw; PAM/sudo; package signatures; filesystem ACLs; kernel interfaces | OS-specific error codes, filesystem semantics, signal/cancellation and package/update differences |
| macOS | launchd; TCC/privacy entitlements; SIP/FileVault; signing/notarization/Gatekeeper; app sandbox; keychain; update policy | Launch-agent ordering, entitlement/profile variation, path/case behavior, filesystem and app lifecycle |
| Firmware/other | Boot chain and rollback; update signing and recovery; debug/management interfaces; hardware-dependent trust and vendor configuration | Cross-version upgrade/downgrade, partial update, recovery and architecture/endianness assumptions |

The table is a search guide, not a claim that an artifact exposes each control. For each conclusion record the exact product/release/build/architecture, artifact/source, expected behavior and evidence. Preserve the existing generic filesystem/path and mobile classes by tagging or cross-referencing them rather than adding synonyms to the taxonomy.

### Authorized binary artifact lane: APK, IPA, EXE and related formats

For client-owned or explicitly authorized APK/AAB, IPA, PE EXE/DLL, ELF, Mach-O and firmware, begin with a read-only inventory: original-byte hash and size, file magic/format, architecture, signing/provenance, build/version, package metadata and dependencies. Inspect archive paths before extraction; preserve the original and analyze a verified working copy. Do not execute the artifact by default.

Use static disassembly/decompilation and cross-reference analysis to follow external input through parsers, normalization, authorization, IPC, filesystem/registry, process, network, cryptographic, update and storage sinks. Check manifest/entitlements/permissions, exported components, deep links, native libraries, unsafe deserialization, bounds/lifetime, path and privilege assumptions, signature/update validation, error handling and cross-version behavior. Match dependencies against versioned SBOM/advisory evidence. Compare sibling platforms and callers, and write paired safe local regression tests when source or an owned build exists.

JADX/apktool are applicable to authorized Android package artifacts; Ghidra, IDA or radare2 to supported native executable formats; capa and scanners provide capability/rule leads; firmware tools apply only when the image and extraction are in scope. Analyze IPA metadata and available authorized code; if content is encrypted, protected, stripped beyond review, unsupported or unavailable, record the gap rather than decrypting, bypassing DRM/anti-tamper/signature controls, patching or re-signing. Never produce a weaponized proof, extract reusable secrets or claim that package analysis proves live device/runtime behavior. Route tool gates and licenses through Part 2 `toolchain-03-reverse-engineering.md`.

Any authorized file may receive a format/magic, container, metadata and provenance triage. Full parsing, disassembly and vulnerability conclusions depend on a validated parser and supported format. Preserve unknown or unsupported types as explicit gaps; this is not a claim that every file format can be deeply analyzed.

## 2. AI/agent and MCP supplement

Part 3 already catalogs MCP tool poisoning, rug pulls, shadowing, hidden instructions, indirect prompt injection, context/memory poisoning, cross-tenant bleed, unsafe rendering, token passthrough, missing authentication, confused deputy, origin/DNS rebinding, excessive agency, approval fatigue, shell/path/URI/SSRF sinks, unbounded output, error disclosure, unpinned servers and secrets in configuration. Use those existing classes first.

Add a second pass for gaps: JSON-RPC parsing and correlation errors; duplicated fields or schema differentials; version downgrade and capability confusion; authorization of resources, prompts, roots, sampling and elicitation; exact binding of user consent to client/tool/version/arguments/target; OAuth per-client consent, redirect matching, CSRF/state and token audience; local stdio command/environment injection; HTTP origin/authentication; session isolation, replay and stale approval; cross-tool and cross-tenant output handling; cancellation/retry/idempotency/race bugs; privacy, telemetry and provenance. For model-backed systems cover OWASP GenAI 2025 categories: prompt injection, sensitive disclosure, supply chain, poisoning, output handling, excessive agency, prompt leakage, vector/embedding weaknesses, misinformation and unbounded consumption. Model/prompt weakness is not automatically a software vulnerability; describe the trust boundary and concrete impact.

Useful references: [OWASP GenAI Top 10](https://genai.owasp.org/llm-top-10/); [MCP specification 2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25); [MCP Security Best Practices, 2026-07-28](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices). Record the exact version used and compare the target's actual implementation.

## 3. Cross-platform correctness and pattern matching

Continue the existing `invariants.md` and non-CWE bug process. For each high-risk boundary, compare behavior across the supported OS/build variants using synthetic fixtures or an owned local build: path/case/encoding and normalization; symlink vs reparse-point; atomic replacement and file locks; ACL/permission inheritance; platform API return/error semantics; service lifecycle, signal, cancellation and restart; locale/time-zone/clock; 32/64-bit width, alignment and endianness; configuration precedence; update/migration and rollback. Require paired tests for expected/failing and corrected behavior, and keep functional correctness separate from security impact.

Pattern-match flow, not just tokens: trace tainted input through parsers/normalizers to authority-bearing sinks (filesystem, registry, process, shell, network fetch, tool invocation, memory write, browser/rendering, key store, update verifier). Compare sibling call sites, platform-specific wrappers, policy checks at check/use, error/retry/cancel paths and changed dependencies. Treat heuristics, scanner findings and model output as ranked hypotheses. Every finding needs a source location, violated invariant, reproducible local test, independent reviewer, fix and regression test; no known weakness is “confirmed” by a classifier alone.

## 4. High-coverage autonomous hunt, within scope

For authorized readable source and supplied artifacts, the orchestrator may inventory platforms, expand missing matrix rows, run local/static methods, organize parallel review fronts, deduplicate leads, re-rank, test fixes and report. Each run records input revision/hash, platform and build, test/tool/model/rule versions, environment, exact commands/parameters, seed, resource budget, timestamps/clock, raw outputs, transformations, result and unavailable surfaces. Keep deterministic evidence and make the review replayable.

Autonomy never authorizes network access, live system assessment, production MCP/model probing, credential use, exploit development, payload delivery, persistence/evasion, denial-of-service, exfiltration or changes to user systems. Use synthetic data, offline artifacts, local mocks and isolated builds. Stop on missing scope, ambiguous ownership, unknown data sensitivity, required state change or unbounded resource use. A `not-assessed` status is preferable to inferred coverage. Never say “all vulnerabilities found”; publish the tested denominator and residual gaps.

## 5. Prediction and vendored heuristics

Combine the existing `predict.py` ranked leads with transparent, local-only features: changed code near trust boundaries; complexity/churn and fix siblings; parsers/state machines and platform adapters; privilege and resource reachability; history of regressions; dependency/advisory provenance; OS/build diversity; platform-specific tests missing; authorization/tool-description drift; prompt-to-tool or retrieved-data-to-action flows; memory writes; output-to-execution/render paths; token/session scope; and unexplained audit gaps. Record each signal, source/freshness, rule/model version, weight and confidence band. Calibrate only on time-separated labeled history; report denominator, positives, precision/recall or top-k yield and uncertainty. Scores are not probabilities, CVSS or evidence. Do not use future history, leak test labels or promote leads automatically.

Existing offline rule families and platform fixture tests are vendored heuristics. New patterns require paired vulnerable/fixed examples, scope and false-positive notes, tests and independent review before adding them to the active engine. Unproven hunches remain a hunt note, not a production rule.

## 6. Evidence and limits

Reuse `dracarys-forensics.md` and the evidence ledger. Hash raw bytes before parsing; identify the source, acquisition, clock uncertainty, OS/build, tool/rule revisions, transformations, redaction and custody. Hashes alone do not establish authenticity, completeness or legal admissibility. Keep inaccessible devices, proprietary firmware, unavailable logs, missing build provenance, unsupported releases, untested architectures and remote-only model/server behavior as named gaps. CWE, OWASP, ATT&CK, vendor baselines, CVE/advisory feeds and NIST controls are different reference lenses; pin versions and do not claim they cover the unbounded bug space.

## Filling the supplement and closing the gate

Copy `assets/os-ai-coverage.csv`, set `status` and `evidence_ref` on every row, then pass it
to the gate: `super-army-gate.py MATRIX.csv --entrypoints ENTRY.csv --supplement FILE`.
`not-assessed` and `unchecked` block completion; `unavailable` and `unsupported` pass only
with a reason in `evidence_ref` and are printed as named gaps; any other status needs
`evidence_ref`; a bundled row removed from the file blocks completion. To skip the
supplement, say why: `--no-supplement "REASON"`. Neither option is INCOMPLETE.
