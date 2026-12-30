# Reverse engineering

Disassemblers, decompilers and capture analysis, read-only by default.

Every tool below is mandatory for this skill. A missing tool is a hard failure in
`scripts/toolchain/tool-doctor.sh` unless a signed waiver is recorded in `toolchain.yaml`.

| # | Tool | Transport | Tier | Gate | Licence |
|---|---|---|---|---|---|
| 22 | [IDA Pro MCP](../assets/toolchain/tools/reverse-engineering.md#ida-pro-mcp) | `mcp-stdio` | `licensed` | `G2` | `MIT` |
| 23 | [GhidraMCP](../assets/toolchain/tools/reverse-engineering.md#ghidra-mcp) | `mcp-http` | `core` | `G2` | `Apache-2.0` |
| 24 | [JADX AI MCP](../assets/toolchain/tools/reverse-engineering.md#jadx-mcp) | `mcp-stdio` | `core` | `G2` | `Apache-2.0` |
| 25 | [WireMCP](../assets/toolchain/tools/reverse-engineering.md#wiremcp) | `mcp-stdio` | `core` | `G2` | `MIT` |
| 26 | [Binary Ninja MCP](../assets/toolchain/tools/reverse-engineering.md#binary-ninja-mcp) | `mcp-stdio` | `licensed` | `G2` | `GPL-3.0` |
| 27 | [radare2 MCP](../assets/toolchain/tools/reverse-engineering.md#radare2-mcp) | `mcp-stdio` | `core` | `G2` | `MIT` |
| 28 | [capa](../assets/toolchain/tools/reverse-engineering.md#capa) | `cli` | `core` | `G1` | `Apache-2.0` |
| 29 | [EMBA](../assets/toolchain/tools/reverse-engineering.md#emba) | `cli` | `core` | `G2` | `GPL-3.0` |

## Authorized binary vulnerability review

Use only a binary or package the client owns or has explicitly authorized for analysis. This route supports APK/AAB, IPA, PE EXE/DLL, ELF, Mach-O and supplied firmware. Prefer offline static analysis of a verified working copy; record the original byte hash, size, acquisition, exact build, architecture and tool versions before extraction or parsing. Inspect archive paths for traversal and link hazards before unpacking. Keep raw originals separate from derived files.

| Artifact | Existing local tool route | Review focus |
|---|---|---|
| APK/AAB | JADX, apktool, Ghidra and existing package/signature tools | manifest and exported components, permissions, intents/deep links, WebView/IPC, storage/backup, network policy, crypto use, bundled native libraries and dependency provenance |
| IPA | package metadata and archive inspection; Ghidra/IDA/radare2 for authorized unencrypted Mach-O | `Info.plist`, entitlements, code-signing metadata, URL schemes, extensions, IPC, keychain/data protection, network policy, embedded frameworks and update behavior |
| PE EXE/DLL | Ghidra, IDA Pro, radare2, capa and existing static analyzers | headers/sections, architecture, imports, resources/manifests, signatures, unsafe parser/state transitions, authorization checks, path/registry/service use, update and dependency behavior |
| ELF, Mach-O and firmware | Ghidra, IDA Pro, radare2, capa, EMBA and supplied SBOM/advisory data | architecture/ABI, imports/symbols, trust and privilege boundaries, memory/resource safety, file/protocol parsers, update/rollback and vendor-specific gaps |

Review data/control flow from untrusted inputs to authority-bearing sinks; compare checks across callers, platforms and error/retry/cancel paths. Combine decompilation with signature/dependency/advisory evidence and source or tests when available. Heuristic/capability output is a lead, not proof. Record unavailable symbols, stripped code, encrypted/protected content and unsupported formats explicitly. Confirm findings with safe local tests on owned builds; never produce exploit payloads, patch or re-sign a target, bypass DRM/license/anti-tamper/signature controls, extract reusable secrets, or execute the artifact by default. G1/G2/G3, licence, written RoE and `tool-run.sh` policy remain unchanged; a class reference is not authorization.

Any other authorized file type may receive a first-pass file-magic, container, metadata and provenance triage. Deeper parsing or decompilation is available only where a validated parser/tool supports the format. Unknown, proprietary, malformed, encrypted or unsupported content is recorded as a gap; do not infer that every file has been analyzed or bypass protection to force coverage.

## 22 — IDA Pro MCP

Bridges IDA Pro databases to an agent for disassembly, decompilation and annotation.

- **Use when:** A binary under analysis is licensed to the client and IDA Pro is held.
- **Not when:** The binary is third-party proprietary code the client cannot authorise.
- **Gate:** `G2` · **Tier:** `licensed` · **Licence:** `MIT`
- **Forbidden:** No patch generation, no keygen, no licence-bypass work.
- **Detail:** [../assets/toolchain/tools/reverse-engineering.md#ida-pro-mcp](../assets/toolchain/tools/reverse-engineering.md#ida-pro-mcp)

## 23 — GhidraMCP

Exposes a Ghidra project to an agent for function listing, decompilation and renaming.

- **Use when:** Free-tooling binary analysis is needed on client-owned code.
- **Not when:** Headless batch analysis is the real need.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No bypass of licensing or protection mechanisms in third-party software.
- **Detail:** [../assets/toolchain/tools/reverse-engineering.md#ghidra-mcp](../assets/toolchain/tools/reverse-engineering.md#ghidra-mcp)

## 24 — JADX AI MCP

MCP server for the JADX-AI plugin: Android APK decompilation and search.

- **Use when:** A client's own Android application is being reviewed.
- **Not when:** The APK is not the client's and no authorisation covers it.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No repackaging, no signing-key extraction for reuse, no clone builds.
- **Detail:** [../assets/toolchain/tools/reverse-engineering.md#jadx-mcp](../assets/toolchain/tools/reverse-engineering.md#jadx-mcp)

## 25 — WireMCP

tshark-backed MCP server for real-time and file-based packet analysis.

- **Use when:** Captures already taken inside scope need protocol and anomaly analysis.
- **Not when:** The capture would include third-party or personal traffic not in scope.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `MIT`
- **Forbidden:** No decryption of traffic the client cannot authorise, no capture on networks out of scope.
- **Detail:** [../assets/toolchain/tools/reverse-engineering.md#wiremcp](../assets/toolchain/tools/reverse-engineering.md#wiremcp)

## 26 — Binary Ninja MCP

Binary Ninja plugin exposing analysis, decompilation and cross-references over MCP.

- **Use when:** A Binary Ninja licence is held and its IL or analysis is preferred.
- **Not when:** Only a quick strings-level triage is needed.
- **Gate:** `G2` · **Tier:** `licensed` · **Licence:** `GPL-3.0`
- **Forbidden:** No patching, no anti-analysis bypass, no licence circumvention.
- **Detail:** [../assets/toolchain/tools/reverse-engineering.md#binary-ninja-mcp](../assets/toolchain/tools/reverse-engineering.md#binary-ninja-mcp)

## 27 — radare2 MCP

Official radare2 MCP stdio server for command-driven binary analysis.

- **Use when:** Scriptable, headless binary triage is wanted with no commercial licence.
- **Not when:** Deep decompilation quality is the requirement.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `MIT`
- **Forbidden:** No exploit development, no shellcode authoring, no unpacking of protected third-party code.
- **Detail:** [../assets/toolchain/tools/reverse-engineering.md#radare2-mcp](../assets/toolchain/tools/reverse-engineering.md#radare2-mcp)

## 28 — capa

Identifies capabilities in executables by matching rules against disassembly.

- **Use when:** A sample needs to be characterised by what it does, before deeper analysis.
- **Not when:** The binary is protected and lifting it would require bypassing protection.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No unpacking of protected third-party code, no capability claims without the matched rules cited.
- **Detail:** [../assets/toolchain/tools/reverse-engineering.md#capa](../assets/toolchain/tools/reverse-engineering.md#capa)

## 29 — EMBA

Firmware security analyser for embedded and IoT images: extraction, SBOM, CVE matching.

- **Use when:** A device firmware image the client owns needs review.
- **Not when:** The image is vendor-locked and the client cannot authorise extraction.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `GPL-3.0`
- **Forbidden:** No reflashing of production devices, no bypass of secure boot on hardware you do not own.
- **Detail:** [../assets/toolchain/tools/reverse-engineering.md#emba](../assets/toolchain/tools/reverse-engineering.md#emba)
