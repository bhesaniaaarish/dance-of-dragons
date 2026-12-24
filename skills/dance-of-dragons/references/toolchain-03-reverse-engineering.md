# Reverse engineering

Disassemblers, decompilers and capture analysis, read-only by default.

Every tool below is mandatory for this skill. A missing tool is a hard failure in
`scripts/tool-doctor.sh` unless a signed waiver is recorded in `toolchain.yaml`.

| # | Tool | Transport | Tier | Gate | Licence |
|---|---|---|---|---|---|
| 22 | [IDA Pro MCP](../assets/toolchain/tools/ida-pro-mcp/REFERENCE.md) | `mcp-stdio` | `licensed` | `G2` | `MIT` |
| 23 | [GhidraMCP](../assets/toolchain/tools/ghidra-mcp/REFERENCE.md) | `mcp-http` | `core` | `G2` | `Apache-2.0` |
| 24 | [JADX AI MCP](../assets/toolchain/tools/jadx-mcp/REFERENCE.md) | `mcp-stdio` | `core` | `G2` | `Apache-2.0` |
| 25 | [WireMCP](../assets/toolchain/tools/wiremcp/REFERENCE.md) | `mcp-stdio` | `core` | `G2` | `MIT` |
| 26 | [Binary Ninja MCP](../assets/toolchain/tools/binary-ninja-mcp/REFERENCE.md) | `mcp-stdio` | `licensed` | `G2` | `GPL-3.0` |
| 27 | [radare2 MCP](../assets/toolchain/tools/radare2-mcp/REFERENCE.md) | `mcp-stdio` | `core` | `G2` | `MIT` |
| 28 | [capa](../assets/toolchain/tools/capa/REFERENCE.md) | `cli` | `core` | `G1` | `Apache-2.0` |
| 29 | [EMBA](../assets/toolchain/tools/emba/REFERENCE.md) | `cli` | `core` | `G2` | `GPL-3.0` |

## 22 — IDA Pro MCP

Bridges IDA Pro databases to an agent for disassembly, decompilation and annotation.

- **Use when:** A binary under analysis is licensed to the client and IDA Pro is held.
- **Not when:** The binary is third-party proprietary code the client cannot authorise.
- **Gate:** `G2` · **Tier:** `licensed` · **Licence:** `MIT`
- **Forbidden:** No patch generation, no keygen, no licence-bypass work.
- **Detail:** [../assets/toolchain/tools/ida-pro-mcp/REFERENCE.md](../assets/toolchain/tools/ida-pro-mcp/REFERENCE.md)

## 23 — GhidraMCP

Exposes a Ghidra project to an agent for function listing, decompilation and renaming.

- **Use when:** Free-tooling binary analysis is needed on client-owned code.
- **Not when:** Headless batch analysis is the real need.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No bypass of licensing or protection mechanisms in third-party software.
- **Detail:** [../assets/toolchain/tools/ghidra-mcp/REFERENCE.md](../assets/toolchain/tools/ghidra-mcp/REFERENCE.md)

## 24 — JADX AI MCP

MCP server for the JADX-AI plugin: Android APK decompilation and search.

- **Use when:** A client's own Android application is being reviewed.
- **Not when:** The APK is not the client's and no authorisation covers it.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No repackaging, no signing-key extraction for reuse, no clone builds.
- **Detail:** [../assets/toolchain/tools/jadx-mcp/REFERENCE.md](../assets/toolchain/tools/jadx-mcp/REFERENCE.md)

## 25 — WireMCP

tshark-backed MCP server for real-time and file-based packet analysis.

- **Use when:** Captures already taken inside scope need protocol and anomaly analysis.
- **Not when:** The capture would include third-party or personal traffic not in scope.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `MIT`
- **Forbidden:** No decryption of traffic the client cannot authorise, no capture on networks out of scope.
- **Detail:** [../assets/toolchain/tools/wiremcp/REFERENCE.md](../assets/toolchain/tools/wiremcp/REFERENCE.md)

## 26 — Binary Ninja MCP

Binary Ninja plugin exposing analysis, decompilation and cross-references over MCP.

- **Use when:** A Binary Ninja licence is held and its IL or analysis is preferred.
- **Not when:** Only a quick strings-level triage is needed.
- **Gate:** `G2` · **Tier:** `licensed` · **Licence:** `GPL-3.0`
- **Forbidden:** No patching, no anti-analysis bypass, no licence circumvention.
- **Detail:** [../assets/toolchain/tools/binary-ninja-mcp/REFERENCE.md](../assets/toolchain/tools/binary-ninja-mcp/REFERENCE.md)

## 27 — radare2 MCP

Official radare2 MCP stdio server for command-driven binary analysis.

- **Use when:** Scriptable, headless binary triage is wanted with no commercial licence.
- **Not when:** Deep decompilation quality is the requirement.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `MIT`
- **Forbidden:** No exploit development, no shellcode authoring, no unpacking of protected third-party code.
- **Detail:** [../assets/toolchain/tools/radare2-mcp/REFERENCE.md](../assets/toolchain/tools/radare2-mcp/REFERENCE.md)

## 28 — capa

Identifies capabilities in executables by matching rules against disassembly.

- **Use when:** A sample needs to be characterised by what it does, before deeper analysis.
- **Not when:** The binary is protected and lifting it would require bypassing protection.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No unpacking of protected third-party code, no capability claims without the matched rules cited.
- **Detail:** [../assets/toolchain/tools/capa/REFERENCE.md](../assets/toolchain/tools/capa/REFERENCE.md)

## 29 — EMBA

Firmware security analyser for embedded and IoT images: extraction, SBOM, CVE matching.

- **Use when:** A device firmware image the client owns needs review.
- **Not when:** The image is vendor-locked and the client cannot authorise extraction.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `GPL-3.0`
- **Forbidden:** No reflashing of production devices, no bypass of secure boot on hardware you do not own.
- **Detail:** [../assets/toolchain/tools/emba/REFERENCE.md](../assets/toolchain/tools/emba/REFERENCE.md)
