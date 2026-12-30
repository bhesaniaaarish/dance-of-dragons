# Toolchain module: reverse-engineering

8 tools. One section per tool; jump with the anchor `#<slug>`,
or search this file for `<a id="SLUG">`. Machine-readable config for every tool
is in `assets/toolchain/mcp.json`.

| # | Tool | Section |
|---|---|---|
| 22 | IDA Pro MCP | [ida-pro-mcp](#ida-pro-mcp) |
| 23 | GhidraMCP | [ghidra-mcp](#ghidra-mcp) |
| 24 | JADX AI MCP | [jadx-mcp](#jadx-mcp) |
| 25 | WireMCP | [wiremcp](#wiremcp) |
| 26 | Binary Ninja MCP | [binary-ninja-mcp](#binary-ninja-mcp) |
| 27 | radare2 MCP | [radare2-mcp](#radare2-mcp) |
| 28 | capa | [capa](#capa) |
| 29 | EMBA | [emba](#emba) |

---

<a id="ida-pro-mcp"></a>

## 22 — IDA Pro MCP

| | |
|---|---|
| Module | `reverse-engineering` |
| Transport | `mcp-stdio` |
| Tier | `licensed` — requires a commercial licence you must already hold |
| Gate | `G2` |
| Upstream | https://github.com/mrexodia/ida-pro-mcp |
| Licence | `MIT` |
| Pinned commit | `127f4da7aaad8a5eceee98b28a82f7387d22cb4f` |
| Upstream size | 2456 KB |
| Source | bundled: `vendor/toolchain/packs/ida-pro-mcp.tar.xz` |

### What it is

Bridges IDA Pro databases to an agent for disassembly, decompilation and annotation.

### When to use it

A binary under analysis is licensed to the client and IDA Pro is held.

### When not to use it

The binary is third-party proprietary code the client cannot authorise.

### Gate

`G2` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `licensed`: requires a commercial licence you must already hold.

```bash
scripts/toolchain/tool-doctor.sh ida-pro-mcp          # what is present, what is missing
scripts/toolchain/tool-fetch.sh ida-pro-mcp           # unpack the bundled source, verify it
```

`scripts/toolchain/tool-fetch.sh ida-pro-mcp` unpacks the bundled source and prints its path. Read the install section of its README there before running anything.

### Configure

The `ida-pro-mcp` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh ida-pro-mcp -- <the command from the upstream README>
```

`tool-run.sh` refuses to run when the tier requirement is unmet, when the gate is closed, or when
`$SCOPE_TARGETS` names anything the scope file denies. A refused run is logged as `tool.deny`; a
permitted run appends a `phase=start` line before the process starts and a `phase=end` line with the
exit code after it.

### Evidence hooks

- `actions.log` — one line per run: tool, gate, targets, exit status.
- `evidence/toolchain/<slug>.log` — stdout and stderr of the last run.
- A finding that names this tool must cite the `actions.log` line that covers the run.

### Forbidden

No patch generation, no keygen, no licence-bypass work.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Bundled at commit `127f4da7aaad8a5eceee98b28a82f7387d22cb4f`; the archive and the unpacked tree are both checked against `vendor/toolchain/VENDOR-LOCK.json`.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="ghidra-mcp"></a>

## 23 — GhidraMCP

| | |
|---|---|
| Module | `reverse-engineering` |
| Transport | `mcp-http` |
| Tier | `core` — free and self-installable |
| Gate | `G2` |
| Upstream | https://github.com/LaurieWired/GhidraMCP |
| Licence | `Apache-2.0` |
| Pinned commit | `1e980252087b2479a21b9ca6d82d5829538651a7` |
| Upstream size | 414 KB |
| Source | bundled: `vendor/toolchain/packs/ghidra-mcp.tar.xz` |

### What it is

Exposes a Ghidra project to an agent for function listing, decompilation and renaming.

### When to use it

Free-tooling binary analysis is needed on client-owned code.

### When not to use it

Headless batch analysis is the real need.

### Gate

`G2` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh ghidra-mcp          # what is present, what is missing
scripts/toolchain/tool-fetch.sh ghidra-mcp           # unpack the bundled source, verify it
```

`scripts/toolchain/tool-fetch.sh ghidra-mcp` unpacks the bundled source and prints its path. Read the install section of its README there before running anything.

### Configure

The `ghidra-mcp` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh ghidra-mcp -- <the command from the upstream README>
```

`tool-run.sh` refuses to run when the tier requirement is unmet, when the gate is closed, or when
`$SCOPE_TARGETS` names anything the scope file denies. A refused run is logged as `tool.deny`; a
permitted run appends a `phase=start` line before the process starts and a `phase=end` line with the
exit code after it.

### Evidence hooks

- `actions.log` — one line per run: tool, gate, targets, exit status.
- `evidence/toolchain/<slug>.log` — stdout and stderr of the last run.
- A finding that names this tool must cite the `actions.log` line that covers the run.

### Forbidden

No bypass of licensing or protection mechanisms in third-party software.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Bundled at commit `1e980252087b2479a21b9ca6d82d5829538651a7`; the archive and the unpacked tree are both checked against `vendor/toolchain/VENDOR-LOCK.json`.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="jadx-mcp"></a>

## 24 — JADX AI MCP

| | |
|---|---|
| Module | `reverse-engineering` |
| Transport | `mcp-stdio` |
| Tier | `core` — free and self-installable |
| Gate | `G2` |
| Upstream | https://github.com/zinja-coder/jadx-mcp-server |
| Licence | `Apache-2.0` |
| Pinned commit | `a8e5b7de4f7d7f9ef0ccea9d063631133105bd34` |
| Upstream size | 1957 KB |
| Source | bundled: `vendor/toolchain/packs/jadx-mcp.tar.xz` |

### What it is

MCP server for the JADX-AI plugin: Android APK decompilation and search.

### When to use it

A client's own Android application is being reviewed.

### When not to use it

The APK is not the client's and no authorisation covers it.

### Gate

`G2` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh jadx-mcp          # what is present, what is missing
scripts/toolchain/tool-fetch.sh jadx-mcp           # unpack the bundled source, verify it
```

`scripts/toolchain/tool-fetch.sh jadx-mcp` unpacks the bundled source and prints its path. Read the install section of its README there before running anything.

### Configure

The `jadx-mcp` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh jadx-mcp -- <the command from the upstream README>
```

`tool-run.sh` refuses to run when the tier requirement is unmet, when the gate is closed, or when
`$SCOPE_TARGETS` names anything the scope file denies. A refused run is logged as `tool.deny`; a
permitted run appends a `phase=start` line before the process starts and a `phase=end` line with the
exit code after it.

### Evidence hooks

- `actions.log` — one line per run: tool, gate, targets, exit status.
- `evidence/toolchain/<slug>.log` — stdout and stderr of the last run.
- A finding that names this tool must cite the `actions.log` line that covers the run.

### Forbidden

No repackaging, no signing-key extraction for reuse, no clone builds.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Bundled at commit `a8e5b7de4f7d7f9ef0ccea9d063631133105bd34`; the archive and the unpacked tree are both checked against `vendor/toolchain/VENDOR-LOCK.json`.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="wiremcp"></a>

## 25 — WireMCP

| | |
|---|---|
| Module | `reverse-engineering` |
| Transport | `mcp-stdio` |
| Tier | `core` — free and self-installable |
| Gate | `G2` |
| Upstream | https://github.com/0xKoda/WireMCP |
| Licence | `MIT` |
| Pinned commit | `7f45f8b2b4adeb76be8c6227eefb38533fdd6b1e` |
| Upstream size | 214 KB |
| Source | bundled: `vendor/toolchain/packs/wiremcp.tar.xz` |

### What it is

tshark-backed MCP server for real-time and file-based packet analysis.

### When to use it

Captures already taken inside scope need protocol and anomaly analysis.

### When not to use it

The capture would include third-party or personal traffic not in scope.

### Gate

`G2` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh wiremcp          # what is present, what is missing
scripts/toolchain/tool-fetch.sh wiremcp           # unpack the bundled source, verify it
```

`scripts/toolchain/tool-fetch.sh wiremcp` unpacks the bundled source and prints its path. Read the install section of its README there before running anything.

### Configure

The `wiremcp` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh wiremcp -- <the command from the upstream README>
```

`tool-run.sh` refuses to run when the tier requirement is unmet, when the gate is closed, or when
`$SCOPE_TARGETS` names anything the scope file denies. A refused run is logged as `tool.deny`; a
permitted run appends a `phase=start` line before the process starts and a `phase=end` line with the
exit code after it.

### Evidence hooks

- `actions.log` — one line per run: tool, gate, targets, exit status.
- `evidence/toolchain/<slug>.log` — stdout and stderr of the last run.
- A finding that names this tool must cite the `actions.log` line that covers the run.

### Forbidden

No decryption of traffic the client cannot authorise, no capture on networks out of scope.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Bundled at commit `7f45f8b2b4adeb76be8c6227eefb38533fdd6b1e`; the archive and the unpacked tree are both checked against `vendor/toolchain/VENDOR-LOCK.json`.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="binary-ninja-mcp"></a>

## 26 — Binary Ninja MCP

| | |
|---|---|
| Module | `reverse-engineering` |
| Transport | `mcp-stdio` |
| Tier | `licensed` — requires a commercial licence you must already hold |
| Gate | `G2` |
| Upstream | https://github.com/fosdickio/binary_ninja_mcp |
| Licence | `GPL-3.0` |
| Pinned commit | `8c5134ee46e2bf44f9a4d846bd971c3e39b3e306` |
| Upstream size | 25932 KB |
| Source | bundled: `vendor/toolchain/packs/binary-ninja-mcp.tar.xz` |

### What it is

Binary Ninja plugin exposing analysis, decompilation and cross-references over MCP.

### When to use it

A Binary Ninja licence is held and its IL or analysis is preferred.

### When not to use it

Only a quick strings-level triage is needed.

### Gate

`G2` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `licensed`: requires a commercial licence you must already hold.

```bash
scripts/toolchain/tool-doctor.sh binary-ninja-mcp          # what is present, what is missing
scripts/toolchain/tool-fetch.sh binary-ninja-mcp           # unpack the bundled source, verify it
```

`scripts/toolchain/tool-fetch.sh binary-ninja-mcp` unpacks the bundled source and prints its path. Read the install section of its README there before running anything.

### Configure

The `binary-ninja-mcp` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh binary-ninja-mcp -- <the command from the upstream README>
```

`tool-run.sh` refuses to run when the tier requirement is unmet, when the gate is closed, or when
`$SCOPE_TARGETS` names anything the scope file denies. A refused run is logged as `tool.deny`; a
permitted run appends a `phase=start` line before the process starts and a `phase=end` line with the
exit code after it.

### Evidence hooks

- `actions.log` — one line per run: tool, gate, targets, exit status.
- `evidence/toolchain/<slug>.log` — stdout and stderr of the last run.
- A finding that names this tool must cite the `actions.log` line that covers the run.

### Forbidden

No patching, no anti-analysis bypass, no licence circumvention.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Bundled at commit `8c5134ee46e2bf44f9a4d846bd971c3e39b3e306`; the archive and the unpacked tree are both checked against `vendor/toolchain/VENDOR-LOCK.json`.

Licence: `GPL-3.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="radare2-mcp"></a>

## 27 — radare2 MCP

| | |
|---|---|
| Module | `reverse-engineering` |
| Transport | `mcp-stdio` |
| Tier | `core` — free and self-installable |
| Gate | `G2` |
| Upstream | https://github.com/radareorg/radare2-mcp |
| Licence | `MIT` |
| Pinned commit | `2b431cdd20ca6f8fb50e5cac5e65529e747ed415` |
| Upstream size | 646 KB |
| Source | bundled: `vendor/toolchain/packs/radare2-mcp.tar.xz` |

### What it is

Official radare2 MCP stdio server for command-driven binary analysis.

### When to use it

Scriptable, headless binary triage is wanted with no commercial licence.

### When not to use it

Deep decompilation quality is the requirement.

### Gate

`G2` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh radare2-mcp          # what is present, what is missing
scripts/toolchain/tool-fetch.sh radare2-mcp           # unpack the bundled source, verify it
```

`scripts/toolchain/tool-fetch.sh radare2-mcp` unpacks the bundled source and prints its path. Read the install section of its README there before running anything.

### Configure

The `radare2-mcp` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh radare2-mcp -- <the command from the upstream README>
```

`tool-run.sh` refuses to run when the tier requirement is unmet, when the gate is closed, or when
`$SCOPE_TARGETS` names anything the scope file denies. A refused run is logged as `tool.deny`; a
permitted run appends a `phase=start` line before the process starts and a `phase=end` line with the
exit code after it.

### Evidence hooks

- `actions.log` — one line per run: tool, gate, targets, exit status.
- `evidence/toolchain/<slug>.log` — stdout and stderr of the last run.
- A finding that names this tool must cite the `actions.log` line that covers the run.

### Forbidden

No exploit development, no shellcode authoring, no unpacking of protected third-party code.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Bundled at commit `2b431cdd20ca6f8fb50e5cac5e65529e747ed415`; the archive and the unpacked tree are both checked against `vendor/toolchain/VENDOR-LOCK.json`.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="capa"></a>

## 28 — capa

| | |
|---|---|
| Module | `reverse-engineering` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/mandiant/capa |
| Licence | `Apache-2.0` |
| Pinned commit | `b05c38f890c9e2be93145e3cc23afe6557e8617a` |
| Upstream size | 33416 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Identifies capabilities in executables by matching rules against disassembly.

### When to use it

A sample needs to be characterised by what it does, before deeper analysis.

### When not to use it

The binary is protected and lifting it would require bypassing protection.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh capa          # what is present, what is missing
scripts/toolchain/tool-fetch.sh capa           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh capa`. Read its install section before running anything.

### Configure

The `capa` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh capa -- <the command from the upstream README>
```

`tool-run.sh` refuses to run when the tier requirement is unmet, when the gate is closed, or when
`$SCOPE_TARGETS` names anything the scope file denies. A refused run is logged as `tool.deny`; a
permitted run appends a `phase=start` line before the process starts and a `phase=end` line with the
exit code after it.

### Evidence hooks

- `actions.log` — one line per run: tool, gate, targets, exit status.
- `evidence/toolchain/<slug>.log` — stdout and stderr of the last run.
- A finding that names this tool must cite the `actions.log` line that covers the run.

### Forbidden

No unpacking of protected third-party code, no capability claims without the matched rules cited.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `b05c38f890c9e2be93145e3cc23afe6557e8617a`. An opt-in fetch verifies that commit.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="emba"></a>

## 29 — EMBA

| | |
|---|---|
| Module | `reverse-engineering` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G2` |
| Upstream | https://github.com/e-m-b-a/emba |
| Licence | `GPL-3.0` |
| Pinned commit | `00638498ff6ccbde4f4ce32ac54a45f9da669211` |
| Upstream size | 138677 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Firmware security analyser for embedded and IoT images: extraction, SBOM, CVE matching.

### When to use it

A device firmware image the client owns needs review.

### When not to use it

The image is vendor-locked and the client cannot authorise extraction.

### Gate

`G2` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh emba          # what is present, what is missing
scripts/toolchain/tool-fetch.sh emba           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh emba`. Read its install section before running anything.

### Configure

The `emba` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh emba -- <the command from the upstream README>
```

`tool-run.sh` refuses to run when the tier requirement is unmet, when the gate is closed, or when
`$SCOPE_TARGETS` names anything the scope file denies. A refused run is logged as `tool.deny`; a
permitted run appends a `phase=start` line before the process starts and a `phase=end` line with the
exit code after it.

### Evidence hooks

- `actions.log` — one line per run: tool, gate, targets, exit status.
- `evidence/toolchain/<slug>.log` — stdout and stderr of the last run.
- A finding that names this tool must cite the `actions.log` line that covers the run.

### Forbidden

No reflashing of production devices, no bypass of secure boot on hardware you do not own.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `00638498ff6ccbde4f4ce32ac54a45f9da669211`. An opt-in fetch verifies that commit.

Licence: `GPL-3.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.
