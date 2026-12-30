# Toolchain module: ai-mcp-security

6 tools. One section per tool; jump with the anchor `#<slug>`,
or search this file for `<a id="SLUG">`. Machine-readable config for every tool
is in `assets/toolchain/mcp.json`.

| # | Tool | Section |
|---|---|---|
| 37 | SkillSpector | [skillspector](#skillspector) |
| 38 | Promptfoo | [promptfoo](#promptfoo) |
| 39 | garak | [garak](#garak) |
| 40 | Agent Scan | [agent-scan](#agent-scan) |
| 41 | MCP Scanner | [mcp-scanner](#mcp-scanner) |
| 42 | Awesome MCP Security | [awesome-mcp-security](#awesome-mcp-security) |

---

<a id="skillspector"></a>

## 37 — SkillSpector

| | |
|---|---|
| Module | `ai-mcp-security` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/NVIDIA/SkillSpector |
| Licence | `Apache-2.0` |
| Pinned commit | `c41a67a6e4a1832d0af964e4880f3f930863f602` |
| Upstream size | 19238 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Security scanner for AI agent skills: detects vulnerable and malicious patterns in SKILL.md trees.

### When to use it

Any third-party skill is about to be loaded into an agent, including this one.

### When not to use it

The artefact is not a skill package.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh skillspector          # what is present, what is missing
scripts/toolchain/tool-fetch.sh skillspector           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh skillspector`. Read its install section before running anything.

### Configure

The `skillspector` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh skillspector -- <the command from the upstream README>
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

No suppressing findings without a recorded, signed waiver.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `c41a67a6e4a1832d0af964e4880f3f930863f602`. An opt-in fetch verifies that commit.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="promptfoo"></a>

## 38 — Promptfoo

| | |
|---|---|
| Module | `ai-mcp-security` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/promptfoo/promptfoo |
| Licence | `MIT` |
| Pinned commit | `974ae7774a2c245226003a6322ba4eef5cb2bd73` |
| Upstream size | 866308 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Prompt, agent and RAG evaluation with red-team suites and assertions.

### When to use it

A model-backed feature needs repeatable, measured behaviour before release.

### When not to use it

A one-off prompt is being eyeballed; the setup cost is not worth it.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh promptfoo          # what is present, what is missing
scripts/toolchain/tool-fetch.sh promptfoo           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh promptfoo`. Read its install section before running anything.

### Configure

The `promptfoo` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh promptfoo -- <the command from the upstream README>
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

No red-team content that produces working harmful artefacts.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `974ae7774a2c245226003a6322ba4eef5cb2bd73`. An opt-in fetch verifies that commit.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="garak"></a>

## 39 — garak

| | |
|---|---|
| Module | `ai-mcp-security` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/NVIDIA/garak |
| Licence | `Apache-2.0` |
| Pinned commit | `2f6ce45b6f0a375a0274581ac44b8e018703ec5f` |
| Upstream size | 21072 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

LLM vulnerability scanner: probes for jailbreaks, leakage, toxicity and prompt injection.

### When to use it

A model endpoint needs an evidence-backed robustness report.

### When not to use it

The endpoint belongs to a third party whose terms forbid probing.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh garak          # what is present, what is missing
scripts/toolchain/tool-fetch.sh garak           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh garak`. Read its install section before running anything.

### Configure

The `garak` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh garak -- <the command from the upstream README>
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

No probing of third-party model endpoints without permission.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `2f6ce45b6f0a375a0274581ac44b8e018703ec5f`. An opt-in fetch verifies that commit.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="agent-scan"></a>

## 40 — Agent Scan

| | |
|---|---|
| Module | `ai-mcp-security` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/snyk/agent-scan |
| Licence | `Apache-2.0` |
| Pinned commit | `32a9920ee0e887379efa0358831fa333a38e58cc` |
| Upstream size | 6244 KB |
| Source | bundled: `vendor/toolchain/packs/agent-scan.tar.xz` |

### What it is

Scans AI agents, MCP servers and agent skills for security problems.

### When to use it

An agent or MCP configuration is being onboarded and needs a baseline.

### When not to use it

The finding needs exploitability proof; this is posture, not proof.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh agent-scan          # what is present, what is missing
scripts/toolchain/tool-fetch.sh agent-scan           # unpack the bundled source, verify it
```

`scripts/toolchain/tool-fetch.sh agent-scan` unpacks the bundled source and prints its path. Read the install section of its README there before running anything.

### Configure

The `agent-scan` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh agent-scan -- <the command from the upstream README>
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

No auto-remediation that changes a client system without approval.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Bundled at commit `32a9920ee0e887379efa0358831fa333a38e58cc`; the archive and the unpacked tree are both checked against `vendor/toolchain/VENDOR-LOCK.json`.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="mcp-scanner"></a>

## 41 — MCP Scanner

| | |
|---|---|
| Module | `ai-mcp-security` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/cisco-ai-defense/mcp-scanner |
| Licence | `Apache-2.0` |
| Pinned commit | `1b1401af43a73a86283b3a9f8b15ce5cc57df301` |
| Upstream size | 8297 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Scans MCP servers for threats and security findings, with YARA and LLM-backed analyzers.

### When to use it

MCP servers are being inventoried before an agent is allowed to use them.

### When not to use it

The server is unreachable and its source is unavailable.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh mcp-scanner          # what is present, what is missing
scripts/toolchain/tool-fetch.sh mcp-scanner           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh mcp-scanner`. Read its install section before running anything.

### Configure

The `mcp-scanner` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh mcp-scanner -- <the command from the upstream README>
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

No scanning of MCP servers you have not been authorised to test.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `1b1401af43a73a86283b3a9f8b15ce5cc57df301`. An opt-in fetch verifies that commit.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="awesome-mcp-security"></a>

## 42 — Awesome MCP Security

| | |
|---|---|
| Module | `ai-mcp-security` |
| Transport | `skills` |
| Tier | `skills` — prompt/skill bundle, nothing to install or run |
| Gate | `G1` |
| Upstream | https://github.com/Puliczek/awesome-mcp-security |
| Licence | `none` |
| Pinned commit | `15990982fe39aa37d9c4e5181998fd91d32010f2` |
| Upstream size | 175 KB |
| Source | bundled: `vendor/toolchain/packs/awesome-mcp-security.tar.xz` |

### What it is

Curated index of MCP security resources, tools and research.

### When to use it

A current reading list on MCP threats is needed.

### When not to use it

You need a runnable check; an index is not a control.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `skills`: prompt/skill bundle, nothing to install or run.

```bash
scripts/toolchain/tool-doctor.sh awesome-mcp-security          # what is present, what is missing
scripts/toolchain/tool-fetch.sh awesome-mcp-security           # unpack the bundled source, verify it
```

`scripts/toolchain/tool-fetch.sh awesome-mcp-security` unpacks the bundled source and prints its path. Read the install section of its README there before running anything.

### Configure

The `awesome-mcp-security` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh awesome-mcp-security -- <the command from the upstream README>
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

No tool listed here is authorised by its presence in the index.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Bundled at commit `15990982fe39aa37d9c4e5181998fd91d32010f2`; the archive and the unpacked tree are both checked against `vendor/toolchain/VENDOR-LOCK.json`.

Licence: `none`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.


<a id="llm-guard"></a>
## 1035 — Llm Guard

protectai/llm-guard — added from the December 2026 GitHub scan.
Gate G1, licence MIT, pinned `168c1034ffdb33837e7ae6fd6a16b80567c1be03`.


<a id="mcp-inspector"></a>
## 1036 — Mcp Inspector

modelcontextprotocol/inspector — added from the December 2026 GitHub scan.
Gate G1, licence NOASSERTION, pinned `71cb25b2b4a6dfe168df27c4d85f480a8e5739f4`.


<a id="toolhive"></a>
## 1037 — Toolhive

stacklok/toolhive — added from the December 2026 GitHub scan.
Gate G1, licence Apache-2.0, pinned `05930741fdf45f0928a9562d2753094d8c502da4`.
