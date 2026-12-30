# Toolchain module: security-testing

8 tools. One section per tool; jump with the anchor `#<slug>`,
or search this file for `<a id="SLUG">`. Machine-readable config for every tool
is in `assets/toolchain/mcp.json`.

| # | Tool | Section |
|---|---|---|
| 1 | HexStrike AI | [hexstrike](#hexstrike) |
| 2 | Claude-Red | [claude-red](#claude-red) |
| 3 | Pentest AI Agents | [pentest-agents](#pentest-agents) |
| 4 | Burp AI Agent | [burp](#burp) |
| 5 | Kali MCP Server | [kali-mcp](#kali-mcp) |
| 6 | Metasploit MCP | [metasploit-mcp](#metasploit-mcp) |
| 7 | Mobile Security Framework (MobSF) | [mobsf](#mobsf) |
| 8 | PingCastle | [pingcastle](#pingcastle) |

---

<a id="hexstrike"></a>

## 01 — HexStrike AI

| | |
|---|---|
| Module | `security-testing` |
| Transport | `mcp-stdio` |
| Tier | `core` — free and self-installable |
| Gate | `G2` |
| Upstream | https://github.com/0x4m4/hexstrike-ai |
| Licence | `MIT` |
| Pinned commit | `d689933ff579d839c676c82b231f8e98326c5f04` |
| Upstream size | 2175 KB |
| Source | excluded from this package |

### What it is

MCP server that exposes a large catalogue of offensive and defensive command-line tools to an agent through one interface.

### When to use it

A single MCP surface for many CLIs is wanted inside an authorised lab.

### When not to use it

The estate is production, or the engagement has no lab gate passed.

### Gate

`G2` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh hexstrike          # what is present, what is missing
scripts/toolchain/tool-fetch.sh hexstrike           # where it comes from, or how to supply it
```

Deliberately not shipped. Record a waiver in `toolchain.yaml`.

### Configure

The `hexstrike` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh hexstrike -- <the command from the upstream README>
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

No exploitation past a proof of concept, no payload delivery, no persistence.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `d689933ff579d839c676c82b231f8e98326c5f04`, not shipped.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="claude-red"></a>

## 02 — Claude-Red

| | |
|---|---|
| Module | `security-testing` |
| Transport | `skills` |
| Tier | `skills` — prompt/skill bundle, nothing to install or run |
| Gate | `G1` |
| Upstream | https://github.com/SnailSploit/Claude-Red |
| Licence | `MIT` |
| Pinned commit | `6196ba7464662de34e8744d359f175d1a7bca530` |
| Upstream size | 1614 KB |
| Source | excluded from this package |

### What it is

Curated library of offensive security skills packaged for Claude-style agents.

### When to use it

Method wording for an authorised test is wanted in skill form.

### When not to use it

You need a runnable harness rather than prose guidance.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `skills`: prompt/skill bundle, nothing to install or run.

```bash
scripts/toolchain/tool-doctor.sh claude-red          # what is present, what is missing
scripts/toolchain/tool-fetch.sh claude-red           # where it comes from, or how to supply it
```

Deliberately not shipped. Record a waiver in `toolchain.yaml`.

### Configure

The `claude-red` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh claude-red -- <the command from the upstream README>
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

No copying of exploit code into a client deliverable; guidance only.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `6196ba7464662de34e8744d359f175d1a7bca530`, not shipped.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="pentest-agents"></a>

## 03 — Pentest AI Agents

| | |
|---|---|
| Module | `security-testing` |
| Transport | `skills` |
| Tier | `skills` — prompt/skill bundle, nothing to install or run |
| Gate | `G1` |
| Upstream | https://github.com/H-mmer/pentest-agents |
| Licence | `none` |
| Pinned commit | `41d49b644e1bc0f3031819410fc5406918360c4e` |
| Upstream size | 3646 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Bug-bounty agent framework that structures an authorised test into roles and hand-offs.

### When to use it

A multi-role test plan is wanted for a program with a published policy.

### When not to use it

There is no written authorisation naming the assets.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `skills`: prompt/skill bundle, nothing to install or run.

```bash
scripts/toolchain/tool-doctor.sh pentest-agents          # what is present, what is missing
scripts/toolchain/tool-fetch.sh pentest-agents           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh pentest-agents`. Read its install section before running anything.

### Configure

The `pentest-agents` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh pentest-agents -- <the command from the upstream README>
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

No out-of-scope automation, no third-party target discovery.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `41d49b644e1bc0f3031819410fc5406918360c4e`. An opt-in fetch verifies that commit.

Licence: `none`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="burp"></a>

## 04 — Burp AI Agent

| | |
|---|---|
| Module | `security-testing` |
| Transport | `mcp-http` |
| Tier | `licensed` — requires a commercial licence you must already hold |
| Gate | `G1` |
| Upstream | https://github.com/PortSwigger/mcp-server |
| Licence | `GPL-3.0` |
| Pinned commit | `9ad4384b74cc61e48e8af925bdbfaae4b61f0751` |
| Upstream size | 38133 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

PortSwigger's MCP server for Burp Suite, exposing proxy history, scanner results and repeater to an agent.

### When to use it

Web application work is in scope and a Burp Suite licence is held.

### When not to use it

No Burp licence, or the traffic is out of scope.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `licensed`: requires a commercial licence you must already hold.

```bash
scripts/toolchain/tool-doctor.sh burp          # what is present, what is missing
scripts/toolchain/tool-fetch.sh burp           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh burp`. Read its install section before running anything.

### Configure

The `burp` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh burp -- <the command from the upstream README>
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

No automated attack against in-scope hosts outside the declared windows.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `9ad4384b74cc61e48e8af925bdbfaae4b61f0751`. An opt-in fetch verifies that commit.

Licence: `GPL-3.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="kali-mcp"></a>

## 05 — Kali MCP Server

| | |
|---|---|
| Module | `security-testing` |
| Transport | `mcp-stdio` |
| Tier | `core` — free and self-installable |
| Gate | `G2` |
| Upstream | https://github.com/cyberillo/kali-mcp-server |
| Licence | `MIT` |
| Pinned commit | `473b921776c14b0df115cf13d647db005669e26c` |
| Upstream size | 8648 KB |
| Source | excluded from this package |

### What it is

MCP bridge that runs Kali Linux tooling in a container on the agent's behalf.

### When to use it

A disposable Kali container is the agreed test surface.

### When not to use it

The container is shared, or scope cannot be enforced inside it.

### Gate

`G2` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh kali-mcp          # what is present, what is missing
scripts/toolchain/tool-fetch.sh kali-mcp           # where it comes from, or how to supply it
```

Deliberately not shipped. Record a waiver in `toolchain.yaml`.

### Configure

The `kali-mcp` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh kali-mcp -- <the command from the upstream README>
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

No host-network mode, no scanning from an undeclared source address.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `473b921776c14b0df115cf13d647db005669e26c`, not shipped.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="metasploit-mcp"></a>

## 06 — Metasploit MCP

| | |
|---|---|
| Module | `security-testing` |
| Transport | `mcp-stdio` |
| Tier | `core` — free and self-installable |
| Gate | `G3` |
| Upstream | https://github.com/GH05TCREW/MetasploitMCP |
| Licence | `Apache-2.0` |
| Pinned commit | `afc792d9ee17540f8a94349b20a3b203e6961a92` |
| Upstream size | 68 KB |
| Source | excluded from this package |

### What it is

MCP server for Metasploit, exposing modules, sessions and auxiliary scanners.

### When to use it

An authorised test needs a scanner module or a single validated proof of concept.

### When not to use it

Exploitation would exceed the agreed impact ceiling.

### Gate

`G3` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh metasploit-mcp          # what is present, what is missing
scripts/toolchain/tool-fetch.sh metasploit-mcp           # where it comes from, or how to supply it
```

Deliberately not shipped. Record a waiver in `toolchain.yaml`.

### Configure

The `metasploit-mcp` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh metasploit-mcp -- <the command from the upstream README>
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

No exploit chain beyond one validated PoC, no payload delivery, no session persistence, no lateral movement.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `afc792d9ee17540f8a94349b20a3b203e6961a92`, not shipped.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="mobsf"></a>

## 07 — Mobile Security Framework (MobSF)

| | |
|---|---|
| Module | `security-testing` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G2` |
| Upstream | https://github.com/MobSF/Mobile-Security-Framework-MobSF |
| Licence | `GPL-3.0` |
| Pinned commit | `3ac37e74e5e7a10b55701c56daa120a2d26a7703` |
| Upstream size | 1549170 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Static and dynamic security testing for Android and iOS applications.

### When to use it

A client's own mobile application needs manifest, permission and runtime review.

### When not to use it

The app is not the client's, or dynamic analysis would run on an unapproved device.

### Gate

`G2` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh mobsf          # what is present, what is missing
scripts/toolchain/tool-fetch.sh mobsf           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh mobsf`. Read its install section before running anything.

### Configure

The `mobsf` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh mobsf -- <the command from the upstream README>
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

No repackaging, no signing-key extraction, no publishing of a modified app.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `3ac37e74e5e7a10b55701c56daa120a2d26a7703`. An opt-in fetch verifies that commit.

Licence: `GPL-3.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="pingcastle"></a>

## 08 — PingCastle

| | |
|---|---|
| Module | `security-testing` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G2` |
| Upstream | https://github.com/vletoux/pingcastle |
| Licence | `NOASSERTION` |
| Pinned commit | `183733986eb5b40190a39eb9c9653e5f1789d294` |
| Upstream size | 3851 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Active Directory security posture assessment with a risk score and report.

### When to use it

A directory needs a defensive misconfiguration baseline, not an attack path.

### When not to use it

The domain is not the client's, or enumeration would exceed the agreed accounts.

### Gate

`G2` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh pingcastle          # what is present, what is missing
scripts/toolchain/tool-fetch.sh pingcastle           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh pingcastle`. Read its install section before running anything.

### Configure

The `pingcastle` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh pingcastle -- <the command from the upstream README>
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

No credential harvesting, no kerberoasting, no privilege escalation.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `183733986eb5b40190a39eb9c9653e5f1789d294`. An opt-in fetch verifies that commit.

Licence: `NOASSERTION`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.


<a id="strix"></a>
## 1038 — Strix

usestrix/strix — added from the December 2026 GitHub scan.
Gate G1, licence Apache-2.0, pinned `0477eb6ddb73f99919953f5784063da18a910fef`.


<a id="shannon"></a>
## 1039 — Shannon

KeygraphHQ/shannon — added from the December 2026 GitHub scan.
Gate G1, licence AGPL-3.0, pinned `3bee258345c4cb22fab4f74dab96a68a84b04847`.


<a id="pentagi"></a>
## 1040 — Pentagi

vxcontrol/pentagi — added from the December 2026 GitHub scan.
Gate G1, licence MIT, pinned `bfe9bf15a5748c71d265cad6c1ef8eab293ce98b`.


<a id="pentestgpt"></a>
## 1041 — Pentestgpt

GreyDGL/PentestGPT — added from the December 2026 GitHub scan.
Gate G1, licence MIT, pinned `d3174834b526c8a94d1bf8517380cc3daa9a45bf`.


<a id="cyberstrike"></a>
## 1042 — Cyberstrike

CyberStrikeus/CyberStrike — added from the December 2026 GitHub scan.
Gate G1, licence AGPL-3.0, pinned `0a33c308d0531d9cb130db7c2ec8ff4a43d339a1`.


<a id="xalgorix"></a>
## 1043 — Xalgorix

xalgorix/xalgorix — added from the December 2026 GitHub scan.
Gate G1, licence Apache-2.0, pinned `cf0f9ebb0f52931428487a434d7d52c304c7c6bc`.


<a id="raptor"></a>
## 1044 — Raptor

gadievron/raptor — added from the December 2026 GitHub scan.
Gate G1, licence NOASSERTION, pinned `e84d92c358184fbd25b276c0f1eb778b478eedbc`.


<a id="darkmoon"></a>
## 1045 — Darkmoon

ASCIT31/Dark-Moon — added from the December 2026 GitHub scan.
Gate G1, licence AGPL-3.0, pinned `58368b4a0d3b9a7d0f4ac4aa5d50c99c92ca9d2c`.


<a id="pentestagent"></a>
## 1046 — Pentestagent

GH05TCREW/pentestagent — added from the December 2026 GitHub scan.
Gate G1, licence MIT, pinned `534b577efe27fb4cb379ed19e43926ddf486c154`.


<a id="scopeweaver"></a>
## 1047 — Scopeweaver

cskwork/scopeweaver — added from the December 2026 GitHub scan.
Gate G1, licence AGPL-3.0, pinned `83a13036bee55e9b773a1497c0faebeabc100df1`.


<a id="airecon"></a>
## 1048 — Airecon

pikpikcu/airecon — added from the December 2026 GitHub scan.
Gate G1, licence MIT, pinned `e5bb22b5089f21c73472461795abfe6b1f3f9b8f`.


<a id="pentest-swarm-ai"></a>
## 1049 — Pentest Swarm Ai

Armur-Ai/Pentest-Swarm-AI — added from the December 2026 GitHub scan.
Gate G1, licence AGPL-3.0, pinned `4e78ea7c42691562c1a36c0d08f11085436205f5`.
