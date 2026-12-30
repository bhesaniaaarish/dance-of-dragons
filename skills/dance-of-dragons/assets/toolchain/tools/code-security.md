# Toolchain module: code-security

8 tools. One section per tool; jump with the anchor `#<slug>`,
or search this file for `<a id="SLUG">`. Machine-readable config for every tool
is in `assets/toolchain/mcp.json`.

| # | Tool | Section |
|---|---|---|
| 30 | Cybersecurity Skills | [cybersec-skills](#cybersec-skills) |
| 31 | Trail of Bits Skills | [trailofbits-skills](#trailofbits-skills) |
| 32 | Security Review | [security-review](#security-review) |
| 33 | Pentest Agents | [pentest-agents-claude](#pentest-agents-claude) |
| 34 | Bug Bounty Prompts | [bugbounty-prompts](#bugbounty-prompts) |
| 35 | Semgrep MCP | [semgrep-mcp](#semgrep-mcp) |
| 36 | zizmor | [zizmor](#zizmor) |

---

<a id="cybersec-skills"></a>

## 30 — Cybersecurity Skills

| | |
|---|---|
| Module | `code-security` |
| Transport | `skills` |
| Tier | `skills` — prompt/skill bundle, nothing to install or run |
| Gate | `G1` |
| Upstream | https://github.com/mukul975/Anthropic-Cybersecurity-Skills |
| Licence | `Apache-2.0` |
| Pinned commit | `87435c9b130524649ac81fbc06a886d074600ba5` |
| Upstream size | 9136 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Large structured skill library of cybersecurity tasks mapped to frameworks.

### When to use it

A task needs a documented, repeatable procedure in skill form.

### When not to use it

A machine-checkable control is needed; this is guidance.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `skills`: prompt/skill bundle, nothing to install or run.

```bash
scripts/toolchain/tool-doctor.sh cybersec-skills          # what is present, what is missing
scripts/toolchain/tool-fetch.sh cybersec-skills           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh cybersec-skills`. Read its install section before running anything.

### Configure

The `cybersec-skills` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh cybersec-skills -- <the command from the upstream README>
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

No use as a substitute for the engagement's own rules of engagement.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `87435c9b130524649ac81fbc06a886d074600ba5`. An opt-in fetch verifies that commit.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="trailofbits-skills"></a>

## 31 — Trail of Bits Skills

| | |
|---|---|
| Module | `code-security` |
| Transport | `skills` |
| Tier | `skills` — prompt/skill bundle, nothing to install or run |
| Gate | `G1` |
| Upstream | https://github.com/trailofbits/skills |
| Licence | `CC-BY-SA-4.0` |
| Pinned commit | `c8b882174a4a67ef0ff56ea9eb1f02fd62e764e5` |
| Upstream size | 8370 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Trail of Bits' published skills for security research, vulnerability discovery and code review.

### When to use it

Review or variant-analysis method is wanted from a named, reputable source.

### When not to use it

The licence terms (CC-BY-SA-4.0) are incompatible with how you redistribute.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `skills`: prompt/skill bundle, nothing to install or run.

```bash
scripts/toolchain/tool-doctor.sh trailofbits-skills          # what is present, what is missing
scripts/toolchain/tool-fetch.sh trailofbits-skills           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh trailofbits-skills`. Read its install section before running anything.

### Configure

The `trailofbits-skills` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh trailofbits-skills -- <the command from the upstream README>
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

No relicensing of CC-BY-SA material; attribution stays with the files.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `c8b882174a4a67ef0ff56ea9eb1f02fd62e764e5`. An opt-in fetch verifies that commit.

Licence: `CC-BY-SA-4.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="security-review"></a>

## 32 — Security Review

| | |
|---|---|
| Module | `code-security` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/anthropics/claude-code-security-review |
| Licence | `MIT` |
| Pinned commit | `0c6a49f1fa56a1d472575da86a94dbc1edb78eda` |
| Upstream size | 61 KB |
| Source | bundled: `vendor/toolchain/packs/security-review.tar.xz` |

### What it is

AI-assisted pull-request security review, run as a GitHub Action or CLI.

### When to use it

A repository diff needs a first-pass security read before human review.

### When not to use it

The code is not the client's, or a model must not see it.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh security-review          # what is present, what is missing
scripts/toolchain/tool-fetch.sh security-review           # unpack the bundled source, verify it
```

`scripts/toolchain/tool-fetch.sh security-review` unpacks the bundled source and prints its path. Read the install section of its README there before running anything.

### Configure

The `security-review` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh security-review -- <the command from the upstream README>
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

No sending client source to a model provider without written approval.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Bundled at commit `0c6a49f1fa56a1d472575da86a94dbc1edb78eda`; the archive and the unpacked tree are both checked against `vendor/toolchain/VENDOR-LOCK.json`.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="pentest-agents-claude"></a>

## 33 — Pentest Agents

| | |
|---|---|
| Module | `code-security` |
| Transport | `skills` |
| Tier | `skills` — prompt/skill bundle, nothing to install or run |
| Gate | `G1` |
| Upstream | https://github.com/leojaguaribe/pentest-agents-claude |
| Licence | `MIT` |
| Pinned commit | `78855589c8ca0de90f926e004bdf18f3ea4113ff` |
| Upstream size | 40 KB |
| Source | excluded from this package |

### What it is

Reusable Claude Code extension kit for authorised offensive testing.

### When to use it

A lightweight role kit is wanted for an engagement already under RoE.

### When not to use it

You need an engine with its own ledger; use the engine module.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `skills`: prompt/skill bundle, nothing to install or run.

```bash
scripts/toolchain/tool-doctor.sh pentest-agents-claude          # what is present, what is missing
scripts/toolchain/tool-fetch.sh pentest-agents-claude           # where it comes from, or how to supply it
```

Deliberately not shipped. Record a waiver in `toolchain.yaml`.

### Configure

The `pentest-agents-claude` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh pentest-agents-claude -- <the command from the upstream README>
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

No autonomous action outside the scope file.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `78855589c8ca0de90f926e004bdf18f3ea4113ff`, not shipped.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="bugbounty-prompts"></a>

## 34 — Bug Bounty Prompts

| | |
|---|---|
| Module | `code-security` |
| Transport | `skills` |
| Tier | `skills` — prompt/skill bundle, nothing to install or run |
| Gate | `G1` |
| Upstream | https://github.com/elementalsouls/Claude-BugHunter |
| Licence | `MIT` |
| Pinned commit | `f2fbee552cee50e7154e843220fed447db42cd98` |
| Upstream size | 8554 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Prompt and skill bundle for bug-hunting and external red-team work.

### When to use it

A published bounty policy governs the target and its scope is explicit.

### When not to use it

There is no program policy; a bounty policy is not an RoE for private estates.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `skills`: prompt/skill bundle, nothing to install or run.

```bash
scripts/toolchain/tool-doctor.sh bugbounty-prompts          # what is present, what is missing
scripts/toolchain/tool-fetch.sh bugbounty-prompts           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh bugbounty-prompts`. Read its install section before running anything.

### Configure

The `bugbounty-prompts` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh bugbounty-prompts -- <the command from the upstream README>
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

No testing of hosts outside the program's published scope.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `f2fbee552cee50e7154e843220fed447db42cd98`. An opt-in fetch verifies that commit.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="semgrep-mcp"></a>

## 35 — Semgrep MCP

| | |
|---|---|
| Module | `code-security` |
| Transport | `mcp-stdio` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/semgrep/mcp |
| Licence | `MIT` |
| Pinned commit | `cade782501e611373844696edc2ceef31eb7e1f7` |
| Upstream size | 950 KB |
| Source | bundled: `vendor/toolchain/packs/semgrep-mcp.tar.xz` |

### What it is

Runs Semgrep static analysis over source and returns findings over MCP.

### When to use it

Deterministic pattern-level review of code you can read is needed.

### When not to use it

The target is a binary or a running service only.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh semgrep-mcp          # what is present, what is missing
scripts/toolchain/tool-fetch.sh semgrep-mcp           # unpack the bundled source, verify it
```

`scripts/toolchain/tool-fetch.sh semgrep-mcp` unpacks the bundled source and prints its path. Read the install section of its README there before running anything.

### Configure

The `semgrep-mcp` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh semgrep-mcp -- <the command from the upstream README>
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

No scanning of code outside the agreed repository list.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Bundled at commit `cade782501e611373844696edc2ceef31eb7e1f7`; the archive and the unpacked tree are both checked against `vendor/toolchain/VENDOR-LOCK.json`.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="zizmor"></a>

## 36 — zizmor

| | |
|---|---|
| Module | `code-security` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/zizmorcore/zizmor |
| Licence | `MIT` |
| Pinned commit | `e861826137568f6c76fc89d1a5f55e520f47d6bd` |
| Upstream size | 7160 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Static security analysis for GitHub Actions workflows.

### When to use it

CI workflows need review for injection and secret exposure.

### When not to use it

The workflows are not in the agreed repository list.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh zizmor          # what is present, what is missing
scripts/toolchain/tool-fetch.sh zizmor           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh zizmor`. Read its install section before running anything.

### Configure

The `zizmor` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh zizmor -- <the command from the upstream README>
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

No workflow modification; findings only.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `e861826137568f6c76fc89d1a5f55e520f47d6bd`. An opt-in fetch verifies that commit.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---



<a id="codeql"></a>
## 1021 — Codeql

github/codeql — added from the December 2026 GitHub scan.
Gate G1, licence MIT, pinned `6afd16cfdb1dc09ad37c1da20e5490c6b6b08f2b`.


<a id="bearer"></a>
## 1022 — Bearer

Bearer/bearer — added from the December 2026 GitHub scan.
Gate G1, licence NOASSERTION, pinned `fe001dfa6f6a29722b7f0f6d895dda2cbf180989`.


<a id="bandit"></a>
## 1023 — Bandit

PyCQA/bandit — added from the December 2026 GitHub scan.
Gate G1, licence Apache-2.0, pinned `ed5626eb6027579df2567aefb35c5f78df13ee45`.


<a id="brakeman"></a>
## 1024 — Brakeman

presidentbeef/brakeman — added from the December 2026 GitHub scan.
Gate G1, licence NOASSERTION, pinned `fe761e58f9f9d948dc71a8ffe6592602b6a8dc0d`.


<a id="spotbugs"></a>
## 1025 — Spotbugs

spotbugs/spotbugs — added from the December 2026 GitHub scan.
Gate G1, licence LGPL-2.1, pinned `0105073bca63dd60f3b47ea0671354b2538a012d`.


<a id="pmd"></a>
## 1026 — Pmd

pmd/pmd — added from the December 2026 GitHub scan.
Gate G1, licence NOASSERTION, pinned `335e1ba71a30506a5db30d8464aca3be643bf34c`.


<a id="security-code-scan"></a>
## 1027 — Security Code Scan

security-code-scan/security-code-scan — added from the December 2026 GitHub scan.
Gate G1, licence LGPL-3.0, pinned `815046d24e49cec43469f4852d19562a916541eb`.


<a id="cppcheck"></a>
## 1028 — Cppcheck

danmar/cppcheck — added from the December 2026 GitHub scan.
Gate G1, licence GPL-3.0, pinned `b6c3165e4763feaedd3df09a9b45c764d341dba6`.


<a id="gosec"></a>
## 1029 — Gosec

securego/gosec — added from the December 2026 GitHub scan.
Gate G1, licence Apache-2.0, pinned `c86fdfeb2a5213665d482b0debe0b44d586a8903`.
