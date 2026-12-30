# Toolchain module: detection-standards

14 tools. One section per tool; jump with the anchor `#<slug>`,
or search this file for `<a id="SLUG">`. Machine-readable config for every tool
is in `assets/toolchain/mcp.json`.

| # | Tool | Section |
|---|---|---|
| 81 | Atomic Red Team | [atomic-red-team](#atomic-red-team) |
| 82 | Sigma | [sigma](#sigma) |
| 83 | OWASP WSTG | [wstg](#wstg) |
| 84 | OWASP ASVS | [asvs](#asvs) |
| 85 | Hayabusa | [hayabusa](#hayabusa) |
| 86 | ComplianceAsCode | [complianceascode](#complianceascode) |
| 87 | Elastic Detection Rules | [detection-rules](#detection-rules) |
| 88 | YARA Rules | [yara-rules](#yara-rules) |
| 89 | Loki | [loki](#loki) |
| 90 | DMARC Report Parser | [dmarcts](#dmarcts) |
| 91 | yarGen | [yargen](#yargen) |
| 92 | LOLDrivers | [loldrivers](#loldrivers) |
| 93 | Suricata | [suricata](#suricata) |
| 94 | DeTTECT | [dettect](#dettect) |

---

<a id="atomic-red-team"></a>

## 81 — Atomic Red Team

| | |
|---|---|
| Module | `detection-standards` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G3` |
| Upstream | https://github.com/redcanaryco/atomic-red-team |
| Licence | `MIT` |
| Pinned commit | `a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6` |
| Upstream size | 629585 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Library of small, mapped attack simulations used to test detection coverage.

### When to use it

A detection rule needs proving against a known technique, in a lab or approved window.

### When not to use it

The estate is production and the client's SOC has not been briefed.

### Gate

`G3` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh atomic-red-team          # what is present, what is missing
scripts/toolchain/tool-fetch.sh atomic-red-team           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh atomic-red-team`. Read its install section before running anything.

### Configure

The `atomic-red-team` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh atomic-red-team -- <the command from the upstream README>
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

No running of atomics outside approved hosts and windows, no destructive atomics, no C2 atomics.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6`. An opt-in fetch verifies that commit.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="sigma"></a>

## 82 — Sigma

| | |
|---|---|
| Module | `detection-standards` |
| Transport | `skills` |
| Tier | `skills` — prompt/skill bundle, nothing to install or run |
| Gate | `G1` |
| Upstream | https://github.com/SigmaHQ/sigma |
| Licence | `NOASSERTION` |
| Pinned commit | `5ba74f214919cf937f1f1c37ea0044940913eca0` |
| Upstream size | 50422 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Vendor-neutral detection rule format with a large rule corpus.

### When to use it

Detection content needs review, conversion or gap analysis.

### When not to use it

A running SIEM is being tuned without the SOC's involvement.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `skills`: prompt/skill bundle, nothing to install or run.

```bash
scripts/toolchain/tool-doctor.sh sigma          # what is present, what is missing
scripts/toolchain/tool-fetch.sh sigma           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh sigma`. Read its install section before running anything.

### Configure

The `sigma` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh sigma -- <the command from the upstream README>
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

No deploying rules to a client SIEM without change approval.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `5ba74f214919cf937f1f1c37ea0044940913eca0`. An opt-in fetch verifies that commit.

Licence: `NOASSERTION`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="wstg"></a>

## 83 — OWASP WSTG

| | |
|---|---|
| Module | `detection-standards` |
| Transport | `skills` |
| Tier | `skills` — prompt/skill bundle, nothing to install or run |
| Gate | `G1` |
| Upstream | https://github.com/OWASP/wstg |
| Licence | `CC-BY-SA-4.0` |
| Pinned commit | `83264b8cae38be12d25e4fc019200a4f9cc3fc5c` |
| Upstream size | 31133 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

OWASP Web Security Testing Guide: the reference methodology for web application testing.

### When to use it

A web test needs a defensible, citable methodology per test case.

### When not to use it

A non-web target is being assessed.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `skills`: prompt/skill bundle, nothing to install or run.

```bash
scripts/toolchain/tool-doctor.sh wstg          # what is present, what is missing
scripts/toolchain/tool-fetch.sh wstg           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh wstg`. Read its install section before running anything.

### Configure

The `wstg` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh wstg -- <the command from the upstream README>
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

No re-licensing; CC-BY-SA-4.0 attribution stays with the material.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `83264b8cae38be12d25e4fc019200a4f9cc3fc5c`. An opt-in fetch verifies that commit.

Licence: `CC-BY-SA-4.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="asvs"></a>

## 84 — OWASP ASVS

| | |
|---|---|
| Module | `detection-standards` |
| Transport | `skills` |
| Tier | `skills` — prompt/skill bundle, nothing to install or run |
| Gate | `G1` |
| Upstream | https://github.com/OWASP/ASVS |
| Licence | `CC-BY-SA-4.0` |
| Pinned commit | `55c2dab2cbfc9b80c8e838c114febf3b9dea733d` |
| Upstream size | 165168 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

OWASP Application Security Verification Standard: testable requirements by level.

### When to use it

A report needs requirement-level traceability (L1/L2/L3) for an application.

### When not to use it

The client wants a vulnerability list only.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `skills`: prompt/skill bundle, nothing to install or run.

```bash
scripts/toolchain/tool-doctor.sh asvs          # what is present, what is missing
scripts/toolchain/tool-fetch.sh asvs           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh asvs`. Read its install section before running anything.

### Configure

The `asvs` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh asvs -- <the command from the upstream README>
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

No claiming an ASVS level without evidence against every requirement in it.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `55c2dab2cbfc9b80c8e838c114febf3b9dea733d`. An opt-in fetch verifies that commit.

Licence: `CC-BY-SA-4.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="hayabusa"></a>

## 85 — Hayabusa

| | |
|---|---|
| Module | `detection-standards` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/Yamato-Security/hayabusa |
| Licence | `NOASSERTION` |
| Pinned commit | `6eb544bb2c1417e75a1a0d50e4bdd1671c87e28e` |
| Upstream size | 165530 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Sigma-based Windows event log threat hunting with timelines.

### When to use it

Windows logs need detection-rule execution and a timeline of what fired.

### When not to use it

The logs are not the client's, or contain personal data outside the agreement.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh hayabusa          # what is present, what is missing
scripts/toolchain/tool-fetch.sh hayabusa           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh hayabusa`. Read its install section before running anything.

### Configure

The `hayabusa` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh hayabusa -- <the command from the upstream README>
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

No log deletion or tampering; analysis is read-only.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `6eb544bb2c1417e75a1a0d50e4bdd1671c87e28e`. An opt-in fetch verifies that commit.

Licence: `NOASSERTION`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="complianceascode"></a>

## 86 — ComplianceAsCode

| | |
|---|---|
| Module | `detection-standards` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G2` |
| Upstream | https://github.com/ComplianceAsCode/content |
| Licence | `NOASSERTION` |
| Pinned commit | `d03edcc05eb4fb81034d358a657045283486d40d` |
| Upstream size | 132204 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

SCAP, Ansible and Bash compliance benchmarks for operating-system hardening.

### When to use it

A host baseline needs a machine-checkable benchmark rather than a document.

### When not to use it

Applying a remediation profile has not been approved by the system owner.

### Gate

`G2` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh complianceascode          # what is present, what is missing
scripts/toolchain/tool-fetch.sh complianceascode           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh complianceascode`. Read its install section before running anything.

### Configure

The `complianceascode` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh complianceascode -- <the command from the upstream README>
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

No remediation applied in production without change approval and a rollback plan.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `d03edcc05eb4fb81034d358a657045283486d40d`. An opt-in fetch verifies that commit.

Licence: `NOASSERTION`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="detection-rules"></a>

## 87 — Elastic Detection Rules

| | |
|---|---|
| Module | `detection-standards` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/elastic/detection-rules |
| Licence | `NOASSERTION` |
| Pinned commit | `b7ce16ae68274ec093effcc7b041e7c8d92090f5` |
| Upstream size | 648891 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Elastic's production detection rule set: EQL, KQL and threshold rules mapped to ATT&CK.

### When to use it

Detection coverage needs mature, maintained rules as a baseline for gap analysis.

### When not to use it

The client's SIEM is not Elastic-compatible; convert or review rather than deploy.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh detection-rules          # what is present, what is missing
scripts/toolchain/tool-fetch.sh detection-rules           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh detection-rules`. Read its install section before running anything.

### Configure

The `detection-rules` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh detection-rules -- <the command from the upstream README>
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

No deploying rules to a client SIEM without change approval.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `b7ce16ae68274ec093effcc7b041e7c8d92090f5`. An opt-in fetch verifies that commit.

Licence: `NOASSERTION`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="yara-rules"></a>

## 88 — YARA Rules

| | |
|---|---|
| Module | `detection-standards` |
| Transport | `skills` |
| Tier | `skills` — prompt/skill bundle, nothing to install or run |
| Gate | `G1` |
| Upstream | https://github.com/Yara-Rules/rules |
| Licence | `GPL-2.0` |
| Pinned commit | `0f93570194a80d2f2032869055808b0ddcdfb360` |
| Upstream size | 4307 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Community YARA signature set for malware families and suspicious patterns.

### When to use it

A sample set needs signature matching alongside capability analysis.

### When not to use it

Rules are unvetted for the client's environment and would flood the triage queue.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `skills`: prompt/skill bundle, nothing to install or run.

```bash
scripts/toolchain/tool-doctor.sh yara-rules          # what is present, what is missing
scripts/toolchain/tool-fetch.sh yara-rules           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh yara-rules`. Read its install section before running anything.

### Configure

The `yara-rules` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh yara-rules -- <the command from the upstream README>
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

No signature that targets the client's own software; no rule deployed without a false-positive test.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `0f93570194a80d2f2032869055808b0ddcdfb360`. An opt-in fetch verifies that commit.

Licence: `GPL-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="loki"></a>

## 89 — Loki

| | |
|---|---|
| Module | `detection-standards` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/Neo23x0/Loki |
| Licence | `GPL-3.0` |
| Pinned commit | `7688421a7094e95453802d97484f2a0b8694a664` |
| Upstream size | 71279 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Indicator-of-compromise scanner for hosts: file, process and YARA-based compromise checks.

### When to use it

A host needs a read-only compromise sweep using known indicators.

### When not to use it

The host is production and the scan's I/O would breach the agreed change window.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh loki          # what is present, what is missing
scripts/toolchain/tool-fetch.sh loki           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh loki`. Read its install section before running anything.

### Configure

The `loki` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh loki -- <the command from the upstream README>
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

No quarantine or deletion of files; findings are reported, not remediated by the tool.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `7688421a7094e95453802d97484f2a0b8694a664`. An opt-in fetch verifies that commit.

Licence: `GPL-3.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="dmarcts"></a>

## 90 — DMARC Report Parser

| | |
|---|---|
| Module | `detection-standards` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/techsneeze/dmarcts-report-parser |
| Licence | `GPL-3.0` |
| Pinned commit | `8c9da6d2dedf32830de10cbcb00230f19f504afb` |
| Upstream size | 238 KB |
| Source | bundled: `vendor/toolchain/packs/dmarcts.tar.xz` |

### What it is

Parses DMARC aggregate reports into a database for email-authentication analysis.

### When to use it

An anti-phishing posture review needs SPF, DKIM and DMARC enforcement evidence.

### When not to use it

The reports belong to another domain owner, or contain personal data outside the agreement.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh dmarcts          # what is present, what is missing
scripts/toolchain/tool-fetch.sh dmarcts           # unpack the bundled source, verify it
```

`scripts/toolchain/tool-fetch.sh dmarcts` unpacks the bundled source and prints its path. Read the install section of its README there before running anything.

### Configure

The `dmarcts` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh dmarcts -- <the command from the upstream README>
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

No sending of mail, no spoofing tests against third-party domains.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Bundled at commit `8c9da6d2dedf32830de10cbcb00230f19f504afb`; the archive and the unpacked tree are both checked against `vendor/toolchain/VENDOR-LOCK.json`.

Licence: `GPL-3.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="yargen"></a>

## 91 — yarGen

| | |
|---|---|
| Module | `detection-standards` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/Neo23x0/yarGen |
| Licence | `NOASSERTION` |
| Pinned commit | `34c1464eaf46d02e8807d7ef465cd884279def29` |
| Upstream size | 1185 KB |
| Source | bundled: `vendor/toolchain/packs/yargen.tar.xz` |

### What it is

Generates YARA rules from goodware and malware corpora, with false-positive reduction.

### When to use it

New detection content is needed for samples found during an assessment.

### When not to use it

The corpus is client-confidential and would leak into a shared rule set.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh yargen          # what is present, what is missing
scripts/toolchain/tool-fetch.sh yargen           # unpack the bundled source, verify it
```

`scripts/toolchain/tool-fetch.sh yargen` unpacks the bundled source and prints its path. Read the install section of its README there before running anything.

### Configure

The `yargen` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh yargen -- <the command from the upstream README>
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

No publishing of rules derived from client samples without written consent.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Bundled at commit `34c1464eaf46d02e8807d7ef465cd884279def29`; the archive and the unpacked tree are both checked against `vendor/toolchain/VENDOR-LOCK.json`.

Licence: `NOASSERTION`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="loldrivers"></a>

## 92 — LOLDrivers

| | |
|---|---|
| Module | `detection-standards` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/magicsword-io/LOLDrivers |
| Licence | `Apache-2.0` |
| Pinned commit | `59c904e1c3f7b6cc4bc600e96950f980a91bd8c5` |
| Upstream size | 250066 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Blocklist and intelligence for vulnerable and abused Windows drivers (BYOVD).

### When to use it

EDR hygiene needs a driver blocklist check on Windows estates.

### When not to use it

The estate is not Windows, or the driver list cannot be exported under the agreement.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh loldrivers          # what is present, what is missing
scripts/toolchain/tool-fetch.sh loldrivers           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh loldrivers`. Read its install section before running anything.

### Configure

The `loldrivers` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh loldrivers -- <the command from the upstream README>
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

No driver installation, no exploitation of a vulnerable driver.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `59c904e1c3f7b6cc4bc600e96950f980a91bd8c5`. An opt-in fetch verifies that commit.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="suricata"></a>

## 93 — Suricata

| | |
|---|---|
| Module | `detection-standards` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G2` |
| Upstream | https://github.com/OISF/suricata |
| Licence | `GPL-2.0` |
| Pinned commit | `1699232e2e7565f30823dbc2964ce0639dc382a1` |
| Upstream size | 88109 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Network IDS/IPS and security monitoring engine driven by rule sets.

### When to use it

Network-layer detection or blocking needs proving during an assessment window.

### When not to use it

The sensor placement is not agreed, or traffic capture would include out-of-scope networks.

### Gate

`G2` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh suricata          # what is present, what is missing
scripts/toolchain/tool-fetch.sh suricata           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh suricata`. Read its install section before running anything.

### Configure

The `suricata` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh suricata -- <the command from the upstream README>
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

No blocking of traffic outside the approved window, no capture of third-party networks.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `1699232e2e7565f30823dbc2964ce0639dc382a1`. An opt-in fetch verifies that commit.

Licence: `GPL-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="dettect"></a>

## 94 — DeTTECT

| | |
|---|---|
| Module | `detection-standards` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/rabobank-cdc/DeTTECT |
| Licence | `GPL-3.0` |
| Pinned commit | `ef3ce276bc0a47a808c681ff9b96373f4cfd2917` |
| Upstream size | 18820 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

ATT&CK data-source and detection coverage scoring.

### When to use it

A detection programme needs coverage measured against ATT&CK, not estimated.

### When not to use it

No telemetry inventory exists to score against.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh dettect          # what is present, what is missing
scripts/toolchain/tool-fetch.sh dettect           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh dettect`. Read its install section before running anything.

### Configure

The `dettect` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh dettect -- <the command from the upstream README>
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

No coverage claims without the data-source evidence behind them.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `ef3ce276bc0a47a808c681ff9b96373f4cfd2917`. An opt-in fetch verifies that commit.

Licence: `GPL-3.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.
