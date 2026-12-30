# Toolchain module: recon-osint

9 tools. One section per tool; jump with the anchor `#<slug>`,
or search this file for `<a id="SLUG">`. Machine-readable config for every tool
is in `assets/toolchain/mcp.json`.

| # | Tool | Section |
|---|---|---|
| 9 | Claude-OSINT | [claude-osint](#claude-osint) |
| 10 | CVE MCP Server | [cve-mcp](#cve-mcp) |
| 11 | MCP for Security | [mcp-for-security](#mcp-for-security) |
| 12 | BloodHound MCP | [bloodhound-mcp](#bloodhound-mcp) |
| 13 | Shodan MCP | [shodan-mcp](#shodan-mcp) |
| 14 | VirusTotal MCP | [virustotal-mcp](#virustotal-mcp) |
| 17 | IntelOwl | [intelowl](#intelowl) |
| 20 | Can I Take Over XYZ | [can-i-take-over-xyz](#can-i-take-over-xyz) |
| 21 | ICS Security Tools | [ics-security-tools](#ics-security-tools) |

---

<a id="claude-osint"></a>

## 09 — Claude-OSINT

| | |
|---|---|
| Module | `recon-osint` |
| Transport | `skills` |
| Tier | `skills` — prompt/skill bundle, nothing to install or run |
| Gate | `G1` |
| Upstream | https://github.com/elementalsouls/Claude-OSINT |
| Licence | `MIT` |
| Pinned commit | `c359ec1b44d01d324ba98698277e96ccbcd3e890` |
| Upstream size | 1520 KB |
| Source | bundled: `vendor/toolchain/packs/claude-osint.tar.xz` |

### What it is

OSINT skill bundle with recon capability notes, secret-detection regexes and search dorks.

### When to use it

Passive footprinting of the client's own names, domains and leaked secrets is in scope.

### When not to use it

Collection would touch personal data outside the agreed lawful basis.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `skills`: prompt/skill bundle, nothing to install or run.

```bash
scripts/toolchain/tool-doctor.sh claude-osint          # what is present, what is missing
scripts/toolchain/tool-fetch.sh claude-osint           # unpack the bundled source, verify it
```

`scripts/toolchain/tool-fetch.sh claude-osint` unpacks the bundled source and prints its path. Read the install section of its README there before running anything.

### Configure

The `claude-osint` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh claude-osint -- <the command from the upstream README>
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

No collection against individuals, no credential use, no doxxing.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Bundled at commit `c359ec1b44d01d324ba98698277e96ccbcd3e890`; the archive and the unpacked tree are both checked against `vendor/toolchain/VENDOR-LOCK.json`.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="cve-mcp"></a>

## 10 — CVE MCP Server

| | |
|---|---|
| Module | `recon-osint` |
| Transport | `mcp-stdio` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/mukul975/cve-mcp-server |
| Licence | `Apache-2.0` |
| Pinned commit | `d666bac3743574cecc98bcbf524558c2bf0d8e61` |
| Upstream size | 5814 KB |
| Source | bundled: `vendor/toolchain/packs/cve-mcp.tar.xz` |

### What it is

Vulnerability intelligence MCP server across NVD, CISA KEV, EPSS and vendor advisories.

### When to use it

A finding needs a CVE, KEV status or exploit-likelihood score.

### When not to use it

The question is about a private, unpublished defect.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh cve-mcp          # what is present, what is missing
scripts/toolchain/tool-fetch.sh cve-mcp           # unpack the bundled source, verify it
```

`scripts/toolchain/tool-fetch.sh cve-mcp` unpacks the bundled source and prints its path. Read the install section of its README there before running anything.

### Configure

The `cve-mcp` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh cve-mcp -- <the command from the upstream README>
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

No claim of exploitability without a validated finding in the evidence bundle.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Bundled at commit `d666bac3743574cecc98bcbf524558c2bf0d8e61`; the archive and the unpacked tree are both checked against `vendor/toolchain/VENDOR-LOCK.json`.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="mcp-for-security"></a>

## 11 — MCP for Security

| | |
|---|---|
| Module | `recon-osint` |
| Transport | `mcp-stdio` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/nitikasec/agentshield |
| Licence | `MIT` |
| Pinned commit | `99060b013bfaeb418bc7fa7f65b122396f82d15b` |
| Upstream size | 133 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

AI agent and MCP security assessment toolkit: static analysis of MCP configuration and skill permissions.

### When to use it

An agent or MCP deployment needs a static review of its configuration and tool permissions.

### When not to use it

The deployment cannot be read, or its config is out of the agreed scope.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh mcp-for-security          # what is present, what is missing
scripts/toolchain/tool-fetch.sh mcp-for-security           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh mcp-for-security`. Read its install section before running anything.

### Configure

The `mcp-for-security` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh mcp-for-security -- <the command from the upstream README>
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

No substitute tool may be recorded under this name.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `99060b013bfaeb418bc7fa7f65b122396f82d15b`. An opt-in fetch verifies that commit.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="bloodhound-mcp"></a>

## 12 — BloodHound MCP

| | |
|---|---|
| Module | `recon-osint` |
| Transport | `mcp-stdio` |
| Tier | `core` — free and self-installable |
| Gate | `G2` |
| Upstream | https://github.com/MorDavid/BloodHound-MCP-AI |
| Licence | `none` |
| Pinned commit | `1eb21b01da14fd2eda941234e3a545e876bef296` |
| Upstream size | 704 KB |
| Source | excluded from this package |

### What it is

Queries BloodHound path and relationship data through an agent.

### When to use it

Directory relationship analysis is in scope and data is already collected.

### When not to use it

Collection itself is out of scope; this reads, it does not collect.

### Gate

`G2` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh bloodhound-mcp          # what is present, what is missing
scripts/toolchain/tool-fetch.sh bloodhound-mcp           # where it comes from, or how to supply it
```

Deliberately not shipped. Record a waiver in `toolchain.yaml`.

### Configure

The `bloodhound-mcp` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh bloodhound-mcp -- <the command from the upstream README>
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

No new credential harvesting, no privilege escalation, no kerberoasting.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `1eb21b01da14fd2eda941234e3a545e876bef296`, not shipped.

Licence: `none`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="shodan-mcp"></a>

## 13 — Shodan MCP

| | |
|---|---|
| Module | `recon-osint` |
| Transport | `mcp-stdio` |
| Tier | `api` — requires a third-party API key with its own quota and terms |
| Gate | `G2` |
| Upstream | https://github.com/Cyreslab-AI/shodan-mcp-server |
| Licence | `MIT` |
| Pinned commit | `3744c07de46f76324077bb33f4500c0bfcb7d948` |
| Upstream size | 175 KB |
| Source | bundled: `vendor/toolchain/packs/shodan-mcp.tar.xz` |

### What it is

Shodan lookups for host, network, CVE and InternetDB data.

### When to use it

Externally visible assets of the client are being enumerated passively.

### When not to use it

The query would touch third-party infrastructure sharing the range.

### Gate

`G2` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `api`: requires a third-party API key with its own quota and terms.

```bash
scripts/toolchain/tool-doctor.sh shodan-mcp          # what is present, what is missing
scripts/toolchain/tool-fetch.sh shodan-mcp           # unpack the bundled source, verify it
```

`scripts/toolchain/tool-fetch.sh shodan-mcp` unpacks the bundled source and prints its path. Read the install section of its README there before running anything.

### Configure

The `shodan-mcp` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh shodan-mcp -- <the command from the upstream README>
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

No active scanning of results; Shodan data is a lead, not a scope grant.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Bundled at commit `3744c07de46f76324077bb33f4500c0bfcb7d948`; the archive and the unpacked tree are both checked against `vendor/toolchain/VENDOR-LOCK.json`.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="virustotal-mcp"></a>

## 14 — VirusTotal MCP

| | |
|---|---|
| Module | `recon-osint` |
| Transport | `mcp-stdio` |
| Tier | `api` — requires a third-party API key with its own quota and terms |
| Gate | `G2` |
| Upstream | https://github.com/VirusTotal/virustotal-mcp |
| Licence | `Apache-2.0` |
| Pinned commit | `89d2b0d7102fd0b9e12f56f684282ba5b604f7fe` |
| Upstream size | 1003 KB |
| Source | bundled: `vendor/toolchain/packs/virustotal-mcp.tar.xz` |

### What it is

VirusTotal reputation and analysis for files, URLs, domains and IPs.

### When to use it

A sample or indicator needs reputation context before triage.

### When not to use it

The file is client-confidential: submission is disclosure.

### Gate

`G2` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `api`: requires a third-party API key with its own quota and terms.

```bash
scripts/toolchain/tool-doctor.sh virustotal-mcp          # what is present, what is missing
scripts/toolchain/tool-fetch.sh virustotal-mcp           # unpack the bundled source, verify it
```

`scripts/toolchain/tool-fetch.sh virustotal-mcp` unpacks the bundled source and prints its path. Read the install section of its README there before running anything.

### Configure

The `virustotal-mcp` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh virustotal-mcp -- <the command from the upstream README>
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

No uploading client binaries to a public service without written consent.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Bundled at commit `89d2b0d7102fd0b9e12f56f684282ba5b604f7fe`; the archive and the unpacked tree are both checked against `vendor/toolchain/VENDOR-LOCK.json`.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="intelowl"></a>

## 17 — IntelOwl

| | |
|---|---|
| Module | `recon-osint` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G2` |
| Upstream | https://github.com/intelowlproject/IntelOwl |
| Licence | `AGPL-3.0` |
| Pinned commit | `bf75e8b2f465f27c590cd0d7fea61d65fb6aab56` |
| Upstream size | 197922 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Enrichment pipeline that runs observables through many threat-intelligence analysers.

### When to use it

Hashes, domains or IPs from a finding need intelligence context for the report.

### When not to use it

The observable is client-confidential and submission would be disclosure.

### Gate

`G2` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh intelowl          # what is present, what is missing
scripts/toolchain/tool-fetch.sh intelowl           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh intelowl`. Read its install section before running anything.

### Configure

The `intelowl` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh intelowl -- <the command from the upstream README>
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

No submitting client artefacts to third-party analysers without written consent.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `bf75e8b2f465f27c590cd0d7fea61d65fb6aab56`. An opt-in fetch verifies that commit.

Licence: `AGPL-3.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="can-i-take-over-xyz"></a>

## 20 — Can I Take Over XYZ

| | |
|---|---|
| Module | `recon-osint` |
| Transport | `skills` |
| Tier | `skills` — prompt/skill bundle, nothing to install or run |
| Gate | `G1` |
| Upstream | https://github.com/EdOverflow/can-i-take-over-xyz |
| Licence | `CC-BY-4.0` |
| Pinned commit | `f16132c2e09b6e7339a469139f8997b94bf4a566` |
| Upstream size | 236 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Provider fingerprint index for subdomain takeover verdicts.

### When to use it

A takeover verdict needs the current provider fingerprint reference.

### When not to use it

A verdict is being issued from memory rather than the index.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `skills`: prompt/skill bundle, nothing to install or run.

```bash
scripts/toolchain/tool-doctor.sh can-i-take-over-xyz          # what is present, what is missing
scripts/toolchain/tool-fetch.sh can-i-take-over-xyz           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh can-i-take-over-xyz`. Read its install section before running anything.

### Configure

The `can-i-take-over-xyz` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh can-i-take-over-xyz -- <the command from the upstream README>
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

Index only. No claiming, no registration of any dangling resource.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `f16132c2e09b6e7339a469139f8997b94bf4a566`. An opt-in fetch verifies that commit.

Licence: `CC-BY-4.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="ics-security-tools"></a>

## 21 — ICS Security Tools

| | |
|---|---|
| Module | `recon-osint` |
| Transport | `skills` |
| Tier | `skills` — prompt/skill bundle, nothing to install or run |
| Gate | `G1` |
| Upstream | https://github.com/ITI/ICS-Security-Tools |
| Licence | `CC-BY-4.0` |
| Pinned commit | `bcb93ee1cdf395a457cc08f639cf29aab5975f01` |
| Upstream size | 67260 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Curated index of OT and ICS assessment tooling and references.

### When to use it

An OT or ICS environment needs vetted entry points before tooling is chosen.

### When not to use it

The environment is safety-critical and no OT engineer is present.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `skills`: prompt/skill bundle, nothing to install or run.

```bash
scripts/toolchain/tool-doctor.sh ics-security-tools          # what is present, what is missing
scripts/toolchain/tool-fetch.sh ics-security-tools           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh ics-security-tools`. Read its install section before running anything.

### Configure

The `ics-security-tools` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh ics-security-tools -- <the command from the upstream README>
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

Index only. No active scanning of OT networks without the plant engineer's approval.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `bcb93ee1cdf395a457cc08f639cf29aab5975f01`. An opt-in fetch verifies that commit.

Licence: `CC-BY-4.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.
