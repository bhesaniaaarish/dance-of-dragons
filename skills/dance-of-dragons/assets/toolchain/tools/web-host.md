# Toolchain module: web-host

13 tools. One section per tool; jump with the anchor `#<slug>`,
or search this file for `<a id="SLUG">`. Machine-readable config for every tool
is in `assets/toolchain/mcp.json`.

| # | Tool | Section |
|---|---|---|
| 59 | OWASP ZAP | [zap](#zap) |
| 62 | testssl.sh | [testssl](#testssl) |
| 63 | Schemathesis | [schemathesis](#schemathesis) |
| 65 | checkdmarc | [checkdmarc](#checkdmarc) |
| 66 | Vuls | [vuls](#vuls) |
| 67 | Ansible Hardening | [ansible-hardening](#ansible-hardening) |
| 68 | zlint | [zlint](#zlint) |
| 69 | Zonemaster | [zonemaster](#zonemaster) |
| 70 | PayloadsAllTheThings | [payloads-all-the-things](#payloads-all-the-things) |
| 71 | Nuclei Templates | [nuclei-templates](#nuclei-templates) |
| 72 | GraphQL Cop | [graphql-cop](#graphql-cop) |
| 73 | websocat | [websocat](#websocat) |
| 74 | Subdominator | [subdominator](#subdominator) |

---

<a id="zap"></a>

## 59 — OWASP ZAP

| | |
|---|---|
| Module | `web-host` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/zaproxy/zaproxy |
| Licence | `Apache-2.0` |
| Pinned commit | `ea2109e4aa064eaa201d8682f671721ae2a1b23a` |
| Upstream size | 202611 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

OWASP Zed Attack Proxy: proxy, spider and active scanner for web applications.

### When to use it

A web application in scope needs coverage-driven scanning inside the agreed windows.

### When not to use it

The application is out of scope, or load limits forbid active scanning.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh zap          # what is present, what is missing
scripts/toolchain/tool-fetch.sh zap           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh zap`. Read its install section before running anything.

### Configure

The `zap` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh zap -- <the command from the upstream README>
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

No DoS payloads, no authentication bypass attempts beyond the agreed test accounts.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `ea2109e4aa064eaa201d8682f671721ae2a1b23a`. An opt-in fetch verifies that commit.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="testssl"></a>

## 62 — testssl.sh

| | |
|---|---|
| Module | `web-host` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/drwetter/testssl.sh |
| Licence | `GPL-2.0` |
| Pinned commit | `f14f6610b86fa76735ec935a9b9d165e1eec51ee` |
| Upstream size | 148850 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

TLS and cipher configuration assessment for a host and port.

### When to use it

A TLS endpoint needs an evidence-grade configuration report.

### When not to use it

The endpoint is a third-party CDN the client does not control.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh testssl          # what is present, what is missing
scripts/toolchain/tool-fetch.sh testssl           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh testssl`. Read its install section before running anything.

### Configure

The `testssl` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh testssl -- <the command from the upstream README>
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

No protocol downgrade attacks, no certificate forging.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `f14f6610b86fa76735ec935a9b9d165e1eec51ee`. An opt-in fetch verifies that commit.

Licence: `GPL-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="schemathesis"></a>

## 63 — Schemathesis

| | |
|---|---|
| Module | `web-host` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G2` |
| Upstream | https://github.com/schemathesis/schemathesis |
| Licence | `MIT` |
| Pinned commit | `285dfda0c7331d3b5b21accbc3a33037c60e2b89` |
| Upstream size | 142302 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Property-based API testing generated from OpenAPI and GraphQL schemas.

### When to use it

An API with a published schema needs schema-aware negative testing.

### When not to use it

Rate limits are tight, or the API has no schema and guessing would be noise.

### Gate

`G2` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh schemathesis          # what is present, what is missing
scripts/toolchain/tool-fetch.sh schemathesis           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh schemathesis`. Read its install section before running anything.

### Configure

The `schemathesis` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh schemathesis -- <the command from the upstream README>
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

No destructive request sequences, no load beyond the agreed rate.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `285dfda0c7331d3b5b21accbc3a33037c60e2b89`. An opt-in fetch verifies that commit.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="checkdmarc"></a>

## 65 — checkdmarc

| | |
|---|---|
| Module | `web-host` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/domainaware/checkdmarc |
| Licence | `Apache-2.0` |
| Pinned commit | `733997542be5865dc95fcbc5362790433c771d08` |
| Upstream size | 1039 KB |
| Source | bundled: `vendor/toolchain/packs/checkdmarc.tar.xz` |

### What it is

Validates SPF, DKIM, DMARC, MTA-STS and BIMI records for a domain.

### When to use it

An anti-phishing posture review needs the domain's mail authentication graded, not eyeballed.

### When not to use it

The domain belongs to a third party who has not authorised the check.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh checkdmarc          # what is present, what is missing
scripts/toolchain/tool-fetch.sh checkdmarc           # unpack the bundled source, verify it
```

`scripts/toolchain/tool-fetch.sh checkdmarc` unpacks the bundled source and prints its path. Read the install section of its README there before running anything.

### Configure

The `checkdmarc` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh checkdmarc -- <the command from the upstream README>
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

No sending of mail and no spoofing test; this reads DNS records only.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Bundled at commit `733997542be5865dc95fcbc5362790433c771d08`; the archive and the unpacked tree are both checked against `vendor/toolchain/VENDOR-LOCK.json`.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="vuls"></a>

## 66 — Vuls

| | |
|---|---|
| Module | `web-host` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/future-architect/vuls |
| Licence | `GPL-3.0` |
| Pinned commit | `37a5b91f0c3cc2912fb10be09624fc9223fb0a79` |
| Upstream size | 33054 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Agentless scanner reporting missing OS and middleware patches per host.

### When to use it

A host fleet needs patch-level evidence rather than configuration review.

### When not to use it

The hosts cannot be reached without a scanning account that was not agreed.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh vuls          # what is present, what is missing
scripts/toolchain/tool-fetch.sh vuls           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh vuls`. Read its install section before running anything.

### Configure

The `vuls` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh vuls -- <the command from the upstream README>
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

No package installation or patching by the tool; findings only.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `37a5b91f0c3cc2912fb10be09624fc9223fb0a79`. An opt-in fetch verifies that commit.

Licence: `GPL-3.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="ansible-hardening"></a>

## 67 — Ansible Hardening

| | |
|---|---|
| Module | `web-host` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G2` |
| Upstream | https://github.com/dev-sec/ansible-collection-hardening |
| Licence | `Apache-2.0` |
| Pinned commit | `184fb414d836d176d2dffba6cba3d97864b407d6` |
| Upstream size | 2581 KB |
| Source | bundled: `vendor/toolchain/packs/ansible-hardening.tar.xz` |

### What it is

Remediation-grade hardening roles for Linux, SSH, nginx and MySQL.

### When to use it

A host baseline needs to be applied, not only audited.

### When not to use it

Applying a role has no approved change window or rollback plan.

### Gate

`G2` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh ansible-hardening          # what is present, what is missing
scripts/toolchain/tool-fetch.sh ansible-hardening           # unpack the bundled source, verify it
```

`scripts/toolchain/tool-fetch.sh ansible-hardening` unpacks the bundled source and prints its path. Read the install section of its README there before running anything.

### Configure

The `ansible-hardening` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh ansible-hardening -- <the command from the upstream README>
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

No applying roles in production without change approval and a tested rollback.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Bundled at commit `184fb414d836d176d2dffba6cba3d97864b407d6`; the archive and the unpacked tree are both checked against `vendor/toolchain/VENDOR-LOCK.json`.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="zlint"></a>

## 68 — zlint

| | |
|---|---|
| Module | `web-host` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/zmap/zlint |
| Licence | `Apache-2.0` |
| Pinned commit | `acd3dfd2da3eea96f91624b29dad12b03415e803` |
| Upstream size | 33041 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

X.509 certificate linter enforcing CA/Browser Forum and RFC rules.

### When to use it

Certificate contents need checking against Web PKI rules, not just live TLS grading.

### When not to use it

Only a live endpoint is available and no certificate can be retrieved.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh zlint          # what is present, what is missing
scripts/toolchain/tool-fetch.sh zlint           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh zlint`. Read its install section before running anything.

### Configure

The `zlint` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh zlint -- <the command from the upstream README>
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

No certificate issuance, no key material handling.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `acd3dfd2da3eea96f91624b29dad12b03415e803`. An opt-in fetch verifies that commit.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="zonemaster"></a>

## 69 — Zonemaster

| | |
|---|---|
| Module | `web-host` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/zonemaster/zonemaster |
| Licence | `NOASSERTION` |
| Pinned commit | `88113bf8bf731e125b77c37db125cd9c9b6e9145` |
| Upstream size | 11149 KB |
| Source | bundled: `vendor/toolchain/packs/zonemaster.tar.xz` |

### What it is

DNS delegation, DNSSEC and resolver validation engine.

### When to use it

DNS security posture needs delegation, glue and DNSSEC evidence.

### When not to use it

The zone is not the client's to test.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh zonemaster          # what is present, what is missing
scripts/toolchain/tool-fetch.sh zonemaster           # unpack the bundled source, verify it
```

`scripts/toolchain/tool-fetch.sh zonemaster` unpacks the bundled source and prints its path. Read the install section of its README there before running anything.

### Configure

The `zonemaster` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh zonemaster -- <the command from the upstream README>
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

No zone changes, no AXFR against servers outside scope.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Bundled at commit `88113bf8bf731e125b77c37db125cd9c9b6e9145`; the archive and the unpacked tree are both checked against `vendor/toolchain/VENDOR-LOCK.json`.

Licence: `NOASSERTION`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="payloads-all-the-things"></a>

## 70 — PayloadsAllTheThings

| | |
|---|---|
| Module | `web-host` |
| Transport | `skills` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/swisskyrepo/PayloadsAllTheThings |
| Licence | `MIT` |
| Pinned commit | `22a2a5f0a3016efd5ecf83d77512d5db2d01ce0a` |
| Upstream size | 23524 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Index of web, API and cloud payloads and technique notes for test design.

### When to use it

A test needs the canonical payload shape for a class being validated.

### When not to use it

A payload would be fired blindly; every entry needs review before use.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh payloads-all-the-things          # what is present, what is missing
scripts/toolchain/tool-fetch.sh payloads-all-the-things           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh payloads-all-the-things`. Read its install section before running anything.

### Configure

The `payloads-all-the-things` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh payloads-all-the-things -- <the command from the upstream README>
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

Index only. Never auto-executed, never a scanner input without per-entry review. No webshell deployment.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `22a2a5f0a3016efd5ecf83d77512d5db2d01ce0a`. An opt-in fetch verifies that commit.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="nuclei-templates"></a>

## 71 — Nuclei Templates

| | |
|---|---|
| Module | `web-host` |
| Transport | `skills` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/projectdiscovery/nuclei-templates |
| Licence | `MIT` |
| Pinned commit | `5ae56a50f35809826f83f1fa5c2bd3748109bbd7` |
| Upstream size | 826979 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Community detection and CVE template corpus for Nuclei.

### When to use it

A Nuclei run needs the curated template set rather than a guessed one.

### When not to use it

Templates include exploit or intrusive categories that were not reviewed.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh nuclei-templates          # what is present, what is missing
scripts/toolchain/tool-fetch.sh nuclei-templates           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh nuclei-templates`. Read its install section before running anything.

### Configure

The `nuclei-templates` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh nuclei-templates -- <the command from the upstream README>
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

Index only. No template that writes files, executes commands or takes a service down.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `5ae56a50f35809826f83f1fa5c2bd3748109bbd7`. An opt-in fetch verifies that commit.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="graphql-cop"></a>

## 72 — GraphQL Cop

| | |
|---|---|
| Module | `web-host` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/dolevf/graphql-cop |
| Licence | `MIT` |
| Pinned commit | `2b7e086efae672f28b419c7fcdfe6b48d846c9dc` |
| Upstream size | 203 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

GraphQL misconfiguration and authorisation scanner.

### When to use it

An API exposes GraphQL and introspection or resolver authz needs testing.

### When not to use it

Only REST is in scope, or introspection is disabled by policy.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh graphql-cop          # what is present, what is missing
scripts/toolchain/tool-fetch.sh graphql-cop           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh graphql-cop`. Read its install section before running anything.

### Configure

The `graphql-cop` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh graphql-cop -- <the command from the upstream README>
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

No introspection against endpoints outside scope, no query-cost DoS.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `2b7e086efae672f28b419c7fcdfe6b48d846c9dc`. An opt-in fetch verifies that commit.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="websocat"></a>

## 73 — websocat

| | |
|---|---|
| Module | `web-host` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/vi/websocat |
| Licence | `MIT` |
| Pinned commit | `c8d9185087cf6b607633147912bb2ccdc103b4b7` |
| Upstream size | 2704 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Scriptable WebSocket client for frame-level testing.

### When to use it

A WebSocket surface needs socket-level authz or injection checks.

### When not to use it

The socket carries production traffic that cannot be captured.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh websocat          # what is present, what is missing
scripts/toolchain/tool-fetch.sh websocat           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh websocat`. Read its install section before running anything.

### Configure

The `websocat` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh websocat -- <the command from the upstream README>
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

No flooding, no connection exhaustion, no message replay against real users.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `c8d9185087cf6b607633147912bb2ccdc103b4b7`. An opt-in fetch verifies that commit.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="subdominator"></a>

## 74 — Subdominator

| | |
|---|---|
| Module | `web-host` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/RevoltSecurities/Subdominator |
| Licence | `MIT` |
| Pinned commit | `da5580f5b5e57c88347a90d4d9cd8302fcdd8e4b` |
| Upstream size | 1475 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Subdomain takeover detection across hosting providers.

### When to use it

Dangling DNS records need checking against provider fingerprints.

### When not to use it

The domains belong to a third party.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh subdominator          # what is present, what is missing
scripts/toolchain/tool-fetch.sh subdominator           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh subdominator`. Read its install section before running anything.

### Configure

The `subdominator` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh subdominator -- <the command from the upstream README>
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

No claiming a subdomain, no proof-of-concept takeover beyond evidence.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `da5580f5b5e57c88347a90d4d9cd8302fcdd8e4b`. An opt-in fetch verifies that commit.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.
