# Toolchain module: secrets-sbom

6 tools. One section per tool; jump with the anchor `#<slug>`,
or search this file for `<a id="SLUG">`. Machine-readable config for every tool
is in `assets/toolchain/mcp.json`.

| # | Tool | Section |
|---|---|---|
| 75 | Gitleaks | [gitleaks](#gitleaks) |
| 76 | Syft | [syft](#syft) |
| 77 | Grype | [grype](#grype) |
| 78 | TruffleHog | [trufflehog](#trufflehog) |
| 79 | Cosign | [cosign](#cosign) |
| 80 | Presidio | [presidio](#presidio) |

---

<a id="gitleaks"></a>

## 75 — Gitleaks

| | |
|---|---|
| Module | `secrets-sbom` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/gitleaks/gitleaks |
| Licence | `MIT` |
| Pinned commit | `5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c` |
| Upstream size | 5672 KB |
| Source | bundled: `vendor/toolchain/packs/gitleaks.tar.xz` |

### What it is

Secret scanner for git history and working trees.

### When to use it

A repository needs a leaked-credential sweep, including history.

### When not to use it

The repository is not the client's.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh gitleaks          # what is present, what is missing
scripts/toolchain/tool-fetch.sh gitleaks           # unpack the bundled source, verify it
```

`scripts/toolchain/tool-fetch.sh gitleaks` unpacks the bundled source and prints its path. Read the install section of its README there before running anything.

### Configure

The `gitleaks` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh gitleaks -- <the command from the upstream README>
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

No using a discovered secret; rotate and report, never authenticate with it.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Bundled at commit `5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c`; the archive and the unpacked tree are both checked against `vendor/toolchain/VENDOR-LOCK.json`.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="syft"></a>

## 76 — Syft

| | |
|---|---|
| Module | `secrets-sbom` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/anchore/syft |
| Licence | `Apache-2.0` |
| Pinned commit | `ce24ad3ac1e0b91f355d244b00e66d25d6b2c866` |
| Upstream size | 28173 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Generates a software bill of materials for images, directories and filesystems.

### When to use it

An SBOM is needed for supply-chain review or a compliance artefact.

### When not to use it

A vulnerability verdict is wanted; pair it with grype.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh syft          # what is present, what is missing
scripts/toolchain/tool-fetch.sh syft           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh syft`. Read its install section before running anything.

### Configure

The `syft` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh syft -- <the command from the upstream README>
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

No uploading of SBOMs containing private package names to public services.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `ce24ad3ac1e0b91f355d244b00e66d25d6b2c866`. An opt-in fetch verifies that commit.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="grype"></a>

## 77 — Grype

| | |
|---|---|
| Module | `secrets-sbom` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/anchore/grype |
| Licence | `Apache-2.0` |
| Pinned commit | `6b0f2cddd74bdd45a7381c2466465ecccfacb768` |
| Upstream size | 12723 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Vulnerability matcher for SBOMs, images and filesystems.

### When to use it

An SBOM or image needs CVE matching with a stable database snapshot.

### When not to use it

The vulnerability database is stale and the finding is time-critical.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh grype          # what is present, what is missing
scripts/toolchain/tool-fetch.sh grype           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh grype`. Read its install section before running anything.

### Configure

The `grype` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh grype -- <the command from the upstream README>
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

No claiming exploitability from a match; a match is a lead, not a finding.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `6b0f2cddd74bdd45a7381c2466465ecccfacb768`. An opt-in fetch verifies that commit.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="trufflehog"></a>

## 78 — TruffleHog

| | |
|---|---|
| Module | `secrets-sbom` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/trufflesecurity/trufflehog |
| Licence | `AGPL-3.0` |
| Pinned commit | `bb97c3e212902236e5e55e19338664673d94f45a` |
| Upstream size | 57082 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Finds leaked credentials across repositories and CI, and verifies which are live.

### When to use it

A secrets sweep needs triage quality, not just pattern matches.

### When not to use it

Verification would authenticate to a third-party service with a client secret.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh trufflehog          # what is present, what is missing
scripts/toolchain/tool-fetch.sh trufflehog           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh trufflehog`. Read its install section before running anything.

### Configure

The `trufflehog` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh trufflehog -- <the command from the upstream README>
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

No using a discovered secret; report and rotate, never authenticate with it.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `bb97c3e212902236e5e55e19338664673d94f45a`. An opt-in fetch verifies that commit.

Licence: `AGPL-3.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="cosign"></a>

## 79 — Cosign

| | |
|---|---|
| Module | `secrets-sbom` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/sigstore/cosign |
| Licence | `Apache-2.0` |
| Pinned commit | `7916e3d32e2d64891ebdac3238a2faf4bf938e3d` |
| Upstream size | 27847 KB |
| Source | bundled: `vendor/toolchain/packs/cosign.tar.xz` |

### What it is

Signs and verifies container images, SBOMs and provenance attestations.

### When to use it

Supply-chain evidence needs signature and attestation verification.

### When not to use it

The signing key or identity is not the client's to use.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh cosign          # what is present, what is missing
scripts/toolchain/tool-fetch.sh cosign           # unpack the bundled source, verify it
```

`scripts/toolchain/tool-fetch.sh cosign` unpacks the bundled source and prints its path. Read the install section of its README there before running anything.

### Configure

The `cosign` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh cosign -- <the command from the upstream README>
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

No signing with a key you were not given, no publishing to a public transparency log without consent.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Bundled at commit `7916e3d32e2d64891ebdac3238a2faf4bf938e3d`; the archive and the unpacked tree are both checked against `vendor/toolchain/VENDOR-LOCK.json`.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="presidio"></a>

## 80 — Presidio

| | |
|---|---|
| Module | `secrets-sbom` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/data-privacy-stack/presidio |
| Licence | `MIT` |
| Pinned commit | `70af1e0af126d5d3931008395b79d380afd168a2` |
| Upstream size | 343865 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

PII detection, redaction and masking framework for text and structured data.

### When to use it

A data-protection review needs evidence of where personal data sits and whether it is masked.

### When not to use it

The data has no lawful basis for inspection, or cannot leave the client's environment.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh presidio          # what is present, what is missing
scripts/toolchain/tool-fetch.sh presidio           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh presidio`. Read its install section before running anything.

### Configure

The `presidio` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh presidio -- <the command from the upstream README>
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

No copying of personal data outside the client environment; redact before it leaves.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `70af1e0af126d5d3931008395b79d380afd168a2`. An opt-in fetch verifies that commit.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.


<a id="osv-scanner"></a>
## 1030 — Osv Scanner

google/osv-scanner — added from the December 2026 GitHub scan.
Gate G1, licence Apache-2.0, pinned `b59d5a99e5b0ad91bb90e2be071c4b5f66d05da1`.


<a id="cdxgen"></a>
## 1031 — Cdxgen

CycloneDX/cdxgen — added from the December 2026 GitHub scan.
Gate G1, licence Apache-2.0, pinned `24423a4e4075d9e34bc5b7d8214469f35be99898`.


<a id="cyclonedx-cli"></a>
## 1032 — Cyclonedx Cli

CycloneDX/cyclonedx-cli — added from the December 2026 GitHub scan.
Gate G1, licence Apache-2.0, pinned `b3cfa4b0edc356dad07e0b6e7ab6da0a94af0246`.


<a id="detect-secrets"></a>
## 1033 — Detect Secrets

Yelp/detect-secrets — added from the December 2026 GitHub scan.
Gate G1, licence Apache-2.0, pinned `5e141933554a0b74e7341841f318be21e895339c`.


<a id="pre-commit"></a>
## 1034 — Pre Commit

pre-commit/pre-commit — added from the December 2026 GitHub scan.
Gate G1, licence MIT, pinned `24c4ec94c35aacfafc003b76e63c5dedc0458894`.
