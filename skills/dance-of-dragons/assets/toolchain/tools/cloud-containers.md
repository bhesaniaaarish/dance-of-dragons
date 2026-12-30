# Toolchain module: cloud-containers

16 tools. One section per tool; jump with the anchor `#<slug>`,
or search this file for `<a id="SLUG">`. Machine-readable config for every tool
is in `assets/toolchain/mcp.json`.

| # | Tool | Section |
|---|---|---|
| 43 | Prowler | [prowler](#prowler) |
| 44 | ScoutSuite | [scoutsuite](#scoutsuite) |
| 45 | Trivy | [trivy](#trivy) |
| 46 | kube-bench | [kube-bench](#kube-bench) |
| 47 | Checkov | [checkov](#checkov) |
| 48 | Cartography | [cartography](#cartography) |
| 49 | Kubescape | [kubescape](#kubescape) |
| 50 | Falco | [falco](#falco) |
| 51 | ScubaGear | [scubagear](#scubagear) |
| 52 | ScubaGoggles | [scubagoggles](#scubagoggles) |
| 53 | Maester | [maester](#maester) |
| 54 | GuardDuty Tester | [guardduty-tester](#guardduty-tester) |
| 55 | cloud_enum | [cloud-enum](#cloud-enum) |
| 56 | Kyverno | [kyverno](#kyverno) |
| 57 | Gatekeeper | [gatekeeper](#gatekeeper) |
| 58 | ROADtools | [roadtools](#roadtools) |

---

<a id="prowler"></a>

## 43 — Prowler

| | |
|---|---|
| Module | `cloud-containers` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/prowler-cloud/prowler |
| Licence | `Apache-2.0` |
| Pinned commit | `ca143bbf3a6f01f0298d15d56c83663df9fee176` |
| Upstream size | 348632 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Multi-cloud security assessment across AWS, Azure, GCP, Kubernetes and M365, with compliance checks.

### When to use it

A cloud estate needs a read-only posture baseline mapped to a named standard.

### When not to use it

The credentials on offer are broader than the assessment needs; use a read-only role.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh prowler          # what is present, what is missing
scripts/toolchain/tool-fetch.sh prowler           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh prowler`. Read its install section before running anything.

### Configure

The `prowler` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh prowler -- <the command from the upstream README>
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

No write or destructive API calls, no credential exfiltration, no policy changes.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `ca143bbf3a6f01f0298d15d56c83663df9fee176`. An opt-in fetch verifies that commit.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="scoutsuite"></a>

## 44 — ScoutSuite

| | |
|---|---|
| Module | `cloud-containers` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/nccgroup/ScoutSuite |
| Licence | `GPL-2.0` |
| Pinned commit | `7909f2fc6186063e5c9e7ddef8c4d7d1072c8f3d` |
| Upstream size | 20501 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Multi-cloud configuration auditor that produces an offline HTML report of risky settings.

### When to use it

A second opinion on cloud posture is wanted, or an offline artefact for the client.

### When not to use it

The account cannot be read without granting write scope.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh scoutsuite          # what is present, what is missing
scripts/toolchain/tool-fetch.sh scoutsuite           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh scoutsuite`. Read its install section before running anything.

### Configure

The `scoutsuite` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh scoutsuite -- <the command from the upstream README>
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

No remediation applied by the tool; findings go through the normal review path.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `7909f2fc6186063e5c9e7ddef8c4d7d1072c8f3d`. An opt-in fetch verifies that commit.

Licence: `GPL-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="trivy"></a>

## 45 — Trivy

| | |
|---|---|
| Module | `cloud-containers` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/aquasecurity/trivy |
| Licence | `Apache-2.0` |
| Pinned commit | `d44b6ba48c7fcb34d97fb7e79295697a1aab8678` |
| Upstream size | 951319 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Scanner for images, filesystems, repositories, IaC and Kubernetes manifests, with SBOM output.

### When to use it

An image or repository needs a deterministic vulnerability and misconfiguration scan.

### When not to use it

A live runtime question is being asked; this reads artefacts, not running state.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh trivy          # what is present, what is missing
scripts/toolchain/tool-fetch.sh trivy           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh trivy`. Read its install section before running anything.

### Configure

The `trivy` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh trivy -- <the command from the upstream README>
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

No scanning of registries the client does not own or authorise.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `d44b6ba48c7fcb34d97fb7e79295697a1aab8678`. An opt-in fetch verifies that commit.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="kube-bench"></a>

## 46 — kube-bench

| | |
|---|---|
| Module | `cloud-containers` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/aquasecurity/kube-bench |
| Licence | `Apache-2.0` |
| Pinned commit | `acf34ecbf184fdb9e68be176d9e2e4435bb44f1e` |
| Upstream size | 10575 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Checks a Kubernetes cluster against the CIS benchmark.

### When to use it

A cluster's control-plane and node configuration needs a CIS baseline.

### When not to use it

The cluster is not the client's, or the job would need cluster-admin beyond the agreement.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh kube-bench          # what is present, what is missing
scripts/toolchain/tool-fetch.sh kube-bench           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh kube-bench`. Read its install section before running anything.

### Configure

The `kube-bench` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh kube-bench -- <the command from the upstream README>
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

No changes to cluster configuration; the tool reports, it does not remediate.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `acf34ecbf184fdb9e68be176d9e2e4435bb44f1e`. An opt-in fetch verifies that commit.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="checkov"></a>

## 47 — Checkov

| | |
|---|---|
| Module | `cloud-containers` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/bridgecrewio/checkov |
| Licence | `Apache-2.0` |
| Pinned commit | `cff67cf32c09a4d481a096b2b8e0d3ac8ef04f50` |
| Upstream size | 97612 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Static analysis for infrastructure-as-code: Terraform, CloudFormation, Kubernetes, Helm and more.

### When to use it

An IaC repository needs policy checks before it is applied.

### When not to use it

The finding needs runtime proof; this reads templates only.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh checkov          # what is present, what is missing
scripts/toolchain/tool-fetch.sh checkov           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh checkov`. Read its install section before running anything.

### Configure

The `checkov` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh checkov -- <the command from the upstream README>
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

No applying of templates, no terraform apply, no plan against a live account without approval.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `cff67cf32c09a4d481a096b2b8e0d3ac8ef04f50`. An opt-in fetch verifies that commit.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="cartography"></a>

## 48 — Cartography

| | |
|---|---|
| Module | `cloud-containers` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/cartography-cncf/cartography |
| Licence | `Apache-2.0` |
| Pinned commit | `766b83b4f5731e2759078faa3380b337793eb4f3` |
| Upstream size | 40189 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Collects cloud assets and IAM relationships into a queryable Neo4j graph.

### When to use it

Privilege paths across cloud accounts need to be queried rather than guessed.

### When not to use it

The read-only role cannot be granted, or the graph would hold data outside retention.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh cartography          # what is present, what is missing
scripts/toolchain/tool-fetch.sh cartography           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh cartography`. Read its install section before running anything.

### Configure

The `cartography` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh cartography -- <the command from the upstream README>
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

No write API calls, no graph export containing client identifiers to a third party.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `766b83b4f5731e2759078faa3380b337793eb4f3`. An opt-in fetch verifies that commit.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="kubescape"></a>

## 49 — Kubescape

| | |
|---|---|
| Module | `cloud-containers` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/kubescape/kubescape |
| Licence | `Apache-2.0` |
| Pinned commit | `3d693e2c1e33ea039ea3d8ceac84dab8ad3d50c1` |
| Upstream size | 138688 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Kubernetes posture, RBAC and compliance scanning against NSA/CISA and CIS frameworks.

### When to use it

A cluster needs workload, RBAC and control-plane risk scoring.

### When not to use it

The cluster is shared and scanning would need cluster-admin beyond the agreement.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh kubescape          # what is present, what is missing
scripts/toolchain/tool-fetch.sh kubescape           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh kubescape`. Read its install section before running anything.

### Configure

The `kubescape` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh kubescape -- <the command from the upstream README>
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

No changes to workloads, no admission-controller policy applied without change approval.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `3d693e2c1e33ea039ea3d8ceac84dab8ad3d50c1`. An opt-in fetch verifies that commit.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="falco"></a>

## 50 — Falco

| | |
|---|---|
| Module | `cloud-containers` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G2` |
| Upstream | https://github.com/falcosecurity/falco |
| Licence | `Apache-2.0` |
| Pinned commit | `7b0da58d853ca24d1a0284d18ec8e5941dc76710` |
| Upstream size | 22909 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Runtime threat detection for containers and hosts using kernel-level rules.

### When to use it

Detection coverage during an assessment window needs runtime evidence.

### When not to use it

The host cannot take a kernel module or eBPF probe.

### Gate

`G2` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh falco          # what is present, what is missing
scripts/toolchain/tool-fetch.sh falco           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh falco`. Read its install section before running anything.

### Configure

The `falco` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh falco -- <the command from the upstream README>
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

No rule deployment to a client's production runtime without change approval.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `7b0da58d853ca24d1a0284d18ec8e5941dc76710`. An opt-in fetch verifies that commit.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="scubagear"></a>

## 51 — ScubaGear

| | |
|---|---|
| Module | `cloud-containers` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/cisagov/ScubaGear |
| Licence | `CC0-1.0` |
| Pinned commit | `49b339dc60e149100eda7f3fe2c2e1830fce6e5d` |
| Upstream size | 46055 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

CISA's M365 and Entra ID configuration assessment against the SCuBA baselines.

### When to use it

A Microsoft 365 tenant needs a prevention-focused configuration baseline.

### When not to use it

The tenant cannot grant the read-only Graph permissions the tool needs.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh scubagear          # what is present, what is missing
scripts/toolchain/tool-fetch.sh scubagear           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh scubagear`. Read its install section before running anything.

### Configure

The `scubagear` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh scubagear -- <the command from the upstream README>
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

No tenant configuration changes; the tool assesses and reports.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `49b339dc60e149100eda7f3fe2c2e1830fce6e5d`. An opt-in fetch verifies that commit.

Licence: `CC0-1.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="scubagoggles"></a>

## 52 — ScubaGoggles

| | |
|---|---|
| Module | `cloud-containers` |
| Transport | `cli` |
| Tier | `licensed` — requires a commercial licence you must already hold |
| Gate | `G1` |
| Upstream | https://github.com/cisagov/ScubaGoggles |
| Licence | `CC0-1.0` |
| Pinned commit | `7dd7cff440483aa5388a067caa093ad6389c724b` |
| Upstream size | 7871 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

CISA SCuBA baseline assessor for Google Workspace tenants.

### When to use it

A Workspace tenant needs the same prevention baseline ScubaGear gives M365.

### When not to use it

The tenant cannot grant the read-only admin role the assessor needs.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `licensed`: requires a commercial licence you must already hold.

```bash
scripts/toolchain/tool-doctor.sh scubagoggles          # what is present, what is missing
scripts/toolchain/tool-fetch.sh scubagoggles           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh scubagoggles`. Read its install section before running anything.

### Configure

The `scubagoggles` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh scubagoggles -- <the command from the upstream README>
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

No tenant configuration changes; assess and report only.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `7dd7cff440483aa5388a067caa093ad6389c724b`. An opt-in fetch verifies that commit.

Licence: `CC0-1.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="maester"></a>

## 53 — Maester

| | |
|---|---|
| Module | `cloud-containers` |
| Transport | `cli` |
| Tier | `licensed` — requires a commercial licence you must already hold |
| Gate | `G1` |
| Upstream | https://github.com/maester365/maester |
| Licence | `MIT` |
| Pinned commit | `377449bf8fe2e1cb26af8ea222ee083960ea7c12` |
| Upstream size | 414187 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Test automation for Microsoft 365 and Entra ID configuration, driven by EIDSCA.

### When to use it

Identity posture (conditional access, PIM, MFA gaps) needs machine-checkable tests.

### When not to use it

The tenant seat or Graph permissions are not available.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `licensed`: requires a commercial licence you must already hold.

```bash
scripts/toolchain/tool-doctor.sh maester          # what is present, what is missing
scripts/toolchain/tool-fetch.sh maester           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh maester`. Read its install section before running anything.

### Configure

The `maester` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh maester -- <the command from the upstream README>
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

No policy changes in the tenant; tests are read-only.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `377449bf8fe2e1cb26af8ea222ee083960ea7c12`. An opt-in fetch verifies that commit.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="guardduty-tester"></a>

## 54 — GuardDuty Tester

| | |
|---|---|
| Module | `cloud-containers` |
| Transport | `cli` |
| Tier | `api` — requires a third-party API key with its own quota and terms |
| Gate | `G2` |
| Upstream | https://github.com/awslabs/amazon-guardduty-tester |
| Licence | `Apache-2.0` |
| Pinned commit | `eafd676dea3afaa5ae1b3d2b5a13ac1c5b1cd9f5` |
| Upstream size | 2011 KB |
| Source | bundled: `vendor/toolchain/packs/guardduty-tester.tar.xz` |

### What it is

Generates benign AWS activity to prove GuardDuty findings actually fire.

### When to use it

Cloud detection needs validation, not just a configuration review.

### When not to use it

The AWS account is production without an approved, isolated test account.

### Gate

`G2` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `api`: requires a third-party API key with its own quota and terms.

```bash
scripts/toolchain/tool-doctor.sh guardduty-tester          # what is present, what is missing
scripts/toolchain/tool-fetch.sh guardduty-tester           # unpack the bundled source, verify it
```

`scripts/toolchain/tool-fetch.sh guardduty-tester` unpacks the bundled source and prints its path. Read the install section of its README there before running anything.

### Configure

The `guardduty-tester` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh guardduty-tester -- <the command from the upstream README>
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

No activity outside the dedicated test account, no real credentials or data used.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Bundled at commit `eafd676dea3afaa5ae1b3d2b5a13ac1c5b1cd9f5`; the archive and the unpacked tree are both checked against `vendor/toolchain/VENDOR-LOCK.json`.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="cloud-enum"></a>

## 55 — cloud_enum

| | |
|---|---|
| Module | `cloud-containers` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/initstring/cloud_enum |
| Licence | `MIT` |
| Pinned commit | `21af4f9b0899bebb8f0b6dd4c0839eec33d2bb19` |
| Upstream size | 228 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Public cloud bucket and asset enumeration across providers.

### When to use it

Externally exposed cloud storage needs enumerating for the client's own names.

### When not to use it

The names belong to another organisation.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh cloud-enum          # what is present, what is missing
scripts/toolchain/tool-fetch.sh cloud-enum           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh cloud-enum`. Read its install section before running anything.

### Configure

The `cloud-enum` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh cloud-enum -- <the command from the upstream README>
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

No downloading of bucket contents; listing evidence only, for client-owned assets.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `21af4f9b0899bebb8f0b6dd4c0839eec33d2bb19`. An opt-in fetch verifies that commit.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="kyverno"></a>

## 56 — Kyverno

| | |
|---|---|
| Module | `cloud-containers` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G2` |
| Upstream | https://github.com/kyverno/kyverno |
| Licence | `Apache-2.0` |
| Pinned commit | `b440ee53abb2c28748aacc0562d4798d0ad1bef2` |
| Upstream size | 221933 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Kubernetes admission control with image-signature and attestation policy.

### When to use it

Image signing needs proving as enforced at admission, not just present.

### When not to use it

The cluster is not the client's, or policy changes are unapproved.

### Gate

`G2` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh kyverno          # what is present, what is missing
scripts/toolchain/tool-fetch.sh kyverno           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh kyverno`. Read its install section before running anything.

### Configure

The `kyverno` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh kyverno -- <the command from the upstream README>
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

No policy applied to production without change approval and a rollback plan.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `b440ee53abb2c28748aacc0562d4798d0ad1bef2`. An opt-in fetch verifies that commit.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="gatekeeper"></a>

## 57 — Gatekeeper

| | |
|---|---|
| Module | `cloud-containers` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G2` |
| Upstream | https://github.com/open-policy-agent/gatekeeper |
| Licence | `Apache-2.0` |
| Pinned commit | `134f98cab3e6adc4bb6fc4fa7bacde51e281cda0` |
| Upstream size | 215827 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

OPA/Rego admission policy controller for Kubernetes.

### When to use it

An estate standardises on Rego and needs admission enforcement validated.

### When not to use it

The cluster cannot take a new controller.

### Gate

`G2` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh gatekeeper          # what is present, what is missing
scripts/toolchain/tool-fetch.sh gatekeeper           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh gatekeeper`. Read its install section before running anything.

### Configure

The `gatekeeper` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh gatekeeper -- <the command from the upstream README>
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

No constraint templates applied without change approval; audit mode first.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `134f98cab3e6adc4bb6fc4fa7bacde51e281cda0`. An opt-in fetch verifies that commit.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.

---

<a id="roadtools"></a>

## 58 — ROADtools

| | |
|---|---|
| Module | `cloud-containers` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/dirkjanm/ROADtools |
| Licence | `MIT` |
| Pinned commit | `4932c3fa3e52a15f8c81d7dfeef9e04b6690452c` |
| Upstream size | 2635 KB |
| Source | not bundled; online fetch is opt-in |

### What it is

Entra ID and Azure AD enumeration and object analysis.

### When to use it

Cloud identity objects and role assignments need review beyond on-prem AD.

### When not to use it

The tenant cannot grant read-only directory permissions.

### Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh roadtools          # what is present, what is missing
scripts/toolchain/tool-fetch.sh roadtools           # where it comes from, or how to supply it
```

Not bundled. Install it on the host, or allow one online fetch with `DOD_OFFLINE=0 scripts/toolchain/tool-fetch.sh roadtools`. Read its install section before running anything.

### Configure

The `roadtools` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh roadtools -- <the command from the upstream README>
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

No token manipulation, no credential abuse, no persistence primitives.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

Pinned at commit `4932c3fa3e52a15f8c81d7dfeef9e04b6690452c`. An opt-in fetch verifies that commit.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.
