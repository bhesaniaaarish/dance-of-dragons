# 67 — Ansible Hardening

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
| Vendored | source snapshot |

## What it is

Remediation-grade hardening roles for Linux, SSH, nginx and MySQL.

## When to use it

A host baseline needs to be applied, not only audited.

## When not to use it

Applying a role has no approved change window or rollback plan.

## Gate

`G2` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

## Install

Tier `core`: free and self-installable.

```bash
scripts/tool-doctor.sh ansible-hardening          # what is present, what is missing
scripts/tool-fetch.sh ansible-hardening           # materialise the pinned source, verify the commit
```

Read the upstream install section before running anything: `vendor/ansible-hardening/` (source snapshot vendored at this commit).

## Configure

`assets/tools/ansible-hardening/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

## Run

```bash
scripts/tool-run.sh ansible-hardening -- <the command from the upstream README>
```

`tool-run.sh` refuses to run when the tier requirement is unmet, when the gate is closed, or when
`$SCOPE_TARGETS` names anything the scope file denies. A refused run is logged as `tool.deny`; a
permitted run appends a `phase=start` line before the process starts and a `phase=end` line with the
exit code after it.

## Evidence hooks

- `actions.log` — one line per run: tool, gate, targets, exit status.
- `evidence/toolchain/<slug>.log` — stdout and stderr of the last run.
- A finding that names this tool must cite the `actions.log` line that covers the run.

## Forbidden

No applying roles in production without change approval and a tested rollback.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

## Provenance

Source snapshot vendored at `184fb414d836d176d2dffba6cba3d97864b407d6` under `vendor/ansible-hardening/`, with its own licence file.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/NOTICES.md`.
