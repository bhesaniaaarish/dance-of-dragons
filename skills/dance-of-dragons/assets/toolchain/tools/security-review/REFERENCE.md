# 32 — Security Review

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
| Vendored | source snapshot |

## What it is

AI-assisted pull-request security review, run as a GitHub Action or CLI.

## When to use it

A repository diff needs a first-pass security read before human review.

## When not to use it

The code is not the client's, or a model must not see it.

## Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

## Install

Tier `core`: free and self-installable.

```bash
scripts/tool-doctor.sh security-review          # what is present, what is missing
scripts/tool-fetch.sh security-review           # materialise the pinned source, verify the commit
```

Read the upstream install section before running anything: `vendor/security-review/` (source snapshot vendored at this commit).

## Configure

`assets/tools/security-review/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

## Run

```bash
scripts/tool-run.sh security-review -- <the command from the upstream README>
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

No sending client source to a model provider without written approval.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

## Provenance

Source snapshot vendored at `0c6a49f1fa56a1d472575da86a94dbc1edb78eda` under `vendor/security-review/`, with its own licence file.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/NOTICES.md`.
