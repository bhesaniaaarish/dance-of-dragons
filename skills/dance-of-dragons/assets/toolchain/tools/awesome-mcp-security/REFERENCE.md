# 42 — Awesome MCP Security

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
| Vendored | source snapshot |

## What it is

Curated index of MCP security resources, tools and research.

## When to use it

A current reading list on MCP threats is needed.

## When not to use it

You need a runnable check; an index is not a control.

## Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

## Install

Tier `skills`: prompt/skill bundle, nothing to install or run.

```bash
scripts/tool-doctor.sh awesome-mcp-security          # what is present, what is missing
scripts/tool-fetch.sh awesome-mcp-security           # materialise the pinned source, verify the commit
```

Read the upstream install section before running anything: `vendor/awesome-mcp-security/` (source snapshot vendored at this commit).

## Configure

`assets/tools/awesome-mcp-security/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

## Run

```bash
scripts/tool-run.sh awesome-mcp-security -- <the command from the upstream README>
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

No tool listed here is authorised by its presence in the index.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

## Provenance

Source snapshot vendored at `15990982fe39aa37d9c4e5181998fd91d32010f2` under `vendor/awesome-mcp-security/`, with its own licence file.

Licence: `none`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/NOTICES.md`.
