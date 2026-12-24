# 26 — Binary Ninja MCP

| | |
|---|---|
| Module | `reverse-engineering` |
| Transport | `mcp-stdio` |
| Tier | `licensed` — requires a commercial licence you must already hold |
| Gate | `G2` |
| Upstream | https://github.com/fosdickio/binary_ninja_mcp |
| Licence | `GPL-3.0` |
| Pinned commit | `8c5134ee46e2bf44f9a4d846bd971c3e39b3e306` |
| Upstream size | 25932 KB |
| Vendored | source snapshot |

## What it is

Binary Ninja plugin exposing analysis, decompilation and cross-references over MCP.

## When to use it

A Binary Ninja licence is held and its IL or analysis is preferred.

## When not to use it

Only a quick strings-level triage is needed.

## Gate

`G2` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

## Install

Tier `licensed`: requires a commercial licence you must already hold.

```bash
scripts/tool-doctor.sh binary-ninja-mcp          # what is present, what is missing
scripts/tool-fetch.sh binary-ninja-mcp           # materialise the pinned source, verify the commit
```

Read the upstream install section before running anything: `vendor/binary-ninja-mcp/` (source snapshot vendored at this commit).

## Configure

`assets/tools/binary-ninja-mcp/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

## Run

```bash
scripts/tool-run.sh binary-ninja-mcp -- <the command from the upstream README>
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

No patching, no anti-analysis bypass, no licence circumvention.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

## Provenance

Source snapshot vendored at `8c5134ee46e2bf44f9a4d846bd971c3e39b3e306` under `vendor/binary-ninja-mcp/`, with its own licence file.

Licence: `GPL-3.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/NOTICES.md`.
