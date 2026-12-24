# 41 — MCP Scanner

| | |
|---|---|
| Module | `ai-mcp-security` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/cisco-ai-defense/mcp-scanner |
| Licence | `Apache-2.0` |
| Pinned commit | `1b1401af43a73a86283b3a9f8b15ce5cc57df301` |
| Upstream size | 8297 KB |
| Vendored | pin + licence + fetch script |

## What it is

Scans MCP servers for threats and security findings, with YARA and LLM-backed analyzers.

## When to use it

MCP servers are being inventoried before an agent is allowed to use them.

## When not to use it

The server is unreachable and its source is unavailable.

## Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

## Install

Tier `core`: free and self-installable.

```bash
scripts/tool-doctor.sh mcp-scanner          # what is present, what is missing
scripts/tool-fetch.sh mcp-scanner           # materialise the pinned source, verify the commit
```

Read the upstream install section before running anything: `vendor/mcp-scanner/UPSTREAM.md` (pinned; materialise with `scripts/tool-fetch.sh mcp-scanner`).

## Configure

`assets/tools/mcp-scanner/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

## Run

```bash
scripts/tool-run.sh mcp-scanner -- <the command from the upstream README>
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

No scanning of MCP servers you have not been authorised to test.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

## Provenance

Not vendored: the upstream is 8297 KB, over the snapshot budget. `scripts/tool-fetch.sh mcp-scanner` clones exactly commit `1b1401af43a73a86283b3a9f8b15ce5cc57df301` into `vendor/src/mcp-scanner/` and verifies the SHA before use.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/NOTICES.md`.
