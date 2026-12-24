# 11 — MCP for Security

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
| Vendored | pin + licence + fetch script |

## What it is

AI agent and MCP security assessment toolkit: static analysis of MCP configuration and skill permissions.

## When to use it

An agent or MCP deployment needs a static review of its configuration and tool permissions.

## When not to use it

The deployment cannot be read, or its config is out of the agreed scope.

## Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

## Install

Tier `core`: free and self-installable.

```bash
scripts/tool-doctor.sh mcp-for-security          # what is present, what is missing
scripts/tool-fetch.sh mcp-for-security           # materialise the pinned source, verify the commit
```

Read the upstream install section before running anything: `vendor/mcp-for-security/UPSTREAM.md` (pinned; materialise with `scripts/tool-fetch.sh mcp-for-security`).

## Configure

`assets/tools/mcp-for-security/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

## Run

```bash
scripts/tool-run.sh mcp-for-security -- <the command from the upstream README>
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

No substitute tool may be recorded under this name.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

## Provenance

Not vendored: the upstream is 133 KB, over the snapshot budget. `scripts/tool-fetch.sh mcp-for-security` clones exactly commit `99060b013bfaeb418bc7fa7f65b122396f82d15b` into `vendor/src/mcp-for-security/` and verifies the SHA before use.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/NOTICES.md`.
