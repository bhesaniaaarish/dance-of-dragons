# 04 — Burp AI Agent

| | |
|---|---|
| Module | `security-testing` |
| Transport | `mcp-http` |
| Tier | `licensed` — requires a commercial licence you must already hold |
| Gate | `G1` |
| Upstream | https://github.com/PortSwigger/mcp-server |
| Licence | `GPL-3.0` |
| Pinned commit | `9ad4384b74cc61e48e8af925bdbfaae4b61f0751` |
| Upstream size | 38133 KB |
| Vendored | pin + licence + fetch script |

## What it is

PortSwigger's MCP server for Burp Suite, exposing proxy history, scanner results and repeater to an agent.

## When to use it

Web application work is in scope and a Burp Suite licence is held.

## When not to use it

No Burp licence, or the traffic is out of scope.

## Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

## Install

Tier `licensed`: requires a commercial licence you must already hold.

```bash
scripts/tool-doctor.sh burp          # what is present, what is missing
scripts/tool-fetch.sh burp           # materialise the pinned source, verify the commit
```

Read the upstream install section before running anything: `vendor/burp/UPSTREAM.md` (pinned; materialise with `scripts/tool-fetch.sh burp`).

## Configure

`assets/tools/burp/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

## Run

```bash
scripts/tool-run.sh burp -- <the command from the upstream README>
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

No automated attack against in-scope hosts outside the declared windows.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

## Provenance

Not vendored: the upstream is 38133 KB, over the snapshot budget. `scripts/tool-fetch.sh burp` clones exactly commit `9ad4384b74cc61e48e8af925bdbfaae4b61f0751` into `vendor/src/burp/` and verifies the SHA before use.

Licence: `GPL-3.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/NOTICES.md`.
