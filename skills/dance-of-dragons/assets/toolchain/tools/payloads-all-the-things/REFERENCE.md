# 70 — PayloadsAllTheThings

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
| Vendored | pin + licence + fetch script |

## What it is

Index of web, API and cloud payloads and technique notes for test design.

## When to use it

A test needs the canonical payload shape for a class being validated.

## When not to use it

A payload would be fired blindly; every entry needs review before use.

## Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

## Install

Tier `core`: free and self-installable.

```bash
scripts/tool-doctor.sh payloads-all-the-things          # what is present, what is missing
scripts/tool-fetch.sh payloads-all-the-things           # materialise the pinned source, verify the commit
```

Read the upstream install section before running anything: `vendor/payloads-all-the-things/UPSTREAM.md` (pinned; materialise with `scripts/tool-fetch.sh payloads-all-the-things`).

## Configure

`assets/tools/payloads-all-the-things/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

## Run

```bash
scripts/tool-run.sh payloads-all-the-things -- <the command from the upstream README>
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

Index only. Never auto-executed, never a scanner input without per-entry review. No webshell deployment.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

## Provenance

Not vendored: the upstream is 23524 KB, over the snapshot budget. `scripts/tool-fetch.sh payloads-all-the-things` clones exactly commit `22a2a5f0a3016efd5ecf83d77512d5db2d01ce0a` into `vendor/src/payloads-all-the-things/` and verifies the SHA before use.

Licence: `MIT`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/NOTICES.md`.
