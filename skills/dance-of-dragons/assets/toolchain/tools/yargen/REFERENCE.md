# 91 — yarGen

| | |
|---|---|
| Module | `detection-standards` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/Neo23x0/yarGen |
| Licence | `NOASSERTION` |
| Pinned commit | `34c1464eaf46d02e8807d7ef465cd884279def29` |
| Upstream size | 1185 KB |
| Vendored | source snapshot |

## What it is

Generates YARA rules from goodware and malware corpora, with false-positive reduction.

## When to use it

New detection content is needed for samples found during an assessment.

## When not to use it

The corpus is client-confidential and would leak into a shared rule set.

## Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

## Install

Tier `core`: free and self-installable.

```bash
scripts/tool-doctor.sh yargen          # what is present, what is missing
scripts/tool-fetch.sh yargen           # materialise the pinned source, verify the commit
```

Read the upstream install section before running anything: `vendor/yargen/` (source snapshot vendored at this commit).

## Configure

`assets/tools/yargen/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

## Run

```bash
scripts/tool-run.sh yargen -- <the command from the upstream README>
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

No publishing of rules derived from client samples without written consent.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

## Provenance

Source snapshot vendored at `34c1464eaf46d02e8807d7ef465cd884279def29` under `vendor/yargen/`, with its own licence file.

Licence: `NOASSERTION`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/NOTICES.md`.
