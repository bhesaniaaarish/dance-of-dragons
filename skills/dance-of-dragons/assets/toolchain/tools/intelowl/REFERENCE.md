# 17 — IntelOwl

| | |
|---|---|
| Module | `recon-osint` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G2` |
| Upstream | https://github.com/intelowlproject/IntelOwl |
| Licence | `AGPL-3.0` |
| Pinned commit | `bf75e8b2f465f27c590cd0d7fea61d65fb6aab56` |
| Upstream size | 197922 KB |
| Vendored | pin + licence + fetch script |

## What it is

Enrichment pipeline that runs observables through many threat-intelligence analysers.

## When to use it

Hashes, domains or IPs from a finding need intelligence context for the report.

## When not to use it

The observable is client-confidential and submission would be disclosure.

## Gate

`G2` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

## Install

Tier `core`: free and self-installable.

```bash
scripts/tool-doctor.sh intelowl          # what is present, what is missing
scripts/tool-fetch.sh intelowl           # materialise the pinned source, verify the commit
```

Read the upstream install section before running anything: `vendor/intelowl/UPSTREAM.md` (pinned; materialise with `scripts/tool-fetch.sh intelowl`).

## Configure

`assets/tools/intelowl/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

## Run

```bash
scripts/tool-run.sh intelowl -- <the command from the upstream README>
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

No submitting client artefacts to third-party analysers without written consent.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

## Provenance

Not vendored: the upstream is 197922 KB, over the snapshot budget. `scripts/tool-fetch.sh intelowl` clones exactly commit `bf75e8b2f465f27c590cd0d7fea61d65fb6aab56` into `vendor/src/intelowl/` and verifies the SHA before use.

Licence: `AGPL-3.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/NOTICES.md`.
