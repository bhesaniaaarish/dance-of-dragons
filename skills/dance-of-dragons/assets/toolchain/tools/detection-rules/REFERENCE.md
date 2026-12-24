# 87 — Elastic Detection Rules

| | |
|---|---|
| Module | `detection-standards` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/elastic/detection-rules |
| Licence | `NOASSERTION` |
| Pinned commit | `b7ce16ae68274ec093effcc7b041e7c8d92090f5` |
| Upstream size | 648891 KB |
| Vendored | pin + licence + fetch script |

## What it is

Elastic's production detection rule set: EQL, KQL and threshold rules mapped to ATT&CK.

## When to use it

Detection coverage needs mature, maintained rules as a baseline for gap analysis.

## When not to use it

The client's SIEM is not Elastic-compatible; convert or review rather than deploy.

## Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

## Install

Tier `core`: free and self-installable.

```bash
scripts/tool-doctor.sh detection-rules          # what is present, what is missing
scripts/tool-fetch.sh detection-rules           # materialise the pinned source, verify the commit
```

Read the upstream install section before running anything: `vendor/detection-rules/UPSTREAM.md` (pinned; materialise with `scripts/tool-fetch.sh detection-rules`).

## Configure

`assets/tools/detection-rules/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

## Run

```bash
scripts/tool-run.sh detection-rules -- <the command from the upstream README>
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

No deploying rules to a client SIEM without change approval.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

## Provenance

Not vendored: the upstream is 648891 KB, over the snapshot budget. `scripts/tool-fetch.sh detection-rules` clones exactly commit `b7ce16ae68274ec093effcc7b041e7c8d92090f5` into `vendor/src/detection-rules/` and verifies the SHA before use.

Licence: `NOASSERTION`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/NOTICES.md`.
