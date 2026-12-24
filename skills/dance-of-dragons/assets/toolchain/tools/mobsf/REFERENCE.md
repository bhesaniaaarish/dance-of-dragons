# 07 — Mobile Security Framework (MobSF)

| | |
|---|---|
| Module | `security-testing` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G2` |
| Upstream | https://github.com/MobSF/Mobile-Security-Framework-MobSF |
| Licence | `GPL-3.0` |
| Pinned commit | `3ac37e74e5e7a10b55701c56daa120a2d26a7703` |
| Upstream size | 1549170 KB |
| Vendored | pin + licence + fetch script |

## What it is

Static and dynamic security testing for Android and iOS applications.

## When to use it

A client's own mobile application needs manifest, permission and runtime review.

## When not to use it

The app is not the client's, or dynamic analysis would run on an unapproved device.

## Gate

`G2` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

## Install

Tier `core`: free and self-installable.

```bash
scripts/tool-doctor.sh mobsf          # what is present, what is missing
scripts/tool-fetch.sh mobsf           # materialise the pinned source, verify the commit
```

Read the upstream install section before running anything: `vendor/mobsf/UPSTREAM.md` (pinned; materialise with `scripts/tool-fetch.sh mobsf`).

## Configure

`assets/tools/mobsf/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

## Run

```bash
scripts/tool-run.sh mobsf -- <the command from the upstream README>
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

No repackaging, no signing-key extraction, no publishing of a modified app.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

## Provenance

Not vendored: the upstream is 1549170 KB, over the snapshot budget. `scripts/tool-fetch.sh mobsf` clones exactly commit `3ac37e74e5e7a10b55701c56daa120a2d26a7703` into `vendor/src/mobsf/` and verifies the SHA before use.

Licence: `GPL-3.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/NOTICES.md`.
