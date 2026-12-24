# 30 — Cybersecurity Skills

| | |
|---|---|
| Module | `code-security` |
| Transport | `skills` |
| Tier | `skills` — prompt/skill bundle, nothing to install or run |
| Gate | `G1` |
| Upstream | https://github.com/mukul975/Anthropic-Cybersecurity-Skills |
| Licence | `Apache-2.0` |
| Pinned commit | `87435c9b130524649ac81fbc06a886d074600ba5` |
| Upstream size | 9136 KB |
| Vendored | pin + licence + fetch script |

## What it is

Large structured skill library of cybersecurity tasks mapped to frameworks.

## When to use it

A task needs a documented, repeatable procedure in skill form.

## When not to use it

A machine-checkable control is needed; this is guidance.

## Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

## Install

Tier `skills`: prompt/skill bundle, nothing to install or run.

```bash
scripts/tool-doctor.sh cybersec-skills          # what is present, what is missing
scripts/tool-fetch.sh cybersec-skills           # materialise the pinned source, verify the commit
```

Read the upstream install section before running anything: `vendor/cybersec-skills/UPSTREAM.md` (pinned; materialise with `scripts/tool-fetch.sh cybersec-skills`).

## Configure

`assets/tools/cybersec-skills/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

## Run

```bash
scripts/tool-run.sh cybersec-skills -- <the command from the upstream README>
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

No use as a substitute for the engagement's own rules of engagement.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

## Provenance

Not vendored: the upstream is 9136 KB, over the snapshot budget. `scripts/tool-fetch.sh cybersec-skills` clones exactly commit `87435c9b130524649ac81fbc06a886d074600ba5` into `vendor/src/cybersec-skills/` and verifies the SHA before use.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/NOTICES.md`.
