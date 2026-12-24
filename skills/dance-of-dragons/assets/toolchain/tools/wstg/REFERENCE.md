# 83 — OWASP WSTG

| | |
|---|---|
| Module | `detection-standards` |
| Transport | `skills` |
| Tier | `skills` — prompt/skill bundle, nothing to install or run |
| Gate | `G1` |
| Upstream | https://github.com/OWASP/wstg |
| Licence | `CC-BY-SA-4.0` |
| Pinned commit | `83264b8cae38be12d25e4fc019200a4f9cc3fc5c` |
| Upstream size | 31133 KB |
| Vendored | pin + licence + fetch script |

## What it is

OWASP Web Security Testing Guide: the reference methodology for web application testing.

## When to use it

A web test needs a defensible, citable methodology per test case.

## When not to use it

A non-web target is being assessed.

## Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

## Install

Tier `skills`: prompt/skill bundle, nothing to install or run.

```bash
scripts/tool-doctor.sh wstg          # what is present, what is missing
scripts/tool-fetch.sh wstg           # materialise the pinned source, verify the commit
```

Read the upstream install section before running anything: `vendor/wstg/UPSTREAM.md` (pinned; materialise with `scripts/tool-fetch.sh wstg`).

## Configure

`assets/tools/wstg/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

## Run

```bash
scripts/tool-run.sh wstg -- <the command from the upstream README>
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

No re-licensing; CC-BY-SA-4.0 attribution stays with the material.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

## Provenance

Not vendored: the upstream is 31133 KB, over the snapshot budget. `scripts/tool-fetch.sh wstg` clones exactly commit `83264b8cae38be12d25e4fc019200a4f9cc3fc5c` into `vendor/src/wstg/` and verifies the SHA before use.

Licence: `CC-BY-SA-4.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/NOTICES.md`.
