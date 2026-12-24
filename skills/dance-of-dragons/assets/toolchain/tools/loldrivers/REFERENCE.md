# 92 — LOLDrivers

| | |
|---|---|
| Module | `detection-standards` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/magicsword-io/LOLDrivers |
| Licence | `Apache-2.0` |
| Pinned commit | `59c904e1c3f7b6cc4bc600e96950f980a91bd8c5` |
| Upstream size | 250066 KB |
| Vendored | pin + licence + fetch script |

## What it is

Blocklist and intelligence for vulnerable and abused Windows drivers (BYOVD).

## When to use it

EDR hygiene needs a driver blocklist check on Windows estates.

## When not to use it

The estate is not Windows, or the driver list cannot be exported under the agreement.

## Gate

`G1` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

## Install

Tier `core`: free and self-installable.

```bash
scripts/tool-doctor.sh loldrivers          # what is present, what is missing
scripts/tool-fetch.sh loldrivers           # materialise the pinned source, verify the commit
```

Read the upstream install section before running anything: `vendor/loldrivers/UPSTREAM.md` (pinned; materialise with `scripts/tool-fetch.sh loldrivers`).

## Configure

`assets/tools/loldrivers/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

## Run

```bash
scripts/tool-run.sh loldrivers -- <the command from the upstream README>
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

No driver installation, no exploitation of a vulnerable driver.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

## Provenance

Not vendored: the upstream is 250066 KB, over the snapshot budget. `scripts/tool-fetch.sh loldrivers` clones exactly commit `59c904e1c3f7b6cc4bc600e96950f980a91bd8c5` into `vendor/src/loldrivers/` and verifies the SHA before use.

Licence: `Apache-2.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/NOTICES.md`.
