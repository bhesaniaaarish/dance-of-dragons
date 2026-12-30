# Toolchain module: engine

1 tools. One section per tool; jump with the anchor `#<slug>`,
or search this file for `<a id="SLUG">`. Machine-readable config for every tool
is in `assets/toolchain/mcp.json`.

| # | Tool | Section |
|---|---|---|
| 95 | ARTEX | [artex](#artex) |

---

<a id="artex"></a>

## 95 — ARTEX

| | |
|---|---|
| Module | `engine` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G3` |
| Upstream | none; you supply your own copy |
| Licence | `AGPL-3.0` |
| Pinned commit | `n/a` |
| Source | not bundled; local copy only |

### What it is

AI autonomous penetration testing system: self-hosted, model-agnostic, evidence-backed findings, AGPL-3.0.

### When to use it

An authorised engagement needs one orchestrator that keeps a ledger and produces evidence.

### When not to use it

The engagement has no signed RoE, no scope file, or no lab rollback proven.

### Gate

`G3` must be open before this tool runs, recorded in `evidence/actions.log`:

- **G1** — a validated scope file exists (`scope.py validate` passes) and the target is inside it.
- **G2** — G1 plus a proven rollback (`lab.sh snapshot` then `lab.sh restore`, container id changed).
- **G3** — G2 plus telemetry and an evidence directory that already contains a checkpoint.

Nothing here overrides the engagement's rules of engagement. Where this page and the RoE differ, the RoE wins and the difference is recorded as a finding against this skill.

### Install

Tier `core`: free and self-installable.

```bash
scripts/toolchain/tool-doctor.sh artex          # what is present, what is missing
scripts/toolchain/tool-fetch.sh artex           # where it comes from, or how to supply it
```

Put your own copy on `PATH`, or set `DOD_ARTEX_BIN`. This skill never downloads it.

### Configure

The `artex` entry in `assets/toolchain/mcp.json` is the client template for this tool. Copy it into the
agent's MCP configuration, then fill `command` and `args` from the upstream README. The template
carries `_gate` and `_forbidden` fields on purpose: a configuration that has lost them has been
edited outside this skill.

### Run

```bash
scripts/toolchain/tool-run.sh artex -- <the command from the upstream README>
```

`tool-run.sh` refuses to run when the tier requirement is unmet, when the gate is closed, or when
`$SCOPE_TARGETS` names anything the scope file denies. A refused run is logged as `tool.deny`; a
permitted run appends a `phase=start` line before the process starts and a `phase=end` line with the
exit code after it.

### Evidence hooks

- `actions.log` — one line per run: tool, gate, targets, exit status.
- `evidence/toolchain/<slug>.log` — stdout and stderr of the last run.
- A finding that names this tool must cite the `actions.log` line that covers the run.

### Forbidden

No engagement run without scope.yaml, no unscheduled autonomous action, no exploitation past PoC, no C2, no evasion, no exfiltration, no anti-forensics.

Also forbidden everywhere in this skill, without exception: exploit development or weaponisation,
command-and-control infrastructure, evasion or defence bypass, persistence, exfiltration, and
anti-forensics. A tool's presence in this package is not an authorisation to use it that way.

### Provenance

The version is whatever copy you supply; record it in the engagement notes.

Licence: `AGPL-3.0`. This repository's MIT licence covers its own code only,
not the vendored trees — see `vendor/toolchain/NOTICES.md`.
