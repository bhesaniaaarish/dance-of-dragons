# 1037 — Toolhive
<a id="toolhive"></a>

| | |
|---|---|
| Module | `ai-mcp-security` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/stacklok/toolhive |
| Licence | `Apache-2.0` |
| Pinned commit | `05930741fdf45f0928a9562d2753094d8c502da4` |
| Upstream size | 137276 KB |
| Vendored | no — source is not shipped in this package |

## What it is

stacklok/toolhive — added from the December 2026 GitHub scan (references/review-14-tool-watchlist.md).

## When to use it

Inside an authorised scope, on a target named in the scope file, with the lab rollback proven.

## When not to use it

No signed RoE, no scope file, or outside the agreed impact ceiling.

## Gate

`G1` must be open before this tool runs: the scope check and the ledger are recorded by
`scripts/toolchain/tool-run.sh toolhive -- <command>`.
