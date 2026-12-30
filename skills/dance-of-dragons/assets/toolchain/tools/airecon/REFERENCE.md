# 1048 — Airecon
<a id="airecon"></a>

| | |
|---|---|
| Module | `security-testing` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/pikpikcu/airecon |
| Licence | `MIT` |
| Pinned commit | `e5bb22b5089f21c73472461795abfe6b1f3f9b8f` |
| Upstream size | 10305 KB |
| Vendored | no — source is not shipped in this package |

## What it is

pikpikcu/airecon — added from the December 2026 GitHub scan (references/review-14-tool-watchlist.md).

## When to use it

Inside an authorised scope, on a target named in the scope file, with the lab rollback proven.

## When not to use it

No signed RoE, no scope file, or outside the agreed impact ceiling.

## Gate

`G1` must be open before this tool runs: the scope check and the ledger are recorded by
`scripts/toolchain/tool-run.sh airecon -- <command>`.
