# 1025 — Spotbugs
<a id="spotbugs"></a>

| | |
|---|---|
| Module | `code-security` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/spotbugs/spotbugs |
| Licence | `LGPL-2.1` |
| Pinned commit | `0105073bca63dd60f3b47ea0671354b2538a012d` |
| Upstream size | 149051 KB |
| Vendored | no — source is not shipped in this package |

## What it is

spotbugs/spotbugs — added from the December 2026 GitHub scan (references/review-14-tool-watchlist.md).

## When to use it

Inside an authorised scope, on a target named in the scope file, with the lab rollback proven.

## When not to use it

No signed RoE, no scope file, or outside the agreed impact ceiling.

## Gate

`G1` must be open before this tool runs: the scope check and the ledger are recorded by
`scripts/toolchain/tool-run.sh spotbugs -- <command>`.
