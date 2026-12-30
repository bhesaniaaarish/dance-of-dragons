# 1045 — Darkmoon
<a id="darkmoon"></a>

| | |
|---|---|
| Module | `security-testing` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/ASCIT31/Dark-Moon |
| Licence | `AGPL-3.0` |
| Pinned commit | `58368b4a0d3b9a7d0f4ac4aa5d50c99c92ca9d2c` |
| Upstream size | 103500 KB |
| Vendored | no — source is not shipped in this package |

## What it is

ASCIT31/Dark-Moon — added from the December 2026 GitHub scan (references/review-14-tool-watchlist.md).

## When to use it

Inside an authorised scope, on a target named in the scope file, with the lab rollback proven.

## When not to use it

No signed RoE, no scope file, or outside the agreed impact ceiling.

## Gate

`G1` must be open before this tool runs: the scope check and the ledger are recorded by
`scripts/toolchain/tool-run.sh darkmoon -- <command>`.
