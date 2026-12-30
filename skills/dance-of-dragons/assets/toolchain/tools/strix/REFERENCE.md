# 1038 — Strix
<a id="strix"></a>

| | |
|---|---|
| Module | `security-testing` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/usestrix/strix |
| Licence | `Apache-2.0` |
| Pinned commit | `0477eb6ddb73f99919953f5784063da18a910fef` |
| Upstream size | 20272 KB |
| Vendored | no — source is not shipped in this package |

## What it is

usestrix/strix — added from the December 2026 GitHub scan (references/review-14-tool-watchlist.md).

## When to use it

Inside an authorised scope, on a target named in the scope file, with the lab rollback proven.

## When not to use it

No signed RoE, no scope file, or outside the agreed impact ceiling.

## Gate

`G1` must be open before this tool runs: the scope check and the ledger are recorded by
`scripts/toolchain/tool-run.sh strix -- <command>`.
