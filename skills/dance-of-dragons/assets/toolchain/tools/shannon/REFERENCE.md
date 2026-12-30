# 1039 — Shannon
<a id="shannon"></a>

| | |
|---|---|
| Module | `security-testing` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/KeygraphHQ/shannon |
| Licence | `AGPL-3.0` |
| Pinned commit | `3bee258345c4cb22fab4f74dab96a68a84b04847` |
| Upstream size | 96308 KB |
| Vendored | no — source is not shipped in this package |

## What it is

KeygraphHQ/shannon — added from the December 2026 GitHub scan (references/review-14-tool-watchlist.md).

## When to use it

Inside an authorised scope, on a target named in the scope file, with the lab rollback proven.

## When not to use it

No signed RoE, no scope file, or outside the agreed impact ceiling.

## Gate

`G1` must be open before this tool runs: the scope check and the ledger are recorded by
`scripts/toolchain/tool-run.sh shannon -- <command>`.
