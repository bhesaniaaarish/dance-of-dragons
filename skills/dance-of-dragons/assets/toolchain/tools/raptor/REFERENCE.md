# 1044 — Raptor
<a id="raptor"></a>

| | |
|---|---|
| Module | `security-testing` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/gadievron/raptor |
| Licence | `NOASSERTION` |
| Pinned commit | `e84d92c358184fbd25b276c0f1eb778b478eedbc` |
| Upstream size | 164995 KB |
| Vendored | no — source is not shipped in this package |

## What it is

gadievron/raptor — added from the December 2026 GitHub scan (references/review-14-tool-watchlist.md).

## When to use it

Inside an authorised scope, on a target named in the scope file, with the lab rollback proven.

## When not to use it

No signed RoE, no scope file, or outside the agreed impact ceiling.

## Gate

`G1` must be open before this tool runs: the scope check and the ledger are recorded by
`scripts/toolchain/tool-run.sh raptor -- <command>`.
