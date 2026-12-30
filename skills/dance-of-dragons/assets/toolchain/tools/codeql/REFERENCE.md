# 1021 — Codeql
<a id="codeql"></a>

| | |
|---|---|
| Module | `code-security` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/github/codeql |
| Licence | `MIT` |
| Pinned commit | `6afd16cfdb1dc09ad37c1da20e5490c6b6b08f2b` |
| Upstream size | 553315 KB |
| Vendored | no — source is not shipped in this package |

## What it is

github/codeql — added from the December 2026 GitHub scan (references/review-14-tool-watchlist.md).

## When to use it

Inside an authorised scope, on a target named in the scope file, with the lab rollback proven.

## When not to use it

No signed RoE, no scope file, or outside the agreed impact ceiling.

## Gate

`G1` must be open before this tool runs: the scope check and the ledger are recorded by
`scripts/toolchain/tool-run.sh codeql -- <command>`.
