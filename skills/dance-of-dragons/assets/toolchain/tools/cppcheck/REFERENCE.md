# 1028 — Cppcheck
<a id="cppcheck"></a>

| | |
|---|---|
| Module | `code-security` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/danmar/cppcheck |
| Licence | `GPL-3.0` |
| Pinned commit | `b6c3165e4763feaedd3df09a9b45c764d341dba6` |
| Upstream size | 190862 KB |
| Vendored | no — source is not shipped in this package |

## What it is

danmar/cppcheck — added from the December 2026 GitHub scan (references/review-14-tool-watchlist.md).

## When to use it

Inside an authorised scope, on a target named in the scope file, with the lab rollback proven.

## When not to use it

No signed RoE, no scope file, or outside the agreed impact ceiling.

## Gate

`G1` must be open before this tool runs: the scope check and the ledger are recorded by
`scripts/toolchain/tool-run.sh cppcheck -- <command>`.
