# 1029 — Gosec
<a id="gosec"></a>

| | |
|---|---|
| Module | `code-security` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/securego/gosec |
| Licence | `Apache-2.0` |
| Pinned commit | `c86fdfeb2a5213665d482b0debe0b44d586a8903` |
| Upstream size | 7065 KB |
| Vendored | no — source is not shipped in this package |

## What it is

securego/gosec — added from the December 2026 GitHub scan (references/review-14-tool-watchlist.md).

## When to use it

Inside an authorised scope, on a target named in the scope file, with the lab rollback proven.

## When not to use it

No signed RoE, no scope file, or outside the agreed impact ceiling.

## Gate

`G1` must be open before this tool runs: the scope check and the ledger are recorded by
`scripts/toolchain/tool-run.sh gosec -- <command>`.
