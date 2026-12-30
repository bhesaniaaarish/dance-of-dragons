# 1043 — Xalgorix
<a id="xalgorix"></a>

| | |
|---|---|
| Module | `security-testing` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/xalgorix/xalgorix |
| Licence | `Apache-2.0` |
| Pinned commit | `cf0f9ebb0f52931428487a434d7d52c304c7c6bc` |
| Upstream size | 55967 KB |
| Vendored | no — source is not shipped in this package |

## What it is

xalgorix/xalgorix — added from the December 2026 GitHub scan (references/review-14-tool-watchlist.md).

## When to use it

Inside an authorised scope, on a target named in the scope file, with the lab rollback proven.

## When not to use it

No signed RoE, no scope file, or outside the agreed impact ceiling.

## Gate

`G1` must be open before this tool runs: the scope check and the ledger are recorded by
`scripts/toolchain/tool-run.sh xalgorix -- <command>`.
