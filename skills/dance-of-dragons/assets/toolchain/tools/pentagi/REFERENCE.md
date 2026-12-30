# 1040 — Pentagi
<a id="pentagi"></a>

| | |
|---|---|
| Module | `security-testing` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/vxcontrol/pentagi |
| Licence | `MIT` |
| Pinned commit | `bfe9bf15a5748c71d265cad6c1ef8eab293ce98b` |
| Upstream size | 61314 KB |
| Vendored | no — source is not shipped in this package |

## What it is

vxcontrol/pentagi — added from the December 2026 GitHub scan (references/review-14-tool-watchlist.md).

## When to use it

Inside an authorised scope, on a target named in the scope file, with the lab rollback proven.

## When not to use it

No signed RoE, no scope file, or outside the agreed impact ceiling.

## Gate

`G1` must be open before this tool runs: the scope check and the ledger are recorded by
`scripts/toolchain/tool-run.sh pentagi -- <command>`.
