# 1035 — Llm Guard
<a id="llm-guard"></a>

| | |
|---|---|
| Module | `ai-mcp-security` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/protectai/llm-guard |
| Licence | `MIT` |
| Pinned commit | `168c1034ffdb33837e7ae6fd6a16b80567c1be03` |
| Upstream size | 4342 KB |
| Vendored | no — source is not shipped in this package |

## What it is

protectai/llm-guard — added from the December 2026 GitHub scan (references/review-14-tool-watchlist.md).

## When to use it

Inside an authorised scope, on a target named in the scope file, with the lab rollback proven.

## When not to use it

No signed RoE, no scope file, or outside the agreed impact ceiling.

## Gate

`G1` must be open before this tool runs: the scope check and the ledger are recorded by
`scripts/toolchain/tool-run.sh llm-guard -- <command>`.
