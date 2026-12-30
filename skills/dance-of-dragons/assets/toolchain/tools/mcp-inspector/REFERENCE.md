# 1036 — Mcp Inspector
<a id="mcp-inspector"></a>

| | |
|---|---|
| Module | `ai-mcp-security` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/modelcontextprotocol/inspector |
| Licence | `NOASSERTION` |
| Pinned commit | `71cb25b2b4a6dfe168df27c4d85f480a8e5739f4` |
| Upstream size | 44077 KB |
| Vendored | no — source is not shipped in this package |

## What it is

modelcontextprotocol/inspector — added from the December 2026 GitHub scan (references/review-14-tool-watchlist.md).

## When to use it

Inside an authorised scope, on a target named in the scope file, with the lab rollback proven.

## When not to use it

No signed RoE, no scope file, or outside the agreed impact ceiling.

## Gate

`G1` must be open before this tool runs: the scope check and the ledger are recorded by
`scripts/toolchain/tool-run.sh mcp-inspector -- <command>`.
