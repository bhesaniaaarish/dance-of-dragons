# 1042 — Cyberstrike
<a id="cyberstrike"></a>

| | |
|---|---|
| Module | `security-testing` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/CyberStrikeus/CyberStrike |
| Licence | `AGPL-3.0` |
| Pinned commit | `0a33c308d0531d9cb130db7c2ec8ff4a43d339a1` |
| Upstream size | 325361 KB |
| Vendored | no — source is not shipped in this package |

## What it is

CyberStrikeus/CyberStrike — added from the December 2026 GitHub scan (references/review-14-tool-watchlist.md).

## When to use it

Inside an authorised scope, on a target named in the scope file, with the lab rollback proven.

## When not to use it

No signed RoE, no scope file, or outside the agreed impact ceiling.

## Gate

`G1` must be open before this tool runs: the scope check and the ledger are recorded by
`scripts/toolchain/tool-run.sh cyberstrike -- <command>`.
