# 1027 — Security Code Scan
<a id="security-code-scan"></a>

| | |
|---|---|
| Module | `code-security` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/security-code-scan/security-code-scan |
| Licence | `LGPL-3.0` |
| Pinned commit | `815046d24e49cec43469f4852d19562a916541eb` |
| Upstream size | 6471 KB |
| Vendored | no — source is not shipped in this package |

## What it is

security-code-scan/security-code-scan — added from the December 2026 GitHub scan (references/review-14-tool-watchlist.md).

## When to use it

Inside an authorised scope, on a target named in the scope file, with the lab rollback proven.

## When not to use it

No signed RoE, no scope file, or outside the agreed impact ceiling.

## Gate

`G1` must be open before this tool runs: the scope check and the ledger are recorded by
`scripts/toolchain/tool-run.sh security-code-scan -- <command>`.
