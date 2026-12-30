# 1023 — Bandit
<a id="bandit"></a>

| | |
|---|---|
| Module | `code-security` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/PyCQA/bandit |
| Licence | `Apache-2.0` |
| Pinned commit | `ed5626eb6027579df2567aefb35c5f78df13ee45` |
| Upstream size | 6044 KB |
| Vendored | no — source is not shipped in this package |

## What it is

PyCQA/bandit — added from the December 2026 GitHub scan (references/review-14-tool-watchlist.md).

## When to use it

Inside an authorised scope, on a target named in the scope file, with the lab rollback proven.

## When not to use it

No signed RoE, no scope file, or outside the agreed impact ceiling.

## Gate

`G1` must be open before this tool runs: the scope check and the ledger are recorded by
`scripts/toolchain/tool-run.sh bandit -- <command>`.
