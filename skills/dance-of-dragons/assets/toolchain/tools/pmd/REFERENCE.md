# 1026 — Pmd
<a id="pmd"></a>

| | |
|---|---|
| Module | `code-security` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/pmd/pmd |
| Licence | `NOASSERTION` |
| Pinned commit | `335e1ba71a30506a5db30d8464aca3be643bf34c` |
| Upstream size | 636815 KB |
| Vendored | no — source is not shipped in this package |

## What it is

pmd/pmd — added from the December 2026 GitHub scan (references/review-14-tool-watchlist.md).

## When to use it

Inside an authorised scope, on a target named in the scope file, with the lab rollback proven.

## When not to use it

No signed RoE, no scope file, or outside the agreed impact ceiling.

## Gate

`G1` must be open before this tool runs: the scope check and the ledger are recorded by
`scripts/toolchain/tool-run.sh pmd -- <command>`.
