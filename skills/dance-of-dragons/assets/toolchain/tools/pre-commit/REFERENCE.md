# 1034 — Pre Commit
<a id="pre-commit"></a>

| | |
|---|---|
| Module | `secrets-sbom` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/pre-commit/pre-commit |
| Licence | `MIT` |
| Pinned commit | `24c4ec94c35aacfafc003b76e63c5dedc0458894` |
| Upstream size | 4619 KB |
| Vendored | no — source is not shipped in this package |

## What it is

pre-commit/pre-commit — added from the December 2026 GitHub scan (references/review-14-tool-watchlist.md).

## When to use it

Inside an authorised scope, on a target named in the scope file, with the lab rollback proven.

## When not to use it

No signed RoE, no scope file, or outside the agreed impact ceiling.

## Gate

`G1` must be open before this tool runs: the scope check and the ledger are recorded by
`scripts/toolchain/tool-run.sh pre-commit -- <command>`.
