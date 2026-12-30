# 1032 — Cyclonedx Cli
<a id="cyclonedx-cli"></a>

| | |
|---|---|
| Module | `secrets-sbom` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/CycloneDX/cyclonedx-cli |
| Licence | `Apache-2.0` |
| Pinned commit | `b3cfa4b0edc356dad07e0b6e7ab6da0a94af0246` |
| Upstream size | 834 KB |
| Vendored | no — source is not shipped in this package |

## What it is

CycloneDX/cyclonedx-cli — added from the December 2026 GitHub scan (references/review-14-tool-watchlist.md).

## When to use it

Inside an authorised scope, on a target named in the scope file, with the lab rollback proven.

## When not to use it

No signed RoE, no scope file, or outside the agreed impact ceiling.

## Gate

`G1` must be open before this tool runs: the scope check and the ledger are recorded by
`scripts/toolchain/tool-run.sh cyclonedx-cli -- <command>`.
