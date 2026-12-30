# 1031 — Cdxgen
<a id="cdxgen"></a>

| | |
|---|---|
| Module | `secrets-sbom` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/CycloneDX/cdxgen |
| Licence | `Apache-2.0` |
| Pinned commit | `24423a4e4075d9e34bc5b7d8214469f35be99898` |
| Upstream size | 124166 KB |
| Vendored | no — source is not shipped in this package |

## What it is

CycloneDX/cdxgen — added from the December 2026 GitHub scan (references/review-14-tool-watchlist.md).

## When to use it

Inside an authorised scope, on a target named in the scope file, with the lab rollback proven.

## When not to use it

No signed RoE, no scope file, or outside the agreed impact ceiling.

## Gate

`G1` must be open before this tool runs: the scope check and the ledger are recorded by
`scripts/toolchain/tool-run.sh cdxgen -- <command>`.
