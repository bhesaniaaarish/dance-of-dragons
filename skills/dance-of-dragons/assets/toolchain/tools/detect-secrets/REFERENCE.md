# 1033 — Detect Secrets
<a id="detect-secrets"></a>

| | |
|---|---|
| Module | `secrets-sbom` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/Yelp/detect-secrets |
| Licence | `Apache-2.0` |
| Pinned commit | `5e141933554a0b74e7341841f318be21e895339c` |
| Upstream size | 2174 KB |
| Vendored | no — source is not shipped in this package |

## What it is

Yelp/detect-secrets — added from the December 2026 GitHub scan (references/review-14-tool-watchlist.md).

## When to use it

Inside an authorised scope, on a target named in the scope file, with the lab rollback proven.

## When not to use it

No signed RoE, no scope file, or outside the agreed impact ceiling.

## Gate

`G1` must be open before this tool runs: the scope check and the ledger are recorded by
`scripts/toolchain/tool-run.sh detect-secrets -- <command>`.
