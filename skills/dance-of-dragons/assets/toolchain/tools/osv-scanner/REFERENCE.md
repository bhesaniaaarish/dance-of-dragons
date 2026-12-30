# 1030 — Osv Scanner
<a id="osv-scanner"></a>

| | |
|---|---|
| Module | `secrets-sbom` |
| Transport | `cli` |
| Tier | `core` — free and self-installable |
| Gate | `G1` |
| Upstream | https://github.com/google/osv-scanner |
| Licence | `Apache-2.0` |
| Pinned commit | `b59d5a99e5b0ad91bb90e2be071c4b5f66d05da1` |
| Upstream size | 45813 KB |
| Vendored | no — source is not shipped in this package |

## What it is

google/osv-scanner — added from the December 2026 GitHub scan (references/review-14-tool-watchlist.md).

## When to use it

Inside an authorised scope, on a target named in the scope file, with the lab rollback proven.

## When not to use it

No signed RoE, no scope file, or outside the agreed impact ceiling.

## Gate

`G1` must be open before this tool runs: the scope check and the ledger are recorded by
`scripts/toolchain/tool-run.sh osv-scanner -- <command>`.
