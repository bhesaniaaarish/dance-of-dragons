# Autonomous engine

The orchestration layer that runs the rest under one ledger.

Every tool below is mandatory for this skill. A missing tool is a hard failure in
`scripts/toolchain/tool-doctor.sh` unless a signed waiver is recorded in `toolchain.yaml`.

| # | Tool | Transport | Tier | Gate | Licence |
|---|---|---|---|---|---|
| 95 | [ARTEX](../assets/toolchain/tools/engine.md#artex) | `cli` | `core` | `G3` | `AGPL-3.0` |

## 95 — ARTEX

AI autonomous penetration testing system: self-hosted, model-agnostic, evidence-backed findings, AGPL-3.0.

- **Use when:** An authorised engagement needs one orchestrator that keeps a ledger and produces evidence.
- **Not when:** The engagement has no signed RoE, no scope file, or no lab rollback proven.
- **Gate:** `G3` · **Tier:** `core` · **Licence:** `AGPL-3.0`
- **Forbidden:** No engagement run without scope.yaml, no unscheduled autonomous action, no exploitation past PoC, no C2, no evasion, no exfiltration, no anti-forensics.
- **Detail:** [../assets/toolchain/tools/engine.md#artex](../assets/toolchain/tools/engine.md#artex)
