# Code security

Source review, static analysis and skill/prompt review.

Every tool below is mandatory for this skill. A missing tool is a hard failure in
`scripts/tool-doctor.sh` unless a signed waiver is recorded in `toolchain.yaml`.

| # | Tool | Transport | Tier | Gate | Licence |
|---|---|---|---|---|---|
| 30 | [Cybersecurity Skills](../assets/toolchain/tools/cybersec-skills/REFERENCE.md) | `skills` | `skills` | `G1` | `Apache-2.0` |
| 31 | [Trail of Bits Skills](../assets/toolchain/tools/trailofbits-skills/REFERENCE.md) | `skills` | `skills` | `G1` | `CC-BY-SA-4.0` |
| 32 | [Security Review](../assets/toolchain/tools/security-review/REFERENCE.md) | `cli` | `core` | `G1` | `MIT` |
| 33 | [Pentest Agents](../assets/toolchain/tools/pentest-agents-claude/REFERENCE.md) | `skills` | `skills` | `G1` | `MIT` |
| 34 | [Bug Bounty Prompts](../assets/toolchain/tools/bugbounty-prompts/REFERENCE.md) | `skills` | `skills` | `G1` | `MIT` |
| 35 | [Semgrep MCP](../assets/toolchain/tools/semgrep-mcp/REFERENCE.md) | `mcp-stdio` | `core` | `G1` | `MIT` |
| 36 | [zizmor](../assets/toolchain/tools/zizmor/REFERENCE.md) | `cli` | `core` | `G1` | `MIT` |

## 30 — Cybersecurity Skills

Large structured skill library of cybersecurity tasks mapped to frameworks.

- **Use when:** A task needs a documented, repeatable procedure in skill form.
- **Not when:** A machine-checkable control is needed; this is guidance.
- **Gate:** `G1` · **Tier:** `skills` · **Licence:** `Apache-2.0`
- **Forbidden:** No use as a substitute for the engagement's own rules of engagement.
- **Detail:** [../assets/toolchain/tools/cybersec-skills/REFERENCE.md](../assets/toolchain/tools/cybersec-skills/REFERENCE.md)

## 31 — Trail of Bits Skills

Trail of Bits' published skills for security research, vulnerability discovery and code review.

- **Use when:** Review or variant-analysis method is wanted from a named, reputable source.
- **Not when:** The licence terms (CC-BY-SA-4.0) are incompatible with how you redistribute.
- **Gate:** `G1` · **Tier:** `skills` · **Licence:** `CC-BY-SA-4.0`
- **Forbidden:** No relicensing of CC-BY-SA material; attribution stays with the files.
- **Detail:** [../assets/toolchain/tools/trailofbits-skills/REFERENCE.md](../assets/toolchain/tools/trailofbits-skills/REFERENCE.md)

## 32 — Security Review

AI-assisted pull-request security review, run as a GitHub Action or CLI.

- **Use when:** A repository diff needs a first-pass security read before human review.
- **Not when:** The code is not the client's, or a model must not see it.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `MIT`
- **Forbidden:** No sending client source to a model provider without written approval.
- **Detail:** [../assets/toolchain/tools/security-review/REFERENCE.md](../assets/toolchain/tools/security-review/REFERENCE.md)

## 33 — Pentest Agents

Reusable Claude Code extension kit for authorised offensive testing.

- **Use when:** A lightweight role kit is wanted for an engagement already under RoE.
- **Not when:** You need an engine with its own ledger; use the engine module.
- **Gate:** `G1` · **Tier:** `skills` · **Licence:** `MIT`
- **Forbidden:** No autonomous action outside the scope file.
- **Detail:** [../assets/toolchain/tools/pentest-agents-claude/REFERENCE.md](../assets/toolchain/tools/pentest-agents-claude/REFERENCE.md)

## 34 — Bug Bounty Prompts

Prompt and skill bundle for bug-hunting and external red-team work.

- **Use when:** A published bounty policy governs the target and its scope is explicit.
- **Not when:** There is no program policy; a bounty policy is not an RoE for private estates.
- **Gate:** `G1` · **Tier:** `skills` · **Licence:** `MIT`
- **Forbidden:** No testing of hosts outside the program's published scope.
- **Detail:** [../assets/toolchain/tools/bugbounty-prompts/REFERENCE.md](../assets/toolchain/tools/bugbounty-prompts/REFERENCE.md)

## 35 — Semgrep MCP

Runs Semgrep static analysis over source and returns findings over MCP.

- **Use when:** Deterministic pattern-level review of code you can read is needed.
- **Not when:** The target is a binary or a running service only.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `MIT`
- **Forbidden:** No scanning of code outside the agreed repository list.
- **Detail:** [../assets/toolchain/tools/semgrep-mcp/REFERENCE.md](../assets/toolchain/tools/semgrep-mcp/REFERENCE.md)

## 36 — zizmor

Static security analysis for GitHub Actions workflows.

- **Use when:** CI workflows need review for injection and secret exposure.
- **Not when:** The workflows are not in the agreed repository list.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `MIT`
- **Forbidden:** No workflow modification; findings only.
- **Detail:** [../assets/toolchain/tools/zizmor/REFERENCE.md](../assets/toolchain/tools/zizmor/REFERENCE.md)
