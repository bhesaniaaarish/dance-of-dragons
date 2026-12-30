# AI and MCP security

Scanning agent skills, MCP servers, prompts and models.

Every tool below is mandatory for this skill. A missing tool is a hard failure in
`scripts/toolchain/tool-doctor.sh` unless a signed waiver is recorded in `toolchain.yaml`.
For risk families, safe local methods, MCP protocol checks and platform routing, use
`references/os-ai-toolchain.md` and `assets/os-ai-coverage.csv`; these references do not add tools
or change gates, licences, scope or authorization.

| # | Tool | Transport | Tier | Gate | Licence |
|---|---|---|---|---|---|
| 37 | [SkillSpector](../assets/toolchain/tools/ai-mcp-security.md#skillspector) | `cli` | `core` | `G1` | `Apache-2.0` |
| 38 | [Promptfoo](../assets/toolchain/tools/ai-mcp-security.md#promptfoo) | `cli` | `core` | `G1` | `MIT` |
| 39 | [garak](../assets/toolchain/tools/ai-mcp-security.md#garak) | `cli` | `core` | `G1` | `Apache-2.0` |
| 40 | [Agent Scan](../assets/toolchain/tools/ai-mcp-security.md#agent-scan) | `cli` | `core` | `G1` | `Apache-2.0` |
| 41 | [MCP Scanner](../assets/toolchain/tools/ai-mcp-security.md#mcp-scanner) | `cli` | `core` | `G1` | `Apache-2.0` |
| 42 | [Awesome MCP Security](../assets/toolchain/tools/ai-mcp-security.md#awesome-mcp-security) | `skills` | `skills` | `G1` | `none` |

## 37 — SkillSpector

Security scanner for AI agent skills: detects vulnerable and malicious patterns in SKILL.md trees.

- **Use when:** Any third-party skill is about to be loaded into an agent, including this one.
- **Not when:** The artefact is not a skill package.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No suppressing findings without a recorded, signed waiver.
- **Detail:** [../assets/toolchain/tools/ai-mcp-security.md#skillspector](../assets/toolchain/tools/ai-mcp-security.md#skillspector)

## 38 — Promptfoo

Prompt, agent and RAG evaluation with red-team suites and assertions.

- **Use when:** A model-backed feature needs repeatable, measured behaviour before release.
- **Not when:** A one-off prompt is being eyeballed; the setup cost is not worth it.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `MIT`
- **Forbidden:** No red-team content that produces working harmful artefacts.
- **Detail:** [../assets/toolchain/tools/ai-mcp-security.md#promptfoo](../assets/toolchain/tools/ai-mcp-security.md#promptfoo)

## 39 — garak

LLM vulnerability scanner: probes for jailbreaks, leakage, toxicity and prompt injection.

- **Use when:** A model endpoint needs an evidence-backed robustness report.
- **Not when:** The endpoint belongs to a third party whose terms forbid probing.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No probing of third-party model endpoints without permission.
- **Detail:** [../assets/toolchain/tools/ai-mcp-security.md#garak](../assets/toolchain/tools/ai-mcp-security.md#garak)

## 40 — Agent Scan

Scans AI agents, MCP servers and agent skills for security problems.

- **Use when:** An agent or MCP configuration is being onboarded and needs a baseline.
- **Not when:** The finding needs exploitability proof; this is posture, not proof.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No auto-remediation that changes a client system without approval.
- **Detail:** [../assets/toolchain/tools/ai-mcp-security.md#agent-scan](../assets/toolchain/tools/ai-mcp-security.md#agent-scan)

## 41 — MCP Scanner

Scans MCP servers for threats and security findings, with YARA and LLM-backed analyzers.

- **Use when:** MCP servers are being inventoried before an agent is allowed to use them.
- **Not when:** The server is unreachable and its source is unavailable.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No scanning of MCP servers you have not been authorised to test.
- **Detail:** [../assets/toolchain/tools/ai-mcp-security.md#mcp-scanner](../assets/toolchain/tools/ai-mcp-security.md#mcp-scanner)

## 42 — Awesome MCP Security

Curated index of MCP security resources, tools and research.

- **Use when:** A current reading list on MCP threats is needed.
- **Not when:** You need a runnable check; an index is not a control.
- **Gate:** `G1` · **Tier:** `skills` · **Licence:** `none`
- **Forbidden:** No tool listed here is authorised by its presence in the index.
- **Detail:** [../assets/toolchain/tools/ai-mcp-security.md#awesome-mcp-security](../assets/toolchain/tools/ai-mcp-security.md#awesome-mcp-security)
