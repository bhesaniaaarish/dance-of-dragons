# Security testing

Frameworks and MCP bridges that drive established testing tools.

Every tool below is mandatory for this skill. A missing tool is a hard failure in
`scripts/toolchain/tool-doctor.sh` unless a signed waiver is recorded in `toolchain.yaml`.

| # | Tool | Transport | Tier | Gate | Licence |
|---|---|---|---|---|---|
| 1 | [HexStrike AI](../assets/toolchain/tools/security-testing.md#hexstrike) | `mcp-stdio` | `core` | `G2` | `MIT` |
| 2 | [Claude-Red](../assets/toolchain/tools/security-testing.md#claude-red) | `skills` | `skills` | `G1` | `MIT` |
| 3 | [Pentest AI Agents](../assets/toolchain/tools/security-testing.md#pentest-agents) | `skills` | `skills` | `G1` | `none` |
| 4 | [Burp AI Agent](../assets/toolchain/tools/security-testing.md#burp) | `mcp-http` | `licensed` | `G1` | `GPL-3.0` |
| 5 | [Kali MCP Server](../assets/toolchain/tools/security-testing.md#kali-mcp) | `mcp-stdio` | `core` | `G2` | `MIT` |
| 6 | [Metasploit MCP](../assets/toolchain/tools/security-testing.md#metasploit-mcp) | `mcp-stdio` | `core` | `G3` | `Apache-2.0` |
| 7 | [Mobile Security Framework (MobSF)](../assets/toolchain/tools/security-testing.md#mobsf) | `cli` | `core` | `G2` | `GPL-3.0` |
| 8 | [PingCastle](../assets/toolchain/tools/security-testing.md#pingcastle) | `cli` | `core` | `G2` | `NOASSERTION` |

## 01 — HexStrike AI

MCP server that exposes a large catalogue of offensive and defensive command-line tools to an agent through one interface.

- **Use when:** A single MCP surface for many CLIs is wanted inside an authorised lab.
- **Not when:** The estate is production, or the engagement has no lab gate passed.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `MIT`
- **Forbidden:** No exploitation past a proof of concept, no payload delivery, no persistence.
- **Detail:** [../assets/toolchain/tools/security-testing.md#hexstrike](../assets/toolchain/tools/security-testing.md#hexstrike)

## 02 — Claude-Red

Curated library of offensive security skills packaged for Claude-style agents.

- **Use when:** Method wording for an authorised test is wanted in skill form.
- **Not when:** You need a runnable harness rather than prose guidance.
- **Gate:** `G1` · **Tier:** `skills` · **Licence:** `MIT`
- **Forbidden:** No copying of exploit code into a client deliverable; guidance only.
- **Detail:** [../assets/toolchain/tools/security-testing.md#claude-red](../assets/toolchain/tools/security-testing.md#claude-red)

## 03 — Pentest AI Agents

Bug-bounty agent framework that structures an authorised test into roles and hand-offs.

- **Use when:** A multi-role test plan is wanted for a program with a published policy.
- **Not when:** There is no written authorisation naming the assets.
- **Gate:** `G1` · **Tier:** `skills` · **Licence:** `none`
- **Forbidden:** No out-of-scope automation, no third-party target discovery.
- **Detail:** [../assets/toolchain/tools/security-testing.md#pentest-agents](../assets/toolchain/tools/security-testing.md#pentest-agents)

## 04 — Burp AI Agent

PortSwigger's MCP server for Burp Suite, exposing proxy history, scanner results and repeater to an agent.

- **Use when:** Web application work is in scope and a Burp Suite licence is held.
- **Not when:** No Burp licence, or the traffic is out of scope.
- **Gate:** `G1` · **Tier:** `licensed` · **Licence:** `GPL-3.0`
- **Forbidden:** No automated attack against in-scope hosts outside the declared windows.
- **Detail:** [../assets/toolchain/tools/security-testing.md#burp](../assets/toolchain/tools/security-testing.md#burp)

## 05 — Kali MCP Server

MCP bridge that runs Kali Linux tooling in a container on the agent's behalf.

- **Use when:** A disposable Kali container is the agreed test surface.
- **Not when:** The container is shared, or scope cannot be enforced inside it.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `MIT`
- **Forbidden:** No host-network mode, no scanning from an undeclared source address.
- **Detail:** [../assets/toolchain/tools/security-testing.md#kali-mcp](../assets/toolchain/tools/security-testing.md#kali-mcp)

## 06 — Metasploit MCP

MCP server for Metasploit, exposing modules, sessions and auxiliary scanners.

- **Use when:** An authorised test needs a scanner module or a single validated proof of concept.
- **Not when:** Exploitation would exceed the agreed impact ceiling.
- **Gate:** `G3` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No exploit chain beyond one validated PoC, no payload delivery, no session persistence, no lateral movement.
- **Detail:** [../assets/toolchain/tools/security-testing.md#metasploit-mcp](../assets/toolchain/tools/security-testing.md#metasploit-mcp)

## 07 — Mobile Security Framework (MobSF)

Static and dynamic security testing for Android and iOS applications.

- **Use when:** A client's own mobile application needs manifest, permission and runtime review.
- **Not when:** The app is not the client's, or dynamic analysis would run on an unapproved device.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `GPL-3.0`
- **Forbidden:** No repackaging, no signing-key extraction, no publishing of a modified app.
- **Detail:** [../assets/toolchain/tools/security-testing.md#mobsf](../assets/toolchain/tools/security-testing.md#mobsf)

## 08 — PingCastle

Active Directory security posture assessment with a risk score and report.

- **Use when:** A directory needs a defensive misconfiguration baseline, not an attack path.
- **Not when:** The domain is not the client's, or enumeration would exceed the agreed accounts.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `NOASSERTION`
- **Forbidden:** No credential harvesting, no kerberoasting, no privilege escalation.
- **Detail:** [../assets/toolchain/tools/security-testing.md#pingcastle](../assets/toolchain/tools/security-testing.md#pingcastle)
