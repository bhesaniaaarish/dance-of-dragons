# Recon and OSINT

Passive and semi-passive sources for assets, identities and vulnerability intelligence.

Every tool below is mandatory for this skill. A missing tool is a hard failure in
`scripts/toolchain/tool-doctor.sh` unless a signed waiver is recorded in `toolchain.yaml`.

| # | Tool | Transport | Tier | Gate | Licence |
|---|---|---|---|---|---|
| 9 | [Claude-OSINT](../assets/toolchain/tools/recon-osint.md#claude-osint) | `skills` | `skills` | `G1` | `MIT` |
| 10 | [CVE MCP Server](../assets/toolchain/tools/recon-osint.md#cve-mcp) | `mcp-stdio` | `core` | `G1` | `Apache-2.0` |
| 11 | [MCP for Security](../assets/toolchain/tools/recon-osint.md#mcp-for-security) | `mcp-stdio` | `core` | `G1` | `MIT` |
| 12 | [BloodHound MCP](../assets/toolchain/tools/recon-osint.md#bloodhound-mcp) | `mcp-stdio` | `core` | `G2` | `none` |
| 13 | [Shodan MCP](../assets/toolchain/tools/recon-osint.md#shodan-mcp) | `mcp-stdio` | `api` | `G2` | `MIT` |
| 14 | [VirusTotal MCP](../assets/toolchain/tools/recon-osint.md#virustotal-mcp) | `mcp-stdio` | `api` | `G2` | `Apache-2.0` |
| 17 | [IntelOwl](../assets/toolchain/tools/recon-osint.md#intelowl) | `cli` | `core` | `G2` | `AGPL-3.0` |
| 20 | [Can I Take Over XYZ](../assets/toolchain/tools/recon-osint.md#can-i-take-over-xyz) | `skills` | `skills` | `G1` | `CC-BY-4.0` |
| 21 | [ICS Security Tools](../assets/toolchain/tools/recon-osint.md#ics-security-tools) | `skills` | `skills` | `G1` | `CC-BY-4.0` |

## 09 — Claude-OSINT

OSINT skill bundle with recon capability notes, secret-detection regexes and search dorks.

- **Use when:** Passive footprinting of the client's own names, domains and leaked secrets is in scope.
- **Not when:** Collection would touch personal data outside the agreed lawful basis.
- **Gate:** `G1` · **Tier:** `skills` · **Licence:** `MIT`
- **Forbidden:** No collection against individuals, no credential use, no doxxing.
- **Detail:** [../assets/toolchain/tools/recon-osint.md#claude-osint](../assets/toolchain/tools/recon-osint.md#claude-osint)

## 10 — CVE MCP Server

Vulnerability intelligence MCP server across NVD, CISA KEV, EPSS and vendor advisories.

- **Use when:** A finding needs a CVE, KEV status or exploit-likelihood score.
- **Not when:** The question is about a private, unpublished defect.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No claim of exploitability without a validated finding in the evidence bundle.
- **Detail:** [../assets/toolchain/tools/recon-osint.md#cve-mcp](../assets/toolchain/tools/recon-osint.md#cve-mcp)

## 11 — MCP for Security

AI agent and MCP security assessment toolkit: static analysis of MCP configuration and skill permissions.

- **Use when:** An agent or MCP deployment needs a static review of its configuration and tool permissions.
- **Not when:** The deployment cannot be read, or its config is out of the agreed scope.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `MIT`
- **Forbidden:** No substitute tool may be recorded under this name.
- **Detail:** [../assets/toolchain/tools/recon-osint.md#mcp-for-security](../assets/toolchain/tools/recon-osint.md#mcp-for-security)

## 12 — BloodHound MCP

Queries BloodHound path and relationship data through an agent.

- **Use when:** Directory relationship analysis is in scope and data is already collected.
- **Not when:** Collection itself is out of scope; this reads, it does not collect.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `none`
- **Forbidden:** No new credential harvesting, no privilege escalation, no kerberoasting.
- **Detail:** [../assets/toolchain/tools/recon-osint.md#bloodhound-mcp](../assets/toolchain/tools/recon-osint.md#bloodhound-mcp)

## 13 — Shodan MCP

Shodan lookups for host, network, CVE and InternetDB data.

- **Use when:** Externally visible assets of the client are being enumerated passively.
- **Not when:** The query would touch third-party infrastructure sharing the range.
- **Gate:** `G2` · **Tier:** `api` · **Licence:** `MIT`
- **Forbidden:** No active scanning of results; Shodan data is a lead, not a scope grant.
- **Detail:** [../assets/toolchain/tools/recon-osint.md#shodan-mcp](../assets/toolchain/tools/recon-osint.md#shodan-mcp)

## 14 — VirusTotal MCP

VirusTotal reputation and analysis for files, URLs, domains and IPs.

- **Use when:** A sample or indicator needs reputation context before triage.
- **Not when:** The file is client-confidential: submission is disclosure.
- **Gate:** `G2` · **Tier:** `api` · **Licence:** `Apache-2.0`
- **Forbidden:** No uploading client binaries to a public service without written consent.
- **Detail:** [../assets/toolchain/tools/recon-osint.md#virustotal-mcp](../assets/toolchain/tools/recon-osint.md#virustotal-mcp)

## 17 — IntelOwl

Enrichment pipeline that runs observables through many threat-intelligence analysers.

- **Use when:** Hashes, domains or IPs from a finding need intelligence context for the report.
- **Not when:** The observable is client-confidential and submission would be disclosure.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `AGPL-3.0`
- **Forbidden:** No submitting client artefacts to third-party analysers without written consent.
- **Detail:** [../assets/toolchain/tools/recon-osint.md#intelowl](../assets/toolchain/tools/recon-osint.md#intelowl)

## 20 — Can I Take Over XYZ

Provider fingerprint index for subdomain takeover verdicts.

- **Use when:** A takeover verdict needs the current provider fingerprint reference.
- **Not when:** A verdict is being issued from memory rather than the index.
- **Gate:** `G1` · **Tier:** `skills` · **Licence:** `CC-BY-4.0`
- **Forbidden:** Index only. No claiming, no registration of any dangling resource.
- **Detail:** [../assets/toolchain/tools/recon-osint.md#can-i-take-over-xyz](../assets/toolchain/tools/recon-osint.md#can-i-take-over-xyz)

## 21 — ICS Security Tools

Curated index of OT and ICS assessment tooling and references.

- **Use when:** An OT or ICS environment needs vetted entry points before tooling is chosen.
- **Not when:** The environment is safety-critical and no OT engineer is present.
- **Gate:** `G1` · **Tier:** `skills` · **Licence:** `CC-BY-4.0`
- **Forbidden:** Index only. No active scanning of OT networks without the plant engineer's approval.
- **Detail:** [../assets/toolchain/tools/recon-osint.md#ics-security-tools](../assets/toolchain/tools/recon-osint.md#ics-security-tools)
