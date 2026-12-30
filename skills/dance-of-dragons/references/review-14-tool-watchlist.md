# Review — cyber tool watchlist (GitHub scan)

Tools found by scanning public GitHub lists in December 2026 (awesome-security-tools,
cybersec-oss-showcase, oss-tools, awesome-security-pipeline, the AI-pentest comparison) and
what each contributes to this skill. "In toolchain" means the 237-tool matrix already carries
it; the rest is a watchlist — add to `assets/toolchain/pins.json` (licence + pinned commit)
before use, then it goes through `tool-run.sh` like every other tool.

## Static analysis (SAST)

| Tool | What it does | Concept to borrow | In toolchain |
|---|---|---|---|
| Semgrep CE | multi-language pattern rules, easy custom checks | our rule families mirror its `rules:` shape | `semgrep-mcp` |
| CodeQL | semantic queries, query-as-code | the AST engine + call graph idea | no — licence restricts non-OSS use |
| Bearer | data-flow SAST for JS/Ruby/PHP/Java/Go/Python | taint tracker (`flow_t.py`) | no |
| Bandit | Python security patterns | our python rule table | no |
| Brakeman | Rails-focused static scanner | per-framework rule set | no |
| Find Security Bugs / SpotBugs | Java/Android bytecode analysis | Java rule set | no |
| PMD, Security Code Scan, Infer#, Insider | multi-lang / C# / Swift SAST | language coverage list | no |
| CodeChecker, cppcheck, Clang SA | C/C++ analysers | the C value tracker (`flow_c.py`) | cppcheck is a dracarys analyser |

## SCA, SBOM and supply chain

| Tool | What it does | Concept | In toolchain |
|---|---|---|---|
| Trivy | images, filesystems, repos, IaC, secrets, licences | dependency + IaC sweep | `trivy` |
| Grype + Syft | SBOM then match | SBOM-first dependency analysis | `grype`, `syft` |
| OSV-Scanner | lockfiles/SBOM against OSV, call-graph reachability | `deps.py` + `cwe-sync.py` | no |
| Dependency-Track, OWASP Dependency-Check | continuous SCA platform | dependency inventory | no |
| cdxgen, cyclonedx-cli, sbom-tool | CycloneDX SBOM generators | SBOM format | no |
| safe-chain, snyk-cli, vet | block malicious packages at install time | the unpinned-dependency rule | no |

## Secrets

| Tool | What it does | Concept | In toolchain |
|---|---|---|---|
| Gitleaks | secrets in git history and files | `gitleaks` analyser in dracarys | `gitleaks` |
| TruffleHog | secret scanner with live verification | verify the credential is live | `trufflehog` |
| detect-secrets, pre-commit | baseline secret gate | pre-commit gate idea | no |

## AI / MCP security

| Tool | What it does | Concept | In toolchain |
|---|---|---|---|
| Garak | probes LLMs for prompt injection, jailbreaks | the AI weakness family | `garak` |
| Agent Scan (Snyk) | discovers MCP servers, agents and skills; flags tool poisoning, prompt injection, toxic flows | MCP rules + taxonomy §27 | `agent-scan` |
| Cisco MCP Scanner | YARA + LLM judge over MCP tool definitions | MCP tool-description rule | `mcp-scanner` |
| Promptfoo | prompt/LLM evaluation and red-team suites | eval harness | `promptfoo` |
| LLM Guard | sanitise and check prompts and responses locally | input/output guardrail | no |
| MCP Inspector | official interactive MCP server tester | MCP protocol method checks | no — older versions had a CSRF→RCE CVE, keep localhost-only |
| ToolHive | runs each MCP server in an isolated container with per-request policy | isolation per MCP server | no |
| MCP Security Project (CSA) | MCP guidance, audit tools, vulnerability data | MCP taxonomy §27 | no |

## Autonomous pentest agents (see review-13)

ARTEX (this skill's own toolchain entry), HexStrike AI (`hexstrike`), Strix, Shannon, PentAGI,
PentestGPT, CAI (archived), CyberStrike, Pentest-Swarm-AI, Xalgorix, RAPTOR, DarkMoon,
PentestAgent, ScopeWeaver, AIRecon. All behind the same gate: scope file, licence, pinned
commit, budget. A tool is not an authorisation.

## How to add one

1. `assets/toolchain/pins.json` — add `upstream`, `license`, `sha`, `size_kb`, `vendored`.
2. `assets/toolchain/tools/<slug>/REFERENCE.md` + `mcp.json` — the same shape as the other 237.
3. `assets/toolchain/capability-matrix.csv` — a row, and update the expected count in
   `scripts/toolchain/matrix.py` (`EXPECTED`) in the same change.
4. Run `bash scripts/toolchain/selftest.sh` — it checks the matrix, pins and the counts.
5. A tool that is only a concept (CodeQL, Bearer, LLM Guard) is not added as a tool: the
   concept goes into a rule or a reference, and the watchlist says why.
