# Asset selector — "what am I even looking at?"

Use this when the target is ambiguous. Pick the closest row, open the reference,
and add a note to `inventory/hosts.jsonl` recording the classification.

Every `defense-NN-*.md` file named here is in this skill's `references/` folder (in the
three-part split they are in part 1; a defense-NN file you cannot find there is there).
Toolchain and hunt references live in `references/` and `hunt/references/` too, so a row
may point at either.

| What you have | It is | Open |
|---|---|---|
| A hostname and an HTTP port | web application or API | `defense-06-appsec.md` |
| An OpenAPI or GraphQL document | API surface | `defense-06-appsec.md` |
| A cloud account id or subscription | cloud estate | `defense-04-cloud-identity.md` |
| A directory service or IdP | identity graph | `defense-04-cloud-identity.md` |
| A Dockerfile, registry or chart | build/run path | `defense-05-containers-cicd.md` |
| A pipeline definition | CI/CD | `defense-05-containers-cicd.md` |
| A repository with dependencies | supply chain | `defense-05-containers-cicd.md` |
| A SIEM, EDR or log pipeline | detection capability | `defense-07-detection-validation.md` |
| A list of IPs with no context | network estate | `defense-02-discovery.md` |
| A signed contract and nothing else | start at the beginning | `defense-00-doctrine.md` |
| A scope file that will not validate | schema problem | `defense-12-troubleshooting.md` |
| A phone, tablet, workstation or server (MDM export, app package) | endpoint / OS platform | `defense-13-os-platform.md` |
| A firmware image, boot chain or device update path | firmware / embedded | `defense-13-os-platform.md` |
| An executable: APK, IPA, EXE, DLL, ELF, Mach-O | binary artifact | `defense-13-os-platform.md` |
| An AI agent, prompt/RAG pipeline or MCP client/server | AI and MCP surface | `defense-14-ai-mcp.md` |

## Questions that classify quickly

1. **Who owns it?** Client-owned means in scope if listed; provider-owned means out.
2. **Does it hold data or move data?** Data stores raise severity; movers raise blast radius.
3. **Is it reachable from the internet?** Changes priority, not severity.
4. **Does a human approve changes to it?** No approval path is a finding in itself.
5. **What breaks if it stops?** Answers the "proportion" question in `defense-00-doctrine.md` §3.

## Recording the classification

```bash
scripts/defense/evidence.sh record asset.classified asset=api.example.test class=api reference=defense-06-appsec.md
```

## When nothing fits

Record it as `class=unknown` with the observable facts, run
`defense-02-discovery.md` to gather more, and do not guess a category. A misclassified
asset produces a report nobody can act on.
