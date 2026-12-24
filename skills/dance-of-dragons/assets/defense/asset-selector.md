# Asset selector — "what am I even looking at?"

Use this when the target is ambiguous. Pick the closest row, open the reference,
and add a note to `inventory/hosts.jsonl` recording the classification.

| What you have | It is | Open |
|---|---|---|
| A hostname and an HTTP port | web application or API | `06-appsec.md` |
| An OpenAPI or GraphQL document | API surface | `06-appsec.md` |
| A cloud account id or subscription | cloud estate | `04-cloud-identity.md` |
| A directory service or IdP | identity graph | `04-cloud-identity.md` |
| A Dockerfile, registry or chart | build/run path | `05-containers-cicd.md` |
| A pipeline definition | CI/CD | `05-containers-cicd.md` |
| A repository with dependencies | supply chain | `05-containers-cicd.md` |
| A SIEM, EDR or log pipeline | detection capability | `07-detection-validation.md` |
| A list of IPs with no context | network estate | `02-discovery.md` |
| A signed contract and nothing else | start at the beginning | `00-doctrine.md` |
| A scope file that will not validate | schema problem | `12-troubleshooting.md` |

## Questions that classify quickly

1. **Who owns it?** Client-owned means in scope if listed; provider-owned means out.
2. **Does it hold data or move data?** Data stores raise severity; movers raise blast radius.
3. **Is it reachable from the internet?** Changes priority, not severity.
4. **Does a human approve changes to it?** No approval path is a finding in itself.
5. **What breaks if it stops?** Answers the "proportion" question in `00-doctrine.md` §3.

## Recording the classification

```bash
scripts/evidence.sh record asset.classified asset=api.example.test class=api reference=06-appsec.md
```

## When nothing fits

Record it as `class=unknown` with the observable facts, run
`02-discovery.md` to gather more, and do not guess a category. A misclassified
asset produces a report nobody can act on.
