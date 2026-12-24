# Web and host

Active web, TLS and service testing inside the declared scope and windows.

Every tool below is mandatory for this skill. A missing tool is a hard failure in
`scripts/tool-doctor.sh` unless a signed waiver is recorded in `toolchain.yaml`.

| # | Tool | Transport | Tier | Gate | Licence |
|---|---|---|---|---|---|
| 59 | [OWASP ZAP](../assets/toolchain/tools/zap/REFERENCE.md) | `cli` | `core` | `G1` | `Apache-2.0` |
| 62 | [testssl.sh](../assets/toolchain/tools/testssl/REFERENCE.md) | `cli` | `core` | `G1` | `GPL-2.0` |
| 63 | [Schemathesis](../assets/toolchain/tools/schemathesis/REFERENCE.md) | `cli` | `core` | `G2` | `MIT` |
| 65 | [checkdmarc](../assets/toolchain/tools/checkdmarc/REFERENCE.md) | `cli` | `core` | `G1` | `Apache-2.0` |
| 66 | [Vuls](../assets/toolchain/tools/vuls/REFERENCE.md) | `cli` | `core` | `G1` | `GPL-3.0` |
| 67 | [Ansible Hardening](../assets/toolchain/tools/ansible-hardening/REFERENCE.md) | `cli` | `core` | `G2` | `Apache-2.0` |
| 68 | [zlint](../assets/toolchain/tools/zlint/REFERENCE.md) | `cli` | `core` | `G1` | `Apache-2.0` |
| 69 | [Zonemaster](../assets/toolchain/tools/zonemaster/REFERENCE.md) | `cli` | `core` | `G1` | `NOASSERTION` |
| 70 | [PayloadsAllTheThings](../assets/toolchain/tools/payloads-all-the-things/REFERENCE.md) | `skills` | `core` | `G1` | `MIT` |
| 71 | [Nuclei Templates](../assets/toolchain/tools/nuclei-templates/REFERENCE.md) | `skills` | `core` | `G1` | `MIT` |
| 72 | [GraphQL Cop](../assets/toolchain/tools/graphql-cop/REFERENCE.md) | `cli` | `core` | `G1` | `MIT` |
| 73 | [websocat](../assets/toolchain/tools/websocat/REFERENCE.md) | `cli` | `core` | `G1` | `MIT` |
| 74 | [Subdominator](../assets/toolchain/tools/subdominator/REFERENCE.md) | `cli` | `core` | `G1` | `MIT` |

## 59 — OWASP ZAP

OWASP Zed Attack Proxy: proxy, spider and active scanner for web applications.

- **Use when:** A web application in scope needs coverage-driven scanning inside the agreed windows.
- **Not when:** The application is out of scope, or load limits forbid active scanning.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No DoS payloads, no authentication bypass attempts beyond the agreed test accounts.
- **Detail:** [../assets/toolchain/tools/zap/REFERENCE.md](../assets/toolchain/tools/zap/REFERENCE.md)

## 62 — testssl.sh

TLS and cipher configuration assessment for a host and port.

- **Use when:** A TLS endpoint needs an evidence-grade configuration report.
- **Not when:** The endpoint is a third-party CDN the client does not control.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `GPL-2.0`
- **Forbidden:** No protocol downgrade attacks, no certificate forging.
- **Detail:** [../assets/toolchain/tools/testssl/REFERENCE.md](../assets/toolchain/tools/testssl/REFERENCE.md)

## 63 — Schemathesis

Property-based API testing generated from OpenAPI and GraphQL schemas.

- **Use when:** An API with a published schema needs schema-aware negative testing.
- **Not when:** Rate limits are tight, or the API has no schema and guessing would be noise.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `MIT`
- **Forbidden:** No destructive request sequences, no load beyond the agreed rate.
- **Detail:** [../assets/toolchain/tools/schemathesis/REFERENCE.md](../assets/toolchain/tools/schemathesis/REFERENCE.md)

## 65 — checkdmarc

Validates SPF, DKIM, DMARC, MTA-STS and BIMI records for a domain.

- **Use when:** An anti-phishing posture review needs the domain's mail authentication graded, not eyeballed.
- **Not when:** The domain belongs to a third party who has not authorised the check.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No sending of mail and no spoofing test; this reads DNS records only.
- **Detail:** [../assets/toolchain/tools/checkdmarc/REFERENCE.md](../assets/toolchain/tools/checkdmarc/REFERENCE.md)

## 66 — Vuls

Agentless scanner reporting missing OS and middleware patches per host.

- **Use when:** A host fleet needs patch-level evidence rather than configuration review.
- **Not when:** The hosts cannot be reached without a scanning account that was not agreed.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `GPL-3.0`
- **Forbidden:** No package installation or patching by the tool; findings only.
- **Detail:** [../assets/toolchain/tools/vuls/REFERENCE.md](../assets/toolchain/tools/vuls/REFERENCE.md)

## 67 — Ansible Hardening

Remediation-grade hardening roles for Linux, SSH, nginx and MySQL.

- **Use when:** A host baseline needs to be applied, not only audited.
- **Not when:** Applying a role has no approved change window or rollback plan.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No applying roles in production without change approval and a tested rollback.
- **Detail:** [../assets/toolchain/tools/ansible-hardening/REFERENCE.md](../assets/toolchain/tools/ansible-hardening/REFERENCE.md)

## 68 — zlint

X.509 certificate linter enforcing CA/Browser Forum and RFC rules.

- **Use when:** Certificate contents need checking against Web PKI rules, not just live TLS grading.
- **Not when:** Only a live endpoint is available and no certificate can be retrieved.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No certificate issuance, no key material handling.
- **Detail:** [../assets/toolchain/tools/zlint/REFERENCE.md](../assets/toolchain/tools/zlint/REFERENCE.md)

## 69 — Zonemaster

DNS delegation, DNSSEC and resolver validation engine.

- **Use when:** DNS security posture needs delegation, glue and DNSSEC evidence.
- **Not when:** The zone is not the client's to test.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `NOASSERTION`
- **Forbidden:** No zone changes, no AXFR against servers outside scope.
- **Detail:** [../assets/toolchain/tools/zonemaster/REFERENCE.md](../assets/toolchain/tools/zonemaster/REFERENCE.md)

## 70 — PayloadsAllTheThings

Index of web, API and cloud payloads and technique notes for test design.

- **Use when:** A test needs the canonical payload shape for a class being validated.
- **Not when:** A payload would be fired blindly; every entry needs review before use.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `MIT`
- **Forbidden:** Index only. Never auto-executed, never a scanner input without per-entry review. No webshell deployment.
- **Detail:** [../assets/toolchain/tools/payloads-all-the-things/REFERENCE.md](../assets/toolchain/tools/payloads-all-the-things/REFERENCE.md)

## 71 — Nuclei Templates

Community detection and CVE template corpus for Nuclei.

- **Use when:** A Nuclei run needs the curated template set rather than a guessed one.
- **Not when:** Templates include exploit or intrusive categories that were not reviewed.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `MIT`
- **Forbidden:** Index only. No template that writes files, executes commands or takes a service down.
- **Detail:** [../assets/toolchain/tools/nuclei-templates/REFERENCE.md](../assets/toolchain/tools/nuclei-templates/REFERENCE.md)

## 72 — GraphQL Cop

GraphQL misconfiguration and authorisation scanner.

- **Use when:** An API exposes GraphQL and introspection or resolver authz needs testing.
- **Not when:** Only REST is in scope, or introspection is disabled by policy.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `MIT`
- **Forbidden:** No introspection against endpoints outside scope, no query-cost DoS.
- **Detail:** [../assets/toolchain/tools/graphql-cop/REFERENCE.md](../assets/toolchain/tools/graphql-cop/REFERENCE.md)

## 73 — websocat

Scriptable WebSocket client for frame-level testing.

- **Use when:** A WebSocket surface needs socket-level authz or injection checks.
- **Not when:** The socket carries production traffic that cannot be captured.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `MIT`
- **Forbidden:** No flooding, no connection exhaustion, no message replay against real users.
- **Detail:** [../assets/toolchain/tools/websocat/REFERENCE.md](../assets/toolchain/tools/websocat/REFERENCE.md)

## 74 — Subdominator

Subdomain takeover detection across hosting providers.

- **Use when:** Dangling DNS records need checking against provider fingerprints.
- **Not when:** The domains belong to a third party.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `MIT`
- **Forbidden:** No claiming a subdomain, no proof-of-concept takeover beyond evidence.
- **Detail:** [../assets/toolchain/tools/subdominator/REFERENCE.md](../assets/toolchain/tools/subdominator/REFERENCE.md)
