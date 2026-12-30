# Detection and standards

Attack simulation for detection validation, detection content, and the OWASP standards.

Every tool below is mandatory for this skill. A missing tool is a hard failure in
`scripts/toolchain/tool-doctor.sh` unless a signed waiver is recorded in `toolchain.yaml`.

| # | Tool | Transport | Tier | Gate | Licence |
|---|---|---|---|---|---|
| 81 | [Atomic Red Team](../assets/toolchain/tools/detection-standards.md#atomic-red-team) | `cli` | `core` | `G3` | `MIT` |
| 82 | [Sigma](../assets/toolchain/tools/detection-standards.md#sigma) | `skills` | `skills` | `G1` | `NOASSERTION` |
| 83 | [OWASP WSTG](../assets/toolchain/tools/detection-standards.md#wstg) | `skills` | `skills` | `G1` | `CC-BY-SA-4.0` |
| 84 | [OWASP ASVS](../assets/toolchain/tools/detection-standards.md#asvs) | `skills` | `skills` | `G1` | `CC-BY-SA-4.0` |
| 85 | [Hayabusa](../assets/toolchain/tools/detection-standards.md#hayabusa) | `cli` | `core` | `G1` | `NOASSERTION` |
| 86 | [ComplianceAsCode](../assets/toolchain/tools/detection-standards.md#complianceascode) | `cli` | `core` | `G2` | `NOASSERTION` |
| 87 | [Elastic Detection Rules](../assets/toolchain/tools/detection-standards.md#detection-rules) | `cli` | `core` | `G1` | `NOASSERTION` |
| 88 | [YARA Rules](../assets/toolchain/tools/detection-standards.md#yara-rules) | `skills` | `skills` | `G1` | `GPL-2.0` |
| 89 | [Loki](../assets/toolchain/tools/detection-standards.md#loki) | `cli` | `core` | `G1` | `GPL-3.0` |
| 90 | [DMARC Report Parser](../assets/toolchain/tools/detection-standards.md#dmarcts) | `cli` | `core` | `G1` | `GPL-3.0` |
| 91 | [yarGen](../assets/toolchain/tools/detection-standards.md#yargen) | `cli` | `core` | `G1` | `NOASSERTION` |
| 92 | [LOLDrivers](../assets/toolchain/tools/detection-standards.md#loldrivers) | `cli` | `core` | `G1` | `Apache-2.0` |
| 93 | [Suricata](../assets/toolchain/tools/detection-standards.md#suricata) | `cli` | `core` | `G2` | `GPL-2.0` |
| 94 | [DeTTECT](../assets/toolchain/tools/detection-standards.md#dettect) | `cli` | `core` | `G1` | `GPL-3.0` |

## 81 — Atomic Red Team

Library of small, mapped attack simulations used to test detection coverage.

- **Use when:** A detection rule needs proving against a known technique, in a lab or approved window.
- **Not when:** The estate is production and the client's SOC has not been briefed.
- **Gate:** `G3` · **Tier:** `core` · **Licence:** `MIT`
- **Forbidden:** No running of atomics outside approved hosts and windows, no destructive atomics, no C2 atomics.
- **Detail:** [../assets/toolchain/tools/detection-standards.md#atomic-red-team](../assets/toolchain/tools/detection-standards.md#atomic-red-team)

## 82 — Sigma

Vendor-neutral detection rule format with a large rule corpus.

- **Use when:** Detection content needs review, conversion or gap analysis.
- **Not when:** A running SIEM is being tuned without the SOC's involvement.
- **Gate:** `G1` · **Tier:** `skills` · **Licence:** `NOASSERTION`
- **Forbidden:** No deploying rules to a client SIEM without change approval.
- **Detail:** [../assets/toolchain/tools/detection-standards.md#sigma](../assets/toolchain/tools/detection-standards.md#sigma)

## 83 — OWASP WSTG

OWASP Web Security Testing Guide: the reference methodology for web application testing.

- **Use when:** A web test needs a defensible, citable methodology per test case.
- **Not when:** A non-web target is being assessed.
- **Gate:** `G1` · **Tier:** `skills` · **Licence:** `CC-BY-SA-4.0`
- **Forbidden:** No re-licensing; CC-BY-SA-4.0 attribution stays with the material.
- **Detail:** [../assets/toolchain/tools/detection-standards.md#wstg](../assets/toolchain/tools/detection-standards.md#wstg)

## 84 — OWASP ASVS

OWASP Application Security Verification Standard: testable requirements by level.

- **Use when:** A report needs requirement-level traceability (L1/L2/L3) for an application.
- **Not when:** The client wants a vulnerability list only.
- **Gate:** `G1` · **Tier:** `skills` · **Licence:** `CC-BY-SA-4.0`
- **Forbidden:** No claiming an ASVS level without evidence against every requirement in it.
- **Detail:** [../assets/toolchain/tools/detection-standards.md#asvs](../assets/toolchain/tools/detection-standards.md#asvs)

## 85 — Hayabusa

Sigma-based Windows event log threat hunting with timelines.

- **Use when:** Windows logs need detection-rule execution and a timeline of what fired.
- **Not when:** The logs are not the client's, or contain personal data outside the agreement.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `NOASSERTION`
- **Forbidden:** No log deletion or tampering; analysis is read-only.
- **Detail:** [../assets/toolchain/tools/detection-standards.md#hayabusa](../assets/toolchain/tools/detection-standards.md#hayabusa)

## 86 — ComplianceAsCode

SCAP, Ansible and Bash compliance benchmarks for operating-system hardening.

- **Use when:** A host baseline needs a machine-checkable benchmark rather than a document.
- **Not when:** Applying a remediation profile has not been approved by the system owner.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `NOASSERTION`
- **Forbidden:** No remediation applied in production without change approval and a rollback plan.
- **Detail:** [../assets/toolchain/tools/detection-standards.md#complianceascode](../assets/toolchain/tools/detection-standards.md#complianceascode)

## 87 — Elastic Detection Rules

Elastic's production detection rule set: EQL, KQL and threshold rules mapped to ATT&CK.

- **Use when:** Detection coverage needs mature, maintained rules as a baseline for gap analysis.
- **Not when:** The client's SIEM is not Elastic-compatible; convert or review rather than deploy.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `NOASSERTION`
- **Forbidden:** No deploying rules to a client SIEM without change approval.
- **Detail:** [../assets/toolchain/tools/detection-standards.md#detection-rules](../assets/toolchain/tools/detection-standards.md#detection-rules)

## 88 — YARA Rules

Community YARA signature set for malware families and suspicious patterns.

- **Use when:** A sample set needs signature matching alongside capability analysis.
- **Not when:** Rules are unvetted for the client's environment and would flood the triage queue.
- **Gate:** `G1` · **Tier:** `skills` · **Licence:** `GPL-2.0`
- **Forbidden:** No signature that targets the client's own software; no rule deployed without a false-positive test.
- **Detail:** [../assets/toolchain/tools/detection-standards.md#yara-rules](../assets/toolchain/tools/detection-standards.md#yara-rules)

## 89 — Loki

Indicator-of-compromise scanner for hosts: file, process and YARA-based compromise checks.

- **Use when:** A host needs a read-only compromise sweep using known indicators.
- **Not when:** The host is production and the scan's I/O would breach the agreed change window.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `GPL-3.0`
- **Forbidden:** No quarantine or deletion of files; findings are reported, not remediated by the tool.
- **Detail:** [../assets/toolchain/tools/detection-standards.md#loki](../assets/toolchain/tools/detection-standards.md#loki)

## 90 — DMARC Report Parser

Parses DMARC aggregate reports into a database for email-authentication analysis.

- **Use when:** An anti-phishing posture review needs SPF, DKIM and DMARC enforcement evidence.
- **Not when:** The reports belong to another domain owner, or contain personal data outside the agreement.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `GPL-3.0`
- **Forbidden:** No sending of mail, no spoofing tests against third-party domains.
- **Detail:** [../assets/toolchain/tools/detection-standards.md#dmarcts](../assets/toolchain/tools/detection-standards.md#dmarcts)

## 91 — yarGen

Generates YARA rules from goodware and malware corpora, with false-positive reduction.

- **Use when:** New detection content is needed for samples found during an assessment.
- **Not when:** The corpus is client-confidential and would leak into a shared rule set.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `NOASSERTION`
- **Forbidden:** No publishing of rules derived from client samples without written consent.
- **Detail:** [../assets/toolchain/tools/detection-standards.md#yargen](../assets/toolchain/tools/detection-standards.md#yargen)

## 92 — LOLDrivers

Blocklist and intelligence for vulnerable and abused Windows drivers (BYOVD).

- **Use when:** EDR hygiene needs a driver blocklist check on Windows estates.
- **Not when:** The estate is not Windows, or the driver list cannot be exported under the agreement.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No driver installation, no exploitation of a vulnerable driver.
- **Detail:** [../assets/toolchain/tools/detection-standards.md#loldrivers](../assets/toolchain/tools/detection-standards.md#loldrivers)

## 93 — Suricata

Network IDS/IPS and security monitoring engine driven by rule sets.

- **Use when:** Network-layer detection or blocking needs proving during an assessment window.
- **Not when:** The sensor placement is not agreed, or traffic capture would include out-of-scope networks.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `GPL-2.0`
- **Forbidden:** No blocking of traffic outside the approved window, no capture of third-party networks.
- **Detail:** [../assets/toolchain/tools/detection-standards.md#suricata](../assets/toolchain/tools/detection-standards.md#suricata)

## 94 — DeTTECT

ATT&CK data-source and detection coverage scoring.

- **Use when:** A detection programme needs coverage measured against ATT&CK, not estimated.
- **Not when:** No telemetry inventory exists to score against.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `GPL-3.0`
- **Forbidden:** No coverage claims without the data-source evidence behind them.
- **Detail:** [../assets/toolchain/tools/detection-standards.md#dettect](../assets/toolchain/tools/detection-standards.md#dettect)
