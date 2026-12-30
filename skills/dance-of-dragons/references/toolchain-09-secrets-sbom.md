# Secrets and supply chain

Secret scanning, SBOM generation and dependency vulnerability matching.

Every tool below is mandatory for this skill. A missing tool is a hard failure in
`scripts/toolchain/tool-doctor.sh` unless a signed waiver is recorded in `toolchain.yaml`.

| # | Tool | Transport | Tier | Gate | Licence |
|---|---|---|---|---|---|
| 75 | [Gitleaks](../assets/toolchain/tools/secrets-sbom.md#gitleaks) | `cli` | `core` | `G1` | `MIT` |
| 76 | [Syft](../assets/toolchain/tools/secrets-sbom.md#syft) | `cli` | `core` | `G1` | `Apache-2.0` |
| 77 | [Grype](../assets/toolchain/tools/secrets-sbom.md#grype) | `cli` | `core` | `G1` | `Apache-2.0` |
| 78 | [TruffleHog](../assets/toolchain/tools/secrets-sbom.md#trufflehog) | `cli` | `core` | `G1` | `AGPL-3.0` |
| 79 | [Cosign](../assets/toolchain/tools/secrets-sbom.md#cosign) | `cli` | `core` | `G1` | `Apache-2.0` |
| 80 | [Presidio](../assets/toolchain/tools/secrets-sbom.md#presidio) | `cli` | `core` | `G1` | `MIT` |

## 75 — Gitleaks

Secret scanner for git history and working trees.

- **Use when:** A repository needs a leaked-credential sweep, including history.
- **Not when:** The repository is not the client's.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `MIT`
- **Forbidden:** No using a discovered secret; rotate and report, never authenticate with it.
- **Detail:** [../assets/toolchain/tools/secrets-sbom.md#gitleaks](../assets/toolchain/tools/secrets-sbom.md#gitleaks)

## 76 — Syft

Generates a software bill of materials for images, directories and filesystems.

- **Use when:** An SBOM is needed for supply-chain review or a compliance artefact.
- **Not when:** A vulnerability verdict is wanted; pair it with grype.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No uploading of SBOMs containing private package names to public services.
- **Detail:** [../assets/toolchain/tools/secrets-sbom.md#syft](../assets/toolchain/tools/secrets-sbom.md#syft)

## 77 — Grype

Vulnerability matcher for SBOMs, images and filesystems.

- **Use when:** An SBOM or image needs CVE matching with a stable database snapshot.
- **Not when:** The vulnerability database is stale and the finding is time-critical.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No claiming exploitability from a match; a match is a lead, not a finding.
- **Detail:** [../assets/toolchain/tools/secrets-sbom.md#grype](../assets/toolchain/tools/secrets-sbom.md#grype)

## 78 — TruffleHog

Finds leaked credentials across repositories and CI, and verifies which are live.

- **Use when:** A secrets sweep needs triage quality, not just pattern matches.
- **Not when:** Verification would authenticate to a third-party service with a client secret.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `AGPL-3.0`
- **Forbidden:** No using a discovered secret; report and rotate, never authenticate with it.
- **Detail:** [../assets/toolchain/tools/secrets-sbom.md#trufflehog](../assets/toolchain/tools/secrets-sbom.md#trufflehog)

## 79 — Cosign

Signs and verifies container images, SBOMs and provenance attestations.

- **Use when:** Supply-chain evidence needs signature and attestation verification.
- **Not when:** The signing key or identity is not the client's to use.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No signing with a key you were not given, no publishing to a public transparency log without consent.
- **Detail:** [../assets/toolchain/tools/secrets-sbom.md#cosign](../assets/toolchain/tools/secrets-sbom.md#cosign)

## 80 — Presidio

PII detection, redaction and masking framework for text and structured data.

- **Use when:** A data-protection review needs evidence of where personal data sits and whether it is masked.
- **Not when:** The data has no lawful basis for inspection, or cannot leave the client's environment.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `MIT`
- **Forbidden:** No copying of personal data outside the client environment; redact before it leaves.
- **Detail:** [../assets/toolchain/tools/secrets-sbom.md#presidio](../assets/toolchain/tools/secrets-sbom.md#presidio)
