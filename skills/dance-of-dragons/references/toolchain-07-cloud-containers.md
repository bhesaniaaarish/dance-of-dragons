# Cloud and containers

Read-only cloud, image, cluster and infrastructure-as-code auditing.

Every tool below is mandatory for this skill. A missing tool is a hard failure in
`scripts/tool-doctor.sh` unless a signed waiver is recorded in `toolchain.yaml`.

| # | Tool | Transport | Tier | Gate | Licence |
|---|---|---|---|---|---|
| 43 | [Prowler](../assets/toolchain/tools/prowler/REFERENCE.md) | `cli` | `core` | `G1` | `Apache-2.0` |
| 44 | [ScoutSuite](../assets/toolchain/tools/scoutsuite/REFERENCE.md) | `cli` | `core` | `G1` | `GPL-2.0` |
| 45 | [Trivy](../assets/toolchain/tools/trivy/REFERENCE.md) | `cli` | `core` | `G1` | `Apache-2.0` |
| 46 | [kube-bench](../assets/toolchain/tools/kube-bench/REFERENCE.md) | `cli` | `core` | `G1` | `Apache-2.0` |
| 47 | [Checkov](../assets/toolchain/tools/checkov/REFERENCE.md) | `cli` | `core` | `G1` | `Apache-2.0` |
| 48 | [Cartography](../assets/toolchain/tools/cartography/REFERENCE.md) | `cli` | `core` | `G1` | `Apache-2.0` |
| 49 | [Kubescape](../assets/toolchain/tools/kubescape/REFERENCE.md) | `cli` | `core` | `G1` | `Apache-2.0` |
| 50 | [Falco](../assets/toolchain/tools/falco/REFERENCE.md) | `cli` | `core` | `G2` | `Apache-2.0` |
| 51 | [ScubaGear](../assets/toolchain/tools/scubagear/REFERENCE.md) | `cli` | `core` | `G1` | `CC0-1.0` |
| 52 | [ScubaGoggles](../assets/toolchain/tools/scubagoggles/REFERENCE.md) | `cli` | `licensed` | `G1` | `CC0-1.0` |
| 53 | [Maester](../assets/toolchain/tools/maester/REFERENCE.md) | `cli` | `licensed` | `G1` | `MIT` |
| 54 | [GuardDuty Tester](../assets/toolchain/tools/guardduty-tester/REFERENCE.md) | `cli` | `api` | `G2` | `Apache-2.0` |
| 55 | [cloud_enum](../assets/toolchain/tools/cloud-enum/REFERENCE.md) | `cli` | `core` | `G1` | `MIT` |
| 56 | [Kyverno](../assets/toolchain/tools/kyverno/REFERENCE.md) | `cli` | `core` | `G2` | `Apache-2.0` |
| 57 | [Gatekeeper](../assets/toolchain/tools/gatekeeper/REFERENCE.md) | `cli` | `core` | `G2` | `Apache-2.0` |
| 58 | [ROADtools](../assets/toolchain/tools/roadtools/REFERENCE.md) | `cli` | `core` | `G1` | `MIT` |

## 43 — Prowler

Multi-cloud security assessment across AWS, Azure, GCP, Kubernetes and M365, with compliance checks.

- **Use when:** A cloud estate needs a read-only posture baseline mapped to a named standard.
- **Not when:** The credentials on offer are broader than the assessment needs; use a read-only role.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No write or destructive API calls, no credential exfiltration, no policy changes.
- **Detail:** [../assets/toolchain/tools/prowler/REFERENCE.md](../assets/toolchain/tools/prowler/REFERENCE.md)

## 44 — ScoutSuite

Multi-cloud configuration auditor that produces an offline HTML report of risky settings.

- **Use when:** A second opinion on cloud posture is wanted, or an offline artefact for the client.
- **Not when:** The account cannot be read without granting write scope.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `GPL-2.0`
- **Forbidden:** No remediation applied by the tool; findings go through the normal review path.
- **Detail:** [../assets/toolchain/tools/scoutsuite/REFERENCE.md](../assets/toolchain/tools/scoutsuite/REFERENCE.md)

## 45 — Trivy

Scanner for images, filesystems, repositories, IaC and Kubernetes manifests, with SBOM output.

- **Use when:** An image or repository needs a deterministic vulnerability and misconfiguration scan.
- **Not when:** A live runtime question is being asked; this reads artefacts, not running state.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No scanning of registries the client does not own or authorise.
- **Detail:** [../assets/toolchain/tools/trivy/REFERENCE.md](../assets/toolchain/tools/trivy/REFERENCE.md)

## 46 — kube-bench

Checks a Kubernetes cluster against the CIS benchmark.

- **Use when:** A cluster's control-plane and node configuration needs a CIS baseline.
- **Not when:** The cluster is not the client's, or the job would need cluster-admin beyond the agreement.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No changes to cluster configuration; the tool reports, it does not remediate.
- **Detail:** [../assets/toolchain/tools/kube-bench/REFERENCE.md](../assets/toolchain/tools/kube-bench/REFERENCE.md)

## 47 — Checkov

Static analysis for infrastructure-as-code: Terraform, CloudFormation, Kubernetes, Helm and more.

- **Use when:** An IaC repository needs policy checks before it is applied.
- **Not when:** The finding needs runtime proof; this reads templates only.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No applying of templates, no terraform apply, no plan against a live account without approval.
- **Detail:** [../assets/toolchain/tools/checkov/REFERENCE.md](../assets/toolchain/tools/checkov/REFERENCE.md)

## 48 — Cartography

Collects cloud assets and IAM relationships into a queryable Neo4j graph.

- **Use when:** Privilege paths across cloud accounts need to be queried rather than guessed.
- **Not when:** The read-only role cannot be granted, or the graph would hold data outside retention.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No write API calls, no graph export containing client identifiers to a third party.
- **Detail:** [../assets/toolchain/tools/cartography/REFERENCE.md](../assets/toolchain/tools/cartography/REFERENCE.md)

## 49 — Kubescape

Kubernetes posture, RBAC and compliance scanning against NSA/CISA and CIS frameworks.

- **Use when:** A cluster needs workload, RBAC and control-plane risk scoring.
- **Not when:** The cluster is shared and scanning would need cluster-admin beyond the agreement.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No changes to workloads, no admission-controller policy applied without change approval.
- **Detail:** [../assets/toolchain/tools/kubescape/REFERENCE.md](../assets/toolchain/tools/kubescape/REFERENCE.md)

## 50 — Falco

Runtime threat detection for containers and hosts using kernel-level rules.

- **Use when:** Detection coverage during an assessment window needs runtime evidence.
- **Not when:** The host cannot take a kernel module or eBPF probe.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No rule deployment to a client's production runtime without change approval.
- **Detail:** [../assets/toolchain/tools/falco/REFERENCE.md](../assets/toolchain/tools/falco/REFERENCE.md)

## 51 — ScubaGear

CISA's M365 and Entra ID configuration assessment against the SCuBA baselines.

- **Use when:** A Microsoft 365 tenant needs a prevention-focused configuration baseline.
- **Not when:** The tenant cannot grant the read-only Graph permissions the tool needs.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `CC0-1.0`
- **Forbidden:** No tenant configuration changes; the tool assesses and reports.
- **Detail:** [../assets/toolchain/tools/scubagear/REFERENCE.md](../assets/toolchain/tools/scubagear/REFERENCE.md)

## 52 — ScubaGoggles

CISA SCuBA baseline assessor for Google Workspace tenants.

- **Use when:** A Workspace tenant needs the same prevention baseline ScubaGear gives M365.
- **Not when:** The tenant cannot grant the read-only admin role the assessor needs.
- **Gate:** `G1` · **Tier:** `licensed` · **Licence:** `CC0-1.0`
- **Forbidden:** No tenant configuration changes; assess and report only.
- **Detail:** [../assets/toolchain/tools/scubagoggles/REFERENCE.md](../assets/toolchain/tools/scubagoggles/REFERENCE.md)

## 53 — Maester

Test automation for Microsoft 365 and Entra ID configuration, driven by EIDSCA.

- **Use when:** Identity posture (conditional access, PIM, MFA gaps) needs machine-checkable tests.
- **Not when:** The tenant seat or Graph permissions are not available.
- **Gate:** `G1` · **Tier:** `licensed` · **Licence:** `MIT`
- **Forbidden:** No policy changes in the tenant; tests are read-only.
- **Detail:** [../assets/toolchain/tools/maester/REFERENCE.md](../assets/toolchain/tools/maester/REFERENCE.md)

## 54 — GuardDuty Tester

Generates benign AWS activity to prove GuardDuty findings actually fire.

- **Use when:** Cloud detection needs validation, not just a configuration review.
- **Not when:** The AWS account is production without an approved, isolated test account.
- **Gate:** `G2` · **Tier:** `api` · **Licence:** `Apache-2.0`
- **Forbidden:** No activity outside the dedicated test account, no real credentials or data used.
- **Detail:** [../assets/toolchain/tools/guardduty-tester/REFERENCE.md](../assets/toolchain/tools/guardduty-tester/REFERENCE.md)

## 55 — cloud_enum

Public cloud bucket and asset enumeration across providers.

- **Use when:** Externally exposed cloud storage needs enumerating for the client's own names.
- **Not when:** The names belong to another organisation.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `MIT`
- **Forbidden:** No downloading of bucket contents; listing evidence only, for client-owned assets.
- **Detail:** [../assets/toolchain/tools/cloud-enum/REFERENCE.md](../assets/toolchain/tools/cloud-enum/REFERENCE.md)

## 56 — Kyverno

Kubernetes admission control with image-signature and attestation policy.

- **Use when:** Image signing needs proving as enforced at admission, not just present.
- **Not when:** The cluster is not the client's, or policy changes are unapproved.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No policy applied to production without change approval and a rollback plan.
- **Detail:** [../assets/toolchain/tools/kyverno/REFERENCE.md](../assets/toolchain/tools/kyverno/REFERENCE.md)

## 57 — Gatekeeper

OPA/Rego admission policy controller for Kubernetes.

- **Use when:** An estate standardises on Rego and needs admission enforcement validated.
- **Not when:** The cluster cannot take a new controller.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** No constraint templates applied without change approval; audit mode first.
- **Detail:** [../assets/toolchain/tools/gatekeeper/REFERENCE.md](../assets/toolchain/tools/gatekeeper/REFERENCE.md)

## 58 — ROADtools

Entra ID and Azure AD enumeration and object analysis.

- **Use when:** Cloud identity objects and role assignments need review beyond on-prem AD.
- **Not when:** The tenant cannot grant read-only directory permissions.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `MIT`
- **Forbidden:** No token manipulation, no credential abuse, no persistence primitives.
- **Detail:** [../assets/toolchain/tools/roadtools/REFERENCE.md](../assets/toolchain/tools/roadtools/REFERENCE.md)
