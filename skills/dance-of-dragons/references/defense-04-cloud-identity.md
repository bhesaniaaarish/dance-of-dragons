# 04 — Cloud and identity

Purpose: review cloud posture and identity graphs with read-only access, and evidence it.
Applies to AWS, Azure, GCP, and the identity providers in front of them.

## 1. Access pattern

Never assess a cloud estate with an administrator's personal session.

| Need | Use |
|---|---|
| Read-only enumeration | a dedicated role with `ReadOnlyAccess` / `Reader` / `roles/viewer` |
| Log review | `logs:GetQueryResults`, `Monitor Reader`, `logging.privateLogEntries.list` |
| Config review | `config:Describe*`, `Policy Reader`, `cloudasset.assets.export` |
| Policy simulation | `iam:SimulatePrincipalPolicy`, `checkAccess` APIs — these answer "would this be allowed" without acting |

Create the role for the engagement, record its ARN/object id in `actions.log`, delete it at
teardown (`defense-09-cleanup.md`).

## 2. AWS checklist

| Area | Check | Evidence |
|---|---|---|
| Root | MFA on root, no root access keys | `aws iam get-account-summary` |
| IAM | users with console access and no MFA; access keys older than 90 days | `aws iam generate-credential-report` |
| IAM policy | `*:*` in any attached policy; trust policies with `Principal: "*"` | `aws iam list-policies --scope Local` + `get-policy-version` |
| S3 | public access block, bucket policies with `Principal: "*"`, ACLs | `aws s3api get-public-access-block`, `get-bucket-policy` |
| Network | security groups with `0.0.0.0/0` on non-80/443; NACLs | `aws ec2 describe-security-groups` |
| Logging | CloudTrail multi-region, log file validation, org trail | `aws cloudtrail describe-trails` |
| Guardrails | Config rules, Security Hub standards, SCPs | `aws config describe-config-rules` |
| Keys | KMS rotation, CMKs with broad key policy | `aws kms get-key-rotation-status` |
| Compute | IMDSv2 enforced, public IPs on instances that should not have them | `describe-instances` metadata options |

## 3. Azure checklist

| Area | Check | Evidence |
|---|---|---|
| Entra | Global Administrator count and permanence; PIM usage | Graph `directoryRoles` |
| Conditional Access | policies in report-only, gaps for legacy auth | `conditionalAccess/policies` |
| Service principals | credentials (secrets/certs) expiring or expired, owners | Graph `servicePrincipals` |
| RBAC | Owner/Contributor at subscription or management group scope | `roleAssignments` |
| Storage | public blob access, `allowBlobPublicAccess`, shared key access | ARM resource properties |
| Network | NSGs with `Any` source on management ports; public IPs on VMs | `networkSecurityGroups` |
| Logging | Diagnostic settings to a workspace, activity log retention | `diagnosticSettings` |
| Key Vault | soft delete, purge protection, network ACLs, RBAC vs access policy | ARM properties |

## 4. GCP checklist

| Area | Check | Evidence |
|---|---|---|
| IAM | primitive roles (`owner`, `editor`) on projects; `allUsers` bindings | `gcloud projects get-iam-policy` |
| Service accounts | user-managed keys, keys older than 90 days, SA with project owner | `gcloud iam service-accounts keys list` |
| Storage | `allUsers` on buckets, uniform access, public access prevention | `gcloud storage buckets describe` |
| Network | firewall rules with `0.0.0.0/0` on 22/3389, default network in use | `gcloud compute firewall-rules list` |
| Logging | audit log config for Admin/Data read/write, log sinks | `gcloud projects get-iam-policy` + `logging sinks` |
| Org policy | constraints for public IPs, SA key creation, domain-restricted sharing | `gcloud resource-manager org-policies list` |

## 5. The identity graph

Build it once, query it many times. `inventory/identities.jsonl` plus edges:

```json
{"from":"user:asha@acme.test","rel":"member_of","to":"group:platform-admins"}
{"from":"group:platform-admins","rel":"has_role","to":"role:Owner@sub/1234"}
{"from":"sp:ci-deploy","rel":"can_assume","to":"role:deploy@acct/5678"}
```

Three questions this graph answers, and the findings they generate:

1. **How many hops from an ordinary user to a privileged role?** More than two, with no
   approval step, is a finding.
2. **Which non-human identities are privileged and unowned?** Every one is a finding.
3. **Which identities have no MFA and can reach a management plane?** Finding, usually high.

## 6. Logging coverage

For each control plane and data plane, record whether an audit event exists and where it
lands. A missing source is a detection gap, not a finding by itself — feed it to
`defense-07-detection-validation.md` and let the validation run decide.

| Question | If no |
|---|---|
| Is there an audit trail for every management action? | detection gap, high |
| Is it tamper-evident (validation, immutable store, separate account)? | detection gap |
| Is retention at least the compliance minimum? | compliance finding |
| Does anyone alert on it? | run a detection test, then decide |

## 7. Anti-patterns

- Enumerating with an admin key "just for discovery" — you have now created the finding you
  were looking for.
- Reporting a public bucket without checking whether the objects inside are sensitive. Both
  halves matter for severity.
- Treating "MFA enabled" as a binary. Check enforcement (conditional access, policy), not
  registration.
- Copying policy JSON containing secrets. Redact, reference, hash.
