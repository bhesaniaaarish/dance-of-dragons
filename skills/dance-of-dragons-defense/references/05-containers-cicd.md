# 05 — Containers, Kubernetes, CI/CD and supply chain

Purpose: review the build and run path from source to production, with read-only evidence.

## 1. Container images

| Check | How | Finding when |
|---|---|---|
| Base image currency | compare digest age and tag | tag floats on `latest`, base older than the vendor's support window |
| Running as root | `docker inspect` / image config `User` | `User` empty and no `runAsNonRoot` |
| Secrets in layers | `docker history`, layer inspection, `dive` | any credential material in a layer |
| Package CVEs | `trivy image`, `grype`, `docker scout` | critical/high with a reachable path |
| Signed and attested | `cosign verify`, provenance attestation | unsigned image in a production registry |
| Read-only rootfs | image config / pod spec | writable rootfs with no need |

## 2. Kubernetes

Run these read-only; they need only `get`/`list` RBAC.

```bash
kubectl get ns -o json
kubectl get pods -A -o json
kubectl get clusterrolebindings -o json
kubectl auth can-i --list --as=system:serviceaccount:default:default
```

| Area | Check | Why it matters |
|---|---|---|
| RBAC | `cluster-admin` bound to non-platform subjects; wildcard verbs/resources | one bind is total control |
| Service accounts | `automountServiceAccountToken: true` by default; tokens with broad roles | token theft = cluster access |
| Admission | Pod Security Admission level per namespace; OPA/Kyverno policies | blocks the whole class at the door |
| Network policy | default-deny exists; namespaces with no policy | flat network = lateral movement |
| Secrets | etcd encryption at rest, secrets in env vars vs mounted files | env vars leak into logs and crashes |
| Host exposure | `hostPath`, `hostNetwork`, `privileged`, `hostPID` | container escape surface |
| Images | `imagePullPolicy`, digest pinning, private registry auth | tag mutation = supply-chain attack |
| API server | anonymous auth, audit policy and sink, public endpoint | audit gap is a detection gap |

## 3. CI/CD

The pipeline is usually the highest-value target in the estate: it holds credentials for
everything downstream.

| Check | Evidence |
|---|---|
| Who can change the pipeline definition? | branch protection, CODEOWNERS, required reviews |
| Are pipeline secrets scoped per environment? | secret store config, environment protection rules |
| Can a pull request from a fork read secrets? | workflow trigger config (`pull_request_target` is the classic) |
| Are third-party actions/plugins pinned by digest? | workflow YAML |
| Is there an approval gate before production deploy? | environment rules |
| Are build logs free of secrets? | sample logs, masked-variable config |
| Is the artefact signed and verified at deploy? | cosign/sigstore config, admission policy |
| Can a developer push straight to the deploy branch? | branch protection settings |

## 4. Supply chain

| Layer | Artefact | Check |
|---|---|---|
| Source | commit | signed commits, protected branches |
| Dependencies | lockfile, SBOM | pinned versions, known-vulnerable direct deps |
| Build | provenance | SLSA level, builder identity, reproducible build |
| Image | digest, signature | signed, immutable tag policy |
| Deploy | admission | policy that rejects unsigned or unscanned images |

Generate an SBOM as evidence, not as a deliverable in itself:

```bash
syft dir:. -o cyclonedx-json > "$EVIDENCE_DIR/inventory/sbom.cdx.json"
grype "sbom:$EVIDENCE_DIR/inventory/sbom.cdx.json" -o json > "$EVIDENCE_DIR/inventory/vulns.json"
```

## 5. Secrets

| Where | Check | Do not |
|---|---|---|
| Git history | `gitleaks detect --no-git=false` | print the secret value in the report |
| CI variables | masked, scoped, rotatable | export them into a shell |
| Image layers | history inspection | pull and run the image to "check" |
| Config maps | plaintext secrets in ConfigMaps | copy the values |
| Vault/KMS | rotation policy, access policy breadth | read secret values to "verify" |

Report the location, the type, whether it is live (by inspection of scope and age, not by
use), and the rotation instruction. That is sufficient evidence for a high finding.

## 6. Anti-patterns

- Scanning a registry you were not given. A registry is a system; it needs to be in `allow`.
- Reporting every CVE in an image. Report reachable, exploitable paths, and state the
  reachability argument.
- Testing admission controls by trying to deploy something. Read the policy; simulate if the
  platform supports dry-run (`kubectl apply --dry-run=server`).
- Treating the SBOM as the finding. The finding is the dependency, the version, and the path
  to it.
