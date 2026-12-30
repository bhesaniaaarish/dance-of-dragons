# Completeness Gate Report: {{target}} {{version_or_commit}}

Author: Aarish Bhesania
Date: {{yyyy-mm-dd}} | Reviewer: {{name}} | Sceptic: {{name}}
Gate verdict: {{COMPLETE | INCOMPLETE}} (exit code {{0 | 1}})

## 1. Scope and authorisation

- Authorisation: {{owner, written approval reference, date, permitted methods}}.
- In scope: {{repository, commit hash, components, languages, build configuration}}.
- Out of scope: {{components, third-party code, environments}} and reason for each exclusion.
- Method limits: source review and local proof of concept only. No testing against
  systems outside the authorisation above. Stop conditions: {{conditions}}.

## 2. Entry-point inventory summary

Source file: `{{entrypoints.csv}}`. Trust levels: {{definitions used, e.g. unauthenticated,
authenticated user, admin, local file, build input}}.

| Metric | Count |
| --- | --- |
| Entry points total | {{n}} |
| Covered | {{n}} |
| Uncovered | {{n}} |
| Coverage | {{pct}}% (minimum required {{pct}}%) |

| Entry point | Trust level | Taxonomy classes checked | Status | Evidence ref |
| --- | --- | --- | --- | --- |
| {{route / parser / handler / interface}} | {{trust}} | {{class ids}} | {{checked/finding/rejected/not-applicable/unchecked}} | {{ref}} |

Uncovered entry points: {{list each with reason, or "none"}}.

## 3. Taxonomy matrix metrics

Source file: `{{matrix.csv}}`. Taxonomy version: {{reference and date}}.

| Metric | Count |
| --- | --- |
| Cells total | {{n}} |
| Checked | {{n}} |
| Finding | {{n}} |
| Rejected | {{n}} |
| Not-applicable | {{n}} |
| Unchecked | {{n}} |
| Coverage | {{pct}}% |

Gate command and output, pasted verbatim:

```text
python3 super-army-gate.py {{matrix.csv}} --entrypoints {{entrypoints.csv}} --min-entrypoint-coverage {{pct}} \
  --supplement {{os-ai-coverage-filled.csv}}   # or: --no-supplement "{{reason}}"
{{gate output}}
```

Unchecked cells: {{list each class_id and attack_class, or "none"}}.

## 4. Findings ranked

Rank by severity, then exploitability within the authorised scope. One block per finding.

### F-{{n}}: {{title}} ({{severity}}, CVSS {{score/vector or "not scored, reason"}})

- Class: {{class_id, attack_class, CWE if mapped}} | Location: {{file:line, commit}}
- Entry point and trust level: {{entry point, trust required}}
- Preconditions: {{state, configuration, privileges, user interaction}}
- Proof: local proof of concept at `{{path}}`; command `{{command}}`; observed result
  {{output summary}}; expected result {{secure behaviour}}.
- Impact: {{confidentiality, integrity, availability, scope of affected data or users}}
- Root cause: {{missing or incorrect control, invariant violated}}
- Fix: {{change required}} | Retest: {{command and result after fix, or "pending"}}
- Evidence ref: {{ref, must match matrix evidence_ref}}

## 5. Rejected leads with reasons

| Lead | Class | Location | Reason rejected | Evidence ref |
| --- | --- | --- | --- | --- |
| {{lead}} | {{class_id}} | {{file:line}} | {{control present / unreachable / precondition impossible / duplicate of F-n, with the check performed}} | {{ref}} |

A lead is rejected only on evidence recorded here, never on absence of a quick result.

## 6. Areas not covered

| Area | Why not covered | Risk accepted by | Follow-up |
| --- | --- | --- | --- |
| {{component, class, entry point, environment}} | {{no source / needs device / outside authorisation / time}} | {{name, date}} | {{action and owner, or "none"}} |

## 7. Residual risk statement

{{State plainly what may still be wrong: classes only partially checked, assumptions about
deployment configuration, dependencies not reviewed, findings not yet fixed, and the
conditions under which this report stops being valid (new entry points, dependency change,
configuration change). No claim of absence of vulnerabilities beyond the cells marked
checked, finding, rejected, or not-applicable above.}}

## 8. Evidence chain

| Artefact | Path | SHA-256 | Produced by (exact command) |
| --- | --- | --- | --- |
| Matrix CSV | {{path}} | {{hash}} | {{command}} |
| Entrypoint CSV | {{path}} | {{hash}} | {{command}} |
| Proof of concept F-{{n}} | {{path}} | {{hash}} | {{command}} |
| Tool output / logs | {{path}} | {{hash}} | {{command}} |

- Source state: commit `{{hash}}`, working tree {{clean | diff recorded at path}}.
- Tool versions: {{tool and version for each scanner, fuzzer, compiler, runtime}}.
- Reproduction: {{ordered commands from a clean checkout to each finding result}}.

## 9. Forensics summary

- History reviewed: {{commit range, date range, method}}.
- Secrets or sensitive data in history: {{found, with location and rotation status, or "none found by method X"}}.
- Suspicious or unexplained changes: {{commit, author, explanation, or "none"}}.
- Dependency and build provenance: {{lockfile state, pinning, signature checks, anomalies}}.
- Deleted or renamed security controls: {{detail, or "none found"}}.

## 10. Sceptic sign-off

Sceptic: {{name}}. The sceptic did not author the findings above and checked the following
independently: {{sample of checked cells re-read, rejected leads challenged, proof of
concept rerun, entry-point inventory compared against routes/handlers in source}}.

- Disagreements raised and resolution: {{each item, or "none"}}.
- Cells or entry points the sceptic requires to be reopened: {{list, or "none"}}.
- Sign-off: {{name, date, "gate verdict accepted" or "verdict disputed because ..."}}.

## 11. Done criteria checklist

- [ ] Authorisation recorded in section 1 and all work stayed inside it.
- [ ] Every entry point in scope appears in the inventory with a trust level.
- [ ] Entry point coverage meets the stated minimum; uncovered items listed in section 2.
- [ ] Zero unchecked taxonomy cells, or each unchecked cell listed in section 3 with the
      verdict recorded as INCOMPLETE.
- [ ] Every finding has a local proof of concept, impact, fix, and evidence ref.
- [ ] Every rejected lead has a recorded reason and evidence ref.
- [ ] Every finding, rejected, checked and not-applicable row in both CSV files has a non-empty evidence_ref.
- [ ] Areas not covered and residual risk stated in sections 6 and 7, with risk owners.
- [ ] Evidence chain hashes and commands recorded; reproduction steps rerun once.
- [ ] Forensics summary completed, or marked not applicable with reason.
- [ ] Sceptic sign-off recorded; disagreements resolved or verdict disputed in writing.
- [ ] Gate script output pasted verbatim in section 3 and verdict matches its exit code.

The supplement is `assets/os-ai-coverage.csv` with its `status` and `evidence_ref`
columns filled in. Without `--supplement FILE` or `--no-supplement REASON` the gate
returns INCOMPLETE: a not-assessed row blocks completion, `unavailable` and
`unsupported` pass only with a reason in `evidence_ref` and are printed as named
gaps, and a bundled supplement row missing from the file blocks completion.
