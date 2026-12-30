# 08 — Evidence and report

Purpose: turn a directory of artefacts into something a third party can verify, and a report
that never claims more than the evidence supports.

## 1. The evidence bundle

```
evidence/
  authorisation.pdf          signed scope document
  scope.yaml                 the enforced scope
  scope.log                  every guard decision, JSONL
  actions.log                every command, JSONL
  telemetry/                 pcap, journal, http flows
  inventory/                 hosts, ports, endpoints, identities, sbom
  detections/                per-test queries and results
  findings/F-000N/           finding.json, repro/, notes.md, shots/
  checkpoint.json            phases, gates, window
  report.md                  generated
  MANIFEST.sha256            hashes of everything above
```

`evidence.sh hash` writes the manifest last, excluding itself. `evidence.sh verify` recomputes
and reports drift — a modified file after hashing is a chain-of-custody event and must be
explained in `actions.log`.

## 2. Chain of custody

| Rule | Why |
|---|---|
| Hash at each phase boundary, not once at the end | narrows when a change happened |
| One writer | two people editing the same evidence tree destroys attribution |
| Never edit an artefact; add a note | edits break hashes and trust |
| Timestamps in UTC ISO 8601 | no ambiguity across timezones |
| Redact secrets at capture time | redaction later leaves them in the original |
| Encrypt at rest | the bundle contains client-confidential material |

`evidence.sh bundle` produces `evidence-<engagement>-<ts>.tar.gz` plus the manifest, so the
recipient can verify before opening.

## 3. The finding schema

`assets/defense/finding.schema.json` is the contract. Required fields:

| Field | Type | Notes |
|---|---|---|
| `id` | string | `F-0001`, assigned by `finding.sh` |
| `title` | string | imperative, specific, no severity in the title |
| `asset` | string | the host, endpoint, or identity affected |
| `category` | string | framework code, e.g. `api1-bola`, `iam-mfa` |
| `severity` | enum | `critical`, `high`, `medium`, `low`, `info` |
| `status` | enum | `open`, `fixed`, `accepted`, `false-positive`, `duplicate` |
| `summary` | string | three sentences: what, so what, what now |
| `impact` | string | per `defense-03-validation.md` §5 |
| `evidence` | array | relative paths inside the finding directory |
| `remediation` | string | specific, actionable, with the standard reference |
| `cvss` | string | optional CVSS v3.1 vector |
| `references` | array | standards, vendor docs, advisories |
| `discovered` | string | UTC ISO 8601 |
| `owner` | string | who fixes it, if known |
| `duplicates` | array | ids collapsed into this one |

`finding.sh` validates on write and refuses a finding with no evidence path.

## 4. Deduplication

`dedupe.py` fingerprints `sha256(normalise(title) + asset + category)`. Two findings with the
same fingerprint are one finding. On `--apply` it:

1. keeps the earliest id as canonical;
2. appends the others to `duplicates`;
3. marks the others `status: duplicate` with `duplicate_of`;
4. writes a summary line into `actions.log`.

Run it after every triage session, never after the report is written.

## 5. Scoring

`score.py` computes the CVSS v3.1 base score from the vector and derives a priority from
severity plus business context:

| Priority | Rule |
|---|---|
| P0 | critical, internet-facing, or on a regulated data path — fix today |
| P1 | high, or critical with a strong precondition — fix this sprint |
| P2 | medium — fix this quarter |
| P3 | low — backlog |
| P4 | info — no action, record only |

Business context comes from `score.py --context` (a small JSON with `internet_facing`,
`regulated`, `customer_data`, `crown_jewel`). The same CVSS 7.5 becomes P1 or P2 depending on
it, and the report says which context was used.

## 6. Report structure

`assets/defense/report-template.md`, rendered by `report.sh build`:

1. **Cover** — client, engagement, window, classification, version.
2. **Executive summary** — one page, no jargon, five sections: what we did, what we found,
   what it means, what to do first, what we could not test.
3. **Scope and method** — what was in scope, what was not, gates passed, limits honoured.
4. **Findings by priority** — table, then one page per P0/P1.
5. **Detection results** — rendered from `evidence/coverage.csv`: tests recorded, tests
   executed, detection rate with its denominator, median MTTD, and the gap table with an
   owner against every row. With no coverage file the section says detection was not
   assessed, in one sentence, rather than leaving a blank.
6. **Remediation plan** — ordered by horizon (immediate / 30 days / 90 days / backlog),
   with owners and target dates left blank for the client.
7. **Evidence index** — manifest hash, file list, retention date.
8. **Appendix** — tool versions, test accounts, timeline of commands.

## 6a. Companion documents

Two shorter documents come out of the same evidence tree, and both are worth more than
another appendix:

| Document | Template | When |
|---|---|---|
| Vendor advisory | `assets/defense/advisory-template.md` | the finding belongs to a vendor or an open-source project, not the client |
| Client debrief | `assets/defense/debrief-template.md` | 30-45 minutes with the client's technical owners, after the report is sent |

The advisory describes the defect, the root cause at `file:line`, a minimal reproduction
and the fix. It carries no working payload: the reproduction proves the bug, and a
weaponised exploit is not this skill's output. The coordination window, the publication
date and the client's approval all belong in its timeline table.

The debrief is a conversation with an agenda, not a second report. It has one section the
report cannot replace: *what you did not see*, with a gap owner and a target date against
each blind spot from the coverage matrix.

## 7. Writing rules

- One claim per sentence; every claim has a pointer to a file in the bundle.
- Numbers with units and dates. "About 40 hosts" is not evidence; "37 hosts, listed in
  `inventory/hosts.jsonl`" is.
- Severity is a decision, not a feeling: show the CVSS vector or the rubric row.
- Never name a person as the cause. Name the control that failed.
- Never include a working payload, a credential, or personal data. Reference the file.
- The executive summary must be readable by someone who will not read section 4.

## 8. Verification before sending

```bash
scripts/defense/dedupe.py --check
scripts/defense/coverage.sh summary
scripts/defense/report.sh build
scripts/defense/evidence.sh hash
scripts/defense/evidence.sh verify
grep -rn "TBD\|placeholder\|lorem" evidence/report.md && echo "unfinished text in report"
grep -n "{{" evidence/report.md && echo "unfilled placeholder in report"
```

Then read the executive summary against the findings table: every number must match, every
"critical" must have a P0 row, and every "we could not test" must be listed in scope.

## 9. Retention and deletion

Write the agreed retention date into `report.md` and `checkpoint.json`. At expiry, delete the
bundle, keep the report and the manifest, and record the deletion with its hash in
`actions.log`. Deleting evidence early is a contract breach; keeping it late is a liability.
