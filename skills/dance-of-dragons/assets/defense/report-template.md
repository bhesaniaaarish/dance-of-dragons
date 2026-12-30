# Security assessment — {{CLIENT}}

**Engagement:** {{ENGAGEMENT}}
**Generated:** {{GENERATED}}
**Started:** {{STARTED}}
**Classification:** Confidential — client and assessor only

---

## 1. Executive summary

<!-- Fill by hand from the table in section 4. Five short paragraphs:
     what we did, what we found, what it means, what to do first, what we
     could not test. No jargon. Every number must match the findings table. -->

Findings by severity: {{COUNTS}}

## 2. Scope and method

<!-- State the enforced scope, the phases run, the gates passed, the limits
     honoured, and what was explicitly out of scope. -->

Phases recorded: {{PHASES}}

## 3. Findings

{{TABLE}}

### 3.1 Correlated paths

<!-- Findings that are individually medium and jointly critical. Describe the
     path as a sequence of validated findings — no exploitation, no payload:
     "valid account without MFA -> role with s3:* -> bucket holding customer
     exports". Severity is path-based: a medium on the only route to the crown
     jewel is a critical, and the report must say so once, clearly. -->

| Path | Findings | Consequence | Priority |
|---|---|---|---|
|  |  |  |  |

## 4. Detail

{{DETAIL}}

## 5. Inventory and coverage

{{INVENTORY}}

## 6. Detection results

<!-- Detection rate, median time to detect, blind spots. Filled by
     report.sh build from evidence/coverage.csv. Give the denominator (tests
     executed) every time you give a rate. If no tests were recorded, the
     placeholder is replaced with one sentence saying so. -->

{{DETECTION_METRICS}}

{{DETECTION_GAPS}}

## 7. Remediation plan

| Priority | Horizon | Finding | Action | Owner | Target date |
|---|---|---|---|---|---|
| P0 | immediate (24h) | | | | |
| P1 | 30 days | | | | |
| P2 | 90 days | | | | |
| P3 | backlog | | | | |

## 8. Evidence and retention

- Evidence manifest: `MANIFEST.sha256`, verify with `scripts/defense/evidence.sh verify`
- Retention: raw evidence is deleted on the date agreed in the contract
- Test accounts and resources: see `teardown-report.md`

## 9. Appendix

- Tool versions: `inventory/tools.jsonl`
- Command timeline: `actions.log`
- Scope decisions: `scope.log`
