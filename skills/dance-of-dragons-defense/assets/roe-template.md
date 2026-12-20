# Rules of engagement

Fill every field. A blank field is a reason to postpone the engagement, not a
detail to sort out later.

## Parties

| Field | Value |
|---|---|
| Client legal entity | |
| Client signatory (name, role) | |
| Assessor entity | |
| Lead assessor | |
| Emergency contact (24x7) | |

## Authorisation

| Field | Value |
|---|---|
| Signed authorisation letter reference | |
| Date signed | |
| Assets the client confirms it owns or controls | |
| Third parties who must also consent (hosting, SaaS) | |

## Scope

| Field | Value |
|---|---|
| In scope (attach the scope.yaml) | |
| Out of scope, explicit | |
| Environments (prod / staging / lab) | |
| Test windows (local time, timezone) | |
| Rate limits (requests per second, concurrency) | |
| Accounts provided (role, count) | |

## Prohibited actions

State clearly which of these apply. Default is: all prohibited.

- [ ] Destructive data changes (delete, update on production records)
- [ ] Denial of service, load testing, resource exhaustion
- [ ] Social engineering of staff
- [ ] Physical access
- [ ] Testing third-party systems reached from scope
- [ ] Retaining personal data beyond the need to prove a finding

## Handling

| Field | Value |
|---|---|
| Where evidence is stored | |
| Encryption at rest | |
| Who may access it | |
| Retention period | |
| Destruction method and date | |
| Personal data: yes/no, and the lawful basis | |

## Reporting

| Field | Value |
|---|---|
| Critical findings: notify within | |
| Daily status channel | |
| Draft report due | |
| Final report due | |
| Re-test included? | |

## Pre-flight checklist

Tick every line before the first command runs. An unticked line is a conversation
with the client signatory, not a risk you accept on their behalf.

- [ ] Signed authorisation, and the signatory verified as the owner of *each* asset
- [ ] Exact asset list attached; nothing reached from scope assumed in scope
- [ ] Window and blackout dates agreed, in writing, with timezone
- [ ] Destructive / DoS / social engineering / physical: a yes or no for each, recorded
- [ ] Third parties (hosting, SaaS, payment processor) notified or explicitly excluded
- [ ] Rate limits agreed and written into `limits:` in `scope.yaml`
- [ ] Source IP addresses declared to the client, and their monitoring team told
- [ ] SOC contact, escalation path and 24x7 number tested
- [ ] Stop-work conditions agreed, including who may call them and how
- [ ] Data handling, retention and deletion dates agreed
- [ ] Distribution list for findings, drafts and the final report
- [ ] NDA and insurance certificate on file
- [ ] Safe-harbour language agreed if the client's counsel requires it

## Signatures

Client: ______________________  Date: __________

Assessor: ____________________  Date: __________
