# Advisory — {{COMPONENT}} {{BUG_CLASS}} in {{FUNCTION}}

<!-- Use this when a finding belongs to a vendor or an open-source project rather
     than to the client's own estate. One advisory per root cause, not per host.
     Describe the defect and the fix. Never ship a working payload: the minimal
     reproduction proves the bug, a weaponised exploit is not this skill's job. -->

**Advisory ID:** {{ID}}
**Reported:** {{REPORTED}}
**Last updated:** {{UPDATED}}
**Reporter:** {{REPORTER}}
**Classification:** {{CLASSIFICATION}}

## Summary

One paragraph: what the component does, what it fails to do, and what an attacker
gains. No severity adjectives in this paragraph — the vectors below carry that.

| Field | Value |
|---|---|
| Component and version | |
| CWE | CWE-### |
| CVSS v3.1 vector | `AV:_/AC:_/PR:_/UI:_/S:_/C:_/I:_/A:_` |
| CVSS v3.1 base score | |
| Attack surface | network / adjacent / local / physical |
| Authentication required | none / low privilege / high privilege |

## Affected versions

| Version range | Affected | Notes |
|---|---|---|
| | yes / no | |

## Fixed in

| Version | Date | Reference |
|---|---|---|
| | | |

## Root cause

`file:line` — the missing check, in one sentence. Quote the smallest snippet that
shows the defect. No more than ten lines.

## Reproduction

Numbered steps from a stock install to the observable defect. Include the exact
version, the platform, and the configuration the reproduction assumes. Another
engineer must be able to follow it without asking a question.

1.
2.
3.

**Observed:** what the component does.
**Expected:** what it should do, and the standard that says so.

## Evidence

| Artefact | Path or reference |
|---|---|
| Request/response or input | `evidence/` |
| Crash or error output | `evidence/` |
| Debugger or trace excerpt | `evidence/` |
| Recorded command log | `evidence/actions.log` |

## Impact

State the consequence in the client's terms, then the conditions that make it
reachable. If impact depends on a precondition you could not verify, say so here
rather than in a footnote.

## Mitigation

What to do before the vendor ships a fix: configuration, WAF or gateway rule,
feature disable, compensating control. Mark which of these you actually tested.

## Disclosure timeline

| Date | Event |
|---|---|
| | Reported to vendor |
| | Acknowledged |
| | Fix released |
| | Advisory published |

Default coordination window: 90 days from acknowledgement, or 120 from report if
the vendor never acknowledges. The client's legal contact approves publication
before the date is announced. Never publish a detail the fix does not yet cover.

## Credits and references

- Reporter:
- Vendor acknowledgement:
- Related CVE / advisory:
- Standards: CWE-###, OWASP ###, vendor documentation
