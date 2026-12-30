# 03 — Validation

Purpose: prove a finding is real without exploiting it. This is the line this skill holds:
you validate, you do not weaponise.

## 1. What "validated" means

A finding is validated when an independent person, given only the evidence directory, can
reach the same conclusion without repeating anything destructive. That means:

1. a reproducible request, config export, or read-only check;
2. the observed response, saved verbatim;
3. the expected secure behaviour, cited to a standard or the vendor's own documentation;
4. a statement of impact that stops at what the evidence supports.

## 2. The validation ladder

Stop at the first rung that proves the point.

| Rung | Technique | Example | Risk |
|---|---|---|---|
| 1 | Version and patch check | banner or package version vs vendor advisory | none |
| 2 | Configuration review | exported policy, IaC, Helm values | none |
| 3 | Header and response inspection | missing `Content-Security-Policy`, `Set-Cookie` without `Secure` | none |
| 4 | Behavioural probe, read-only | `GET` on an endpoint that should require auth | low |
| 5 | Controlled single request | one request with a benign marker to prove reflection or SSRF to a host you control | low, needs agreement |
| 6 | Authenticated authorisation test | user A requests user B's object id | low, needs test accounts |
| 7 | Multi-step business-logic walk | the sequence that bypasses a control | medium, needs agreement and a stop rule |

Rungs 5–7 need written agreement on rate, timing and stop conditions. Rung 7 needs a
second person watching.

## 3. Techniques that prove without exploiting

| Class | Read-only proof |
|---|---|
| Missing auth | compare unauthenticated vs authenticated response for the same request |
| Broken object authorisation | two test accounts, one object, swap the id, compare |
| Injection | a payload that changes *behaviour* observably (error, timing, boolean) but does not extract data |
| SSRF | point at a host you control and log the inbound request; do not pivot |
| XSS | a marker string that appears unencoded; do not build a hook |
| Misconfiguration | the config itself, plus the vendor doc that says otherwise |
| Exposed secret | location, redacted prefix, and the fact it is live if verifiable without use — never use it |
| Outdated component | version plus advisory, plus whether the vulnerable code path is reachable |
| Cloud exposure | the policy document and an unauthenticated request returning a non-sensitive object |
| Weak TLS | `openssl s_client` output and the protocol/cipher matrix |

## 4. Evidence sufficiency per severity

| Severity | Minimum evidence |
|---|---|
| Critical | full request/response pair, config or policy, impact statement, and a named affected asset with business context |
| High | request/response or config export, plus the control that should have prevented it |
| Medium | config or version evidence, plus the reachability argument |
| Low | observation plus the standard it violates |
| Info | observation only |

If you cannot reach the row for the severity you want, the severity is lower.

## 5. Writing the impact statement

Three sentences, in this order:

1. **What an attacker with what access can do.** Be specific about the precondition.
2. **What they get.** Data class, blast radius, number of records or accounts, if known.
3. **What stops them today.** Usually nothing — say so plainly rather than inflating.

Never write "could lead to full compromise" without a chain you have evidence for.

## 6. What not to do

- Do not demonstrate data extraction to prove an injection. Behaviour change is enough.
- Do not establish persistence, create accounts, or modify records to prove write access.
  A `PUT` that returns 403 vs 200 on a canary object you created is enough.
- Do not use a discovered credential, even to "confirm it works". Report location and liveness
  by inspection.
- Do not chain findings into an exploit path in the report. Describe the chain, mark it
  unproven, and let the client's remediation break the first link.
- Do not test availability. No floods, no large payloads, no resource exhaustion.

## 7. Recording the result

```bash
scripts/defense/finding.sh new --title "Object authorisation missing on /v1/invoices/{id}" \
  --asset api.acme.test --category access-control --severity high
# writes evidence/findings/F-0001/finding.json and repro/
```

Put the request/response in `repro/`, the reasoning in `notes.md`, and reference the exact
files in `finding.json:evidence`. `report.sh build` refuses to render a finding with an empty
evidence list.
