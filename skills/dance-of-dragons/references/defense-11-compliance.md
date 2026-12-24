# 11 — Compliance mapping

Purpose: connect each finding to the control it violates, so remediation can be tracked where
the client already tracks controls.

## 1. Why map at all

A finding written as "missing MFA" gets argued about. The same finding mapped to a named
control in the client's framework gets fixed, because it now has an owner and an audit
consequence. Map once, in `finding.json:references`, using a stable id.

## 2. Mapping table

| Finding category | ISO 27001:2022 | SOC 2 | PCI DSS 4.0 | NIST CSF 2.0 | India |
|---|---|---|---|---|---|
| Missing MFA on privileged access | A.8.5 | CC6.1 | 8.4.2 | PR.AA-03 | RBI Cyber Security Framework §6 |
| Excess privilege / wildcard IAM | A.8.2 | CC6.3 | 7.2.1 | PR.AA-05 | SEBI CSCRF |
| Public storage bucket | A.8.12 | CC6.1 | 3.4.1 | PR.DS-01 | DPDP Act 2023 s.8 |
| Unpatched internet-facing service | A.8.8 | CC7.1 | 6.3.3 | ID.RA-01 | CERT-In directions (6h reporting) |
| Missing audit logging | A.8.15 | CC7.2 | 10.2.1 | DE.AE-03 | RBI CSF §9 |
| No network segmentation | A.8.22 | CC6.6 | 1.3.1 | PR.IR-01 | — |
| Secrets in source | A.8.24 | CC6.1 | 8.6.1 | PR.DS-01 | DPDP Act 2023 |
| Weak TLS | A.8.24 | CC6.7 | 4.2.1 | PR.DS-02 | RBI CSF |
| No detection for identity attacks | A.8.16 | CC7.2 | 10.4.1 | DE.CM-01 | RBI CSF §9 |
| Unreviewed CI/CD change path | A.8.32 | CC8.1 | 6.5.1 | PR.PS-01 | SEBI CSCRF |
| Missing incident response test | A.5.24 | CC7.3 | 12.10.2 | RS.MA-01 | RBI CSF §10 |

Ids change between framework versions. Store the version alongside the id, e.g.
`iso27001:2022:A.8.5`.

## 3. Regulatory notes (India)

| Instrument | Relevance to an assessment |
|---|---|
| Information Technology Act, 2000 | ss. 43, 66 — unauthorised access and damage; authorisation is your defence |
| Digital Personal Data Protection Act, 2023 | personal data handling, breach notification to the Data Protection Board |
| CERT-In directions (2022) | incident reporting within 6 hours, log retention 180 days in India |
| RBI Cyber Security Framework | controls for regulated financial entities, annual assessment |
| SEBI CSCRF | cyber security and cyber resilience framework for securities market participants |
| DPDP + sector rules | retention, purpose limitation, consent — affects your evidence handling too |

A finding about log retention shorter than 180 days is a compliance finding in India, not just
a detection gap. Say so explicitly.

## 4. Writing it into the finding

```json
{
  "references": [
    "iso27001:2022:A.8.5",
    "soc2:CC6.1",
    "pci-dss:4.0:8.4.2",
    "nist-csf:2.0:PR.AA-03"
  ]
}
```

Rules:

1. Two to four mappings. More is noise.
2. Never map to a control you have not read. A wrong mapping damages the report's credibility
   more than a missing one.
3. Mapping is not a severity. A PCI violation in a non-card environment is not automatically
   high.
4. If the client has its own control library, map to that instead and keep the standard ids as
   a secondary column.

## 5. Scope and compliance

Compliance work is not the same as testing. An assessment finds issues; an audit opines. Do
not write "this makes you PCI compliant" or "non-compliant" — write "this finding relates to
requirement 8.4.2, which the QSA will assess".

## 6. Anti-patterns

- Mapping every finding to every framework. It reads as padding.
- Quoting a clause number you have not verified against the current standard text.
- Using compliance language in the executive summary. Executives need impact, auditors need
  ids; keep them in their sections.
