# Responsible use and security policy

## What these skills are for

- Assessing infrastructure, applications and identities **you own**, or that a client has
  authorised **in writing**, within a signed scope and rules of engagement.
- Building fuzzing and test harnesses for **source code you control**.

## What they will not do

Both skills stop at the boundary below. This is a design decision, not an unfinished feature.

- No exploit weaponisation, no working exploit payloads, no 0-day development.
- No command-and-control, implants, persistence or lateral-movement tooling.
- No evasion, obfuscation, anti-forensics, log tampering or defence bypass.
- No exfiltration, data staging or bulk collection.
- No denial of service, no load beyond the agreed rate limits.
- No scanning or testing of third parties, however small the request.

## If you are asked to cross that line

Stop, keep the request in the record, and escalate to whoever owns the engagement. A written
scope that says "test everything" does not authorise a system outside the named estate.

## Legal note (India, non-exhaustive)

Unauthorised access, damage and data theft are offences under the Information Technology Act,
2000 (notably sections 43 and 66). Personal data handling is governed by the Digital Personal
Data Protection Act, 2023. A signed authorisation limits civil and criminal exposure; it does
not remove it. Take your own legal advice; this file is not legal advice.

## Reporting a problem in this repository

Open a private security advisory on GitHub rather than a public issue. Include the script
name, the version from `SKILL.md`, and a minimal reproduction. We aim to respond within
seven days.

## Handling of client data

Evidence directories produced by `defense` routinely contain client-confidential material.
Encrypt at rest, keep retention to the agreed period (`references/00-doctrine.md` §6), and
delete on sign-off with the manifest as proof. Never commit an evidence directory to git —
`.gitignore` blocks the default paths, but check before you push.
