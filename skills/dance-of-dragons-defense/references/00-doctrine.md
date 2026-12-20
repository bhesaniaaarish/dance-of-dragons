# 00 — Doctrine

Purpose: what authorises the work, what constrains it, and how to behave when the two
disagree. Read before the first command of any engagement.

## 1. Authorisation is a document, not a conversation

You need, before anything runs:

| Item | Why | Where it lands |
|---|---|---|
| Signed authorisation letter | proves the client can authorise the assets | `evidence/authorisation.pdf` |
| Named legal entity and signatory | a Slack "go ahead" is not a signatory | `scope.yaml: client` |
| Scope list: hosts, CIDRs, URLs, accounts, tenants | the guard enforces exactly this | `scope.yaml: allow` |
| Explicit exclusions | third-party SaaS, shared infra, production data stores | `scope.yaml: deny` |
| Test windows and rate limits | avoids collateral outage | `scope.yaml: windows`, `limits` |
| Emergency contact and stop procedure | someone must be reachable at 03:00 | `scope.yaml: contacts` |
| Data handling and retention terms | what you may copy and for how long | `scope.yaml: data` |

If any row is missing, the engagement has not started. Write the gap into `checkpoint.json`
notes and wait.

## 2. Scope discipline

- The guard is the only path to a target: `scope-guard.sh exec -- <cmd>`.
- Deny wins over allow. Always.
- A CIDR in scope authorises the addresses, not the services on them that belong to someone
  else (shared hosting, CDN edges, cloud provider infrastructure).
- A URL in scope authorises that origin, not every host it links to or redirects to.
- Subdomains are not implied. `*.acme.test` is written explicitly or it is out of scope.
- Out-of-scope discovery is a report item, not a target: note it, do not touch it.

## 3. Proportion

| Situation | Response |
|---|---|
| A test could plausibly cause outage | schedule it, get written agreement, have a rollback ready |
| A finding suggests active compromise by a third party | stop, notify the client contact immediately, do not investigate further without instruction |
| You find personal data | stop copying, record the fact, notify, follow the retention terms |
| You find evidence of a crime | preserve, do not alter, notify the client and their counsel |
| The client asks you to test something out of scope | decline in writing, escalate, continue in scope |

## 4. Ten rules

1. The harness is the deliverable. A finding you cannot reproduce is a rumour.
2. Determinism beats speed. A slow, flake-free harness beats a fast, noisy one.
3. Instrumentation first. If it is not logged, it did not happen.
4. One identity per harness. Never a human's SSO session.
5. Snapshot before every phase. Rollback is a command, not a rescue.
6. Coverage is a map, not a trophy. Unreached surface is a follow-up item.
7. Triage is a funnel: dedupe, classify, prioritise, then root-cause one instance.
8. Evidence beats assertion. Hash it, date it, name it.
9. Time is a constraint, not a resource. Burn-down every phase.
10. Leave it cleaner than you found it. Teardown is part of the work, not after it.

## 5. Communication

- One channel for the engagement, logged, with the client's named contact.
- Daily two-line status: what ran, what changed, what is blocked.
- Critical findings go out the same day, by voice, then in writing. Never let a critical sit
  in a draft report for a week.
- Never send raw evidence by email. Send a link to the sealed bundle and the manifest hash.

## 6. Data handling and retention

| Class | Examples | Handling |
|---|---|---|
| Engagement metadata | scope, timings, hostnames | may be kept for the report |
| Configuration evidence | headers, policy exports, screenshots | encrypted at rest, retention per contract |
| Personal data | names, emails, IDs, tokens | minimise, never copy beyond need, delete at sign-off |
| Secrets found | keys, passwords, session tokens | record the location and a redacted prefix only; never store the value |
| Packet captures | pcap | may contain everything; treat as highest class |

Default retention if the contract is silent: delete raw evidence 30 days after report
acceptance, keep the report and the manifest. Record the chosen date in `checkpoint.json`.

## 7. Legal note

This skill does not give legal advice. In India the relevant statutes include the Information
Technology Act, 2000 (sections 43, 66) and the Digital Personal Data Protection Act, 2023. In
the EU, GDPR constrains what you may copy of personal data even with authorisation. Take
advice from the client's counsel; keep the authorisation letter with the evidence.

## 8. Stop conditions

Stop the engagement, write the reason into `actions.log`, and call the contact when:

- a command would touch a host the guard denies;
- the lab cannot be restored;
- you are asked to test beyond scope;
- you would need to modify production data to prove a finding;
- a critical finding implies live compromise;
- the engagement window closes mid-phase.
