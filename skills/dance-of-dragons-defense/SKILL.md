---
name: dance-of-dragons-defense
description: Repeatable, reversible, evidence-grade security assessment harness for estates you own or are authorised in writing to test. Use when scoping an engagement, enforcing scope, building a disposable lab with proven rollback, capturing telemetry, inventorying assets and identities, validating findings without exploitation, deduplicating and scoring results, producing an evidence bundle and report, and restoring the environment afterwards. Covers a rules-of-engagement pre-flight checklist, scope enforcement, snapshot and rollback, logging, asset and IAM inventory, cloud and Kubernetes posture review, CI/CD and supply-chain checks, application and API review, detection validation with a coverage matrix and gap owners, evidence handling, vendor advisories, client debriefs, compliance mapping, time burn-down and teardown. Ships runnable scripts and templates. No exploit weaponisation, no command and control, no evasion, no persistence, no exfiltration, no anti-forensics.
license: MIT
version: 2.0.0
---

# dance-of-dragons-defense

A harness makes a surface **exercisable, observable, reversible and safe**. This skill is the
harness for an authorised assessment: it turns a rules-of-engagement document into an
executable scope file, a lab you can roll back, a log that proves what you did, findings that
are deduplicated and scored, and a report a third party can verify without rerunning anything.

## Non-goals

State these to whoever asks you to go further:

- no exploit weaponisation, no working payloads, no 0-day development;
- no command and control, implants, persistence or lateral movement;
- no evasion, obfuscation, log tampering or defence bypass;
- no exfiltration, staging or bulk collection;
- no denial of service or traffic beyond the agreed rate.

Validation in this skill means **proving a finding is real without exploiting it** — see
`references/03-validation.md` for the read-only techniques that get you there.

These non-goals are enforced, not just stated. `assets/tool-denylist.txt` names the refused
tool classes — exploitation frameworks, command-and-control, credential theft and password
cracking — and `scripts/selftest.sh` fails if any of them is ever added to an install group.
The optional tools the harness *does* drive are catalogued in
`references/13-defensive-tooling.md`: posture, detection, cloud baselines, vulnerability
detection, hardening and PII handling.

## Start in six commands

```bash
scripts/doctor.sh                                  # required vs optional tooling
scripts/scope-init.sh acme 2026-q1                 # scope.yaml from template
$EDITOR scope.yaml                                 # fill allow, deny, windows, limits
scripts/scope.py --scope scope.yaml validate       # schema, wildcards, private ranges
scripts/lab.sh snapshot web && scripts/lab.sh restore web   # prove rollback once
scripts/checkpoint.sh init && scripts/telemetry.sh start
```

The two gates below are enforced in code, not etiquette:

| Gate | Check | Blocks |
|---|---|---|
| G1 scope valid | `scope.py --scope scope.yaml validate` exits 0 | every command that touches a target |
| G2 rollback proven | `lab.sh restore <name>` recorded in `checkpoint.json` | any change to a lab asset |

## Router

| Task | Open |
|---|---|
| Authorisation, RoE, data handling, retention, law, ethics | `references/00-doctrine.md` |
| Scope file, guard, lab, telemetry, checkpoints, time burn-down | `references/01-foundation.md` |
| Passive OSINT, active discovery, asset and endpoint inventory | `references/02-discovery.md` |
| Proving a finding without exploitation, evidence sufficiency | `references/03-validation.md` |
| Cloud posture, IAM graph, logging coverage (AWS, Azure, GCP) | `references/04-cloud-identity.md` |
| Containers, Kubernetes, CI/CD, supply chain, SBOM, secrets | `references/05-containers-cicd.md` |
| Web, API, auth matrix, rate limits, OWASP mapping | `references/06-appsec.md` |
| Detection validation, purple-team runs, ATT&CK mapping, MTTD, coverage matrix, gap owners | `references/07-detection-validation.md` |
| Evidence bundle, chain of custody, finding schema, report, advisory, debrief | `references/08-evidence-report.md` |
| Teardown, credential rotation, artefact purge, sign-off | `references/09-cleanup.md` |
| Tool inventory, pinned versions, install groups | `references/10-tooling.md` |
| Compliance mapping (ISO 27001, SOC 2, PCI DSS, NIST CSF, India) | `references/11-compliance.md` |
| When a script fails | `references/12-troubleshooting.md` |
| Defensive tool catalogue: posture, detection, cloud, vuln, hardening, privacy | `references/13-defensive-tooling.md` |
| "What am I even looking at?" | `assets/asset-selector.md` |
| Detection coverage matrix, per-test rows and gap owners | `assets/purple-coverage.csv` |
| Which ATT&CK techniques this skill may test, and where | `assets/mitre-map.csv` |
| Vendor advisory, client debrief | `assets/advisory-template.md`, `assets/debrief-template.md` |

## Command reference

Every script takes `--help`, is idempotent, and appends JSONL to `$EVIDENCE_DIR/actions.log`.

| Command | Does |
|---|---|
| `scripts/doctor.sh` | Reports host readiness; exit 0 when required tools exist |
| `scripts/scope-init.sh <client> <engagement>` | Writes `scope.yaml` from the template, refuses to overwrite |
| `scripts/scope.py --scope F validate` | Schema and sanity checks on the scope file |
| `scripts/scope.py --scope F check T...` | Allow/deny per target, JSON out, exit 10 if any denied |
| `scripts/scope.py --scope F filter` | Reads targets on stdin, prints only allowed ones |
| `scripts/scope-guard.sh check T...` | Same, with logging into the evidence directory |
| `scripts/scope-guard.sh exec -- CMD...` | Runs CMD only if every `$SCOPE_TARGETS` entry is allowed |
| `scripts/lab.sh snapshot\|restore\|list\|drop NAME` | Container lab lifecycle with verified rollback |
| `scripts/telemetry.sh start\|stop\|status` | pcap, journal slice and action log capture |
| `scripts/evidence.sh record <event> [k=v...]` | Structured event into `actions.log` |
| `scripts/evidence.sh hash\|verify\|bundle` | Manifest, verification, sealed tarball |
| `scripts/inventory.sh hosts\|ports\|endpoints\|identities` | JSONL inventory under `inventory/` |
| `scripts/finding.sh new\|list\|show\|update\|close` | Finding lifecycle, schema-validated |
| `scripts/dedupe.py` | Collapses duplicate findings by fingerprint |
| `scripts/score.py` | CVSS v3.1 base score plus business-impact priority |
| `scripts/coverage.sh record\|summary\|gaps` | Detection coverage matrix, rate, median MTTD, gap owners |
| `scripts/report.sh init\|build` | Engagement tree and Markdown report |
| `scripts/checkpoint.sh init\|phase\|status\|require` | Phase record and time burn-down |
| `scripts/cleanup.sh [--apply]` | Teardown checklist; dry-run by default |
| `scripts/selftest.sh` | End-to-end exercise in a throwaway directory |
| `scripts/install.sh --profile <group>` | Pinned, dry-runnable tool install by group |

## The harness contract

| Property | How this skill provides it |
|---|---|
| Scoped | `scope.yaml` is the only source of truth; `scope-guard.sh` is the only way to run a command against a target |
| Isolated | disposable container or VM per asset, snapshot before every phase |
| Instrumented | pcap, journal slice, proxy flows, `actions.log` for every command |
| Mapped | `inventory/` holds hosts, ports, endpoints and identities as JSONL |
| Artefacted | each finding carries a minimal repro and the evidence that proves it |
| Seeded | prior findings, wordlists and harvested endpoints feed the next phase |
| Repeatable | `checkpoint.json` plus the scripts re-run the whole engagement in under a minute of setup |

## Phase model

```
authorise ─> baseline ─> discover ─> validate ─> evidence ─> report ─> restore
    G1          G2          │            │            │          │         │
                            └── inventory ┘            └─ dedupe ─┘         │
                                                          score             └─ sign-off
```

Each phase is `checkpoint.sh phase <name>`; `checkpoint.sh status` prints elapsed time
against the engagement window and the remaining phases. Burn-down is a feature: an
engagement that runs out of time in `validate` must not silently skip `restore`.

## Definition of done

An engagement is finished only when all eleven are true.

- [ ] `scope.yaml` validated and archived in the evidence directory
- [ ] `checkpoint.json` shows every phase, with `restore` last
- [ ] every target touched appears in `inventory/` and in `scope.log`
- [ ] every finding has `finding.json` passing schema validation, a repro, and evidence
- [ ] `dedupe.py --apply` run; duplicate count recorded
- [ ] every open finding scored by `score.py`, with a priority and an owner
- [ ] `coverage.csv` complete, with a gap owner against every missed or untested row
- [ ] `coverage.sh summary` numbers pasted into the report by `report.sh build`
- [ ] `evidence.sh hash` written after the last change, then `evidence.sh verify` clean
- [ ] `report.md` built from the findings tree, executive summary reviewed for claim/evidence parity
- [ ] debrief held with the client's technical owners, actions and owners recorded
- [ ] `cleanup.sh --apply` run, teardown report signed
- [ ] credentials issued for the engagement rotated or revoked, recorded in `actions.log`
- [ ] retention date agreed and written into `report.md` and `checkpoint.json`

## Anti-patterns

| Anti-pattern | Why it hurts | Do instead |
|---|---|---|
| Scanning before the scope file exists | one out-of-scope packet invalidates the engagement | `scope-init.sh` first, always |
| "We'll roll back if we need to" | rollback that was never tested is a hope | `lab.sh restore` once, recorded |
| Root-causing the 40th copy of one finding | burns the budget on the same defect | `dedupe.py` before triage |
| Findings without evidence | unverifiable, often wrong | `finding.sh new` creates the repro dir |
| Report written from memory | claims drift from evidence | `report.sh build` from the tree |
| Leaving the lab running | cost, exposure, and a false "clean" claim | `cleanup.sh` is part of done |
| Wildcard scope (`*`) | unauthorised by construction | enumerate; `scope.py validate` warns |
