# 13 — Defensive tooling catalogue

Purpose: the optional tools this harness can drive, what each one is for, and the half of the
work it serves. Every tool here is read-only assessment, detection content, or remediation
applied under change control. None exploits, delivers a payload, steals a credential or cracks
one. The refused classes are named in `assets/tool-denylist.txt` and enforced by
`scripts/selftest.sh`; a tool that is not in a group is not run.

Install a group with `scripts/install.sh --profile <group>`. Groups are additive and every
entry is pinned or points at its source, per the rules in `10-tooling.md`.

## 1. External posture — group `posture`

Supports discovery (`02-discovery.md`): the attack surface a stranger sees before any access.

| Tool | What it measures | Stays |
|---|---|---|
| checkdmarc | SPF, DKIM and DMARC alignment for a domain | a DNS/TXT read |
| dnstwist | lookalike and likely-phishing domains around a brand | passive permutation + resolve |
| zlint | X.509 certificate conformance against CA/Browser rules | a static lint of a presented cert |
| Zonemaster | DNS delegation and zone health | authoritative lookups only |

A finding here is a posture gap (missing DMARC enforcement, a registrable lookalike), not a
target. An out-of-scope lookalike is reported, never touched.

## 2. Detection engineering and validation — group `detection`

Supports detection validation (`07-detection-validation.md`): can the blue team see it, and
how fast. These provide the rules and the benign tests; they do not provide the attack.

| Tool | Role | Stays |
|---|---|---|
| Suricata | evaluate network traffic against IDS rules | detection, not prevention actions |
| YARA | match files against signatures | read and classify |
| yarGen | generate YARA rules from a labelled corpus | authoring, run on owned samples |
| Loki | scan hosts for IOCs and YARA hits | read-only indicators of compromise |
| Elastic detection-rules | SIEM detection content to load and measure coverage against | rules, not response |
| LOLDrivers | feed of known-vulnerable drivers for detection and blocklists | an IOC list |
| GuardDuty Tester | generate benign findings to confirm AWS GuardDuty fires | benign, sandbox account only |

Every test run through these is an entry in the coverage matrix with a gap owner. A test that
cannot be run non-destructively is written up as "not tested, by design".

## 3. Cloud and SaaS posture — group `cloud-posture`

Supports cloud and identity review (`04-cloud-identity.md`).

| Tool | What it assesses | Stays |
|---|---|---|
| ScubaGoggles | CISA secure-configuration baseline for Microsoft 365 and Google Workspace | read of tenant config |
| Maester | Microsoft 365 security configuration tests | read-only assertions |

These run under the engagement's read-only role. A failed baseline is a configuration finding
with a remediation, scored like any other.

## 4. Host vulnerability — group `vuln`

Supports finding validation (`03-validation.md`).

| Tool | What it does | Stays |
|---|---|---|
| Vuls | agentless scan of installed packages against advisories | inventory and match, no exploit |

Vuls states that a version is affected. Confirming reachability and impact is the read-only
validation work in `03-validation.md`, not an exploit.

## 5. Remediation — group `hardening`

| Tool | What it does | Stays |
|---|---|---|
| ansible-hardening | apply CIS/STIG OS hardening roles | lab, or production under written change approval |

Hardening changes state, so it runs only in the disposable lab or with an approved change
window and a rollback ready. It is remediation guidance, never run blind against production.

## 6. Data protection — group `privacy`

Supports the data-handling terms in `00-doctrine.md`.

| Tool | What it does | Stays |
|---|---|---|
| Presidio | detect and anonymise PII in collected evidence | protects data you already hold |

If a scan surfaces personal data, Presidio redacts it in the evidence bundle. It reduces what
you retain; it never gathers more.

## 7. Rules

1. A tool earns a place only by serving a reference above. No reference, no group entry.
2. Detection tooling stays in detection mode: rules evaluated, traffic read, files classified.
   Prevention or response actions are the client's to take, not this harness's.
3. The denylist in `assets/tool-denylist.txt` is checked on every self-test. Exploitation,
   command-and-control, credential theft and cracking tools are refused by name.
4. Everything here obeys the scope guard. A tool that reads a domain or tenant still runs only
   against assets the authorisation names.
