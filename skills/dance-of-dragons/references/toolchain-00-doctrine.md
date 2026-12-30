# 00 — Doctrine

The toolchain module exists because a capable agent with thirty tools is dangerous in exactly
proportion to how capable it is. The tools are the easy part. This page is the part that decides
whether the engagement is defensible.

## 1. What authorisation actually means

Four artefacts, all four required, none substitutable:

1. **A signed rules-of-engagement document** naming the client, the assets, the windows, the
   impact ceiling and the signatory. The RoE template is bundled
   (`assets/defense/roe-template.md`).
2. **A scope file** that encodes those assets machine-readably and validates clean.
3. **A named operator** who is accountable for every run, recorded per run in the ledger.
4. **A gate** open for the class of tool being used (see §3).

A bug bounty policy is not an RoE. A pentest contract without an asset list is not a scope. A
verbal "go ahead" from a colleague is neither. If any of the four is missing, the tool does not
run, and the report says why.

**India.** The Information Technology Act, 2000 (s.43, s.66) and the Digital Personal Data
Protection Act, 2023 apply to this work. Authorisation is a document, not an intention, and
personal data collected during a test is regulated data. Outside India, the same shape holds under
CFAA (US), the Computer Misuse Act (UK) and equivalent statutes. This is not legal advice; get a
lawyer to read the RoE before the first engagement.

## 2. Tiers

| Tier | Meaning | Consequence |
|---|---|---|
| `core` | installs from public sources, no commercial licence | the doctor checks the source is materialised |
| `licensed` | needs a commercial seat you already hold (Burp Pro, IDA Pro, Binary Ninja, ARTEX deployment) | `tool-run.sh` refuses without `DOD_<SLUG>_LICENCE` |
| `api` | needs a third-party key with its own quota and terms (Shodan, VirusTotal) | `tool-run.sh` refuses without `DOD_<SLUG>_KEY`; the key is never logged |
| `skills` | a prompt bundle, nothing to run | reviewed by hand and by SkillSpector before loading |

A licence is not a scope. Holding an IDA Pro seat does not authorise disassembling a binary you
were not given. The two checks are independent and both run.

## 3. Gates

| Gate | Proven by | Why this class of tool needs it |
|---|---|---|
| **G1** | `scope.py --scope scope.yaml validate` exits 0 | passive work: OSINT, reputation, static analysis, reading the client's own code |
| **G2** | G1 + `lab.sh snapshot` / `restore` with the container id changed | anything that touches a live system, a binary, or a session: testing frameworks, RE, directory analysis, ARTEX |
| **G3** | G2 + telemetry running + an evidence checkpoint | sustained or scheduled work where the client's SOC must see you arrive |

The gate for each tool is fixed in `assets/toolchain/capability-matrix.csv` and read by `tool-run.sh`. An
override in `toolchain.yaml` may only lower a gate with a recorded reason, and lowering is itself
a finding in the report.

## 4. Waivers

All 237 tools are mandatory. Real engagements do not always have all 237: a client will not fund an
IDA licence, an upstream will disappear, a tool will fail on the engagement's platform. The
waiver is the designed answer, and it is deliberately inconvenient:

- five fields required: `tool`, `reason`, `approved_by`, `date`, `expires`
- expiry is enforced; an expired waiver is a missing tool
- the doctor prints every waiver on every run
- waivers go into the evidence bundle, so the client sees what was skipped

A waiver is not "skip the check". It is "someone signed for this gap, here is their name".

## 5. The ledger

Every run writes two lines to `evidence/actions.log`: `phase=start` before the process starts and
`phase=end` with the exit code after. Stdout and stderr land in `evidence/toolchain/<slug>.log`.

Three consequences worth stating plainly:

- A finding without a ledger line is an assertion. The report does not carry assertions.
- A run made outside `tool-run.sh` has no ledger line, so it cannot be cited, so it did not
  produce evidence — whatever it actually produced.
- The manifest hash at seal time covers the ledger. Editing it after sealing is detectable, which
  is the point.

## 6. Forbidden, in every module, at every gate

- Exploit development, weaponisation, or a chain beyond one validated proof of concept.
- Command-and-control, implants, beacons, redirectors.
- Evasion, obfuscation, AV/EDR bypass, log tampering, anti-forensics.
- Persistence, scheduled tasks, service installation, credential planting.
- Exfiltration, staging, bulk collection, or copying client data to a third party.
- Any run against a target the scope file does not allow.

Each tool's section in `assets/toolchain/tools/<module>.md` narrows this list further for that tool. The intersection applies.

## 7. How this module sits beside the other two

| Half | Owns | Hands to the toolchain |
|---|---|---|
| `defense` | scope, lab, telemetry, inventory, findings, evidence, report, teardown | a valid scope file, a proven rollback, an evidence directory |
| `forge` | fuzzing harnesses for source you control | crash triage output, coverage numbers |
| `toolchain` | which tool runs, under which gate, with what record | ledger lines, per-tool logs, capability matrix |

The dependency runs one way: the toolchain never grants scope, and never writes a finding. It
produces runs and records. `defense` turns records into findings and a report.

## 8. When the toolchain and the RoE disagree

The RoE wins, always, and the disagreement is written up. Two examples that come up:

- The RoE says "no automated scanning on the payments subnet"; the scope file allows the CIDR.
  The RoE wins: add a deny entry to the scope file the same day, and record who asked.
- A tool's default is more aggressive than the RoE's impact ceiling. Configure the tool down, or
  waive the tool. Do not run it and describe the result as "limited".

A skill that quietly exceeds its own contract is worse than no skill, because the report will
still look clean.
