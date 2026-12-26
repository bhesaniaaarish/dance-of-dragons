# Dracarys mode, noise forensics, forensic mode

Author: Aarish Bhesania. Companion to `references/super-army.md`,
`references/coverage-universe.md`, `references/upstream-review.md` and
`references/prediction-engine.md`. Authorised work only: owned, authorised or
public source, local lab proof, private disclosure. Pentest tooling runs only
against local/lab/authorised targets inside scope gates.

## 1. DRACARYS MODE: zero findings fires the second wave

Trigger: a full army run yields zero confirmed critical/high, or Aarish says
"dracarys". Zero is a suspicious result, never a clean verdict. First pass never
declares clean. Dracarys fires automatically:

1. All lenses reversed: forward reviewers read backward, backward reviewers read
   forward, arithmetic reviewers read lifetime, lifetime reviewers read checks.
   Different agents than first pass where available; no one rechecks own work.
2. Every taxonomy cell rechecked, status reset to unchecked for the second wave,
   evidence reference required anew. `scripts/super-army-gate.py` must pass again.
3. Boundary-value brute force: systematic 0, 1, max, max+1, overflow, negative,
   empty, duplicate, out-of-range enum, unset field against every count, size,
   threshold, policy and parser in the inventory, scripted where possible.
4. Mutation and structure-aware fuzzing, longer campaigns, sanitizer builds,
   corpus from existing tests plus boundary seeds; coverage recorded per harness.
   A harness that cannot reach the surface is a gap, not a pass.
5. Historian deeper: full history, all branches and tags, reverted fixes, fixes
   present on one branch and absent on another, vendored copies of fixed code.
6. Dependency and vendored code read as target code; generated code and its
   generator templates; build scripts and CI with credentials.
7. Config defaults audit: every default, flag and feature toggle; NON-DEFAULT
   reachability recorded with enabling condition, default-off validation hunted.
8. Error paths end to end: ignored errors, fallthrough defaults, partial-init
   cleanup, crash recovery with poisoned state, upgrade/migration/downgrade.
9. Race and concurrency stress: parallel duplicate requests, check-then-act
   overshoot, lockout and quota under load, race detectors on local builds.
10. Amplification measurement on every entry point: input bytes to memory, disk,
    CPU, goroutines/threads, response bytes, verification operations. Ratios
    recorded even when below threshold; the table itself is evidence.
11. Prediction re-rank: prediction engine rescores with first-wave evidence;
    top predicted hotspots hunted first in wave two, predicted class per hotspot
    stated before reading, hit or miss recorded for calibration.

Dracarys ends only with confirmed findings, or a signed completeness statement:
every cell checked with evidence, entry-point coverage, methods run and
unavailable, noise report attached, residual risk in plain words, sceptic and
chair sign-off. The statement says what was covered; it never claims the code
is free of vulnerabilities. Existing `dracarys.py` escalation runs inside this
mode, not instead of it.

## 2. Noise forensics

After any run, first wave or dracarys, forensic agents process all noise before
the pack closes. Noise is unexamined signal until clustered and verdicted.

Inputs: rejected leads, scanner output, failed PoCs, flaky tests, compiler and
linter warnings, suppressed warnings, ignored errors, marker-comment clusters,
coverage gaps, prediction misses.

Method:
1. Cluster by root pattern, file/module, author, class and guard cited.
2. Per cluster ask: pattern across clusters, same guard cited everywhere (guard
   itself suspect), warnings suppressed near security decisions, errors ignored
   on the same path, flaky test masking a race, failed PoC failing for setup
   reasons rather than absence of bug.
3. Resurrect wrongly rejected leads: rejection reason re-read against code;
   guard named must exist on every path, not one path.
4. Confirm-reject the rest with the exact guard, so noise becomes evidence.

Output noise report: clusters, counts, pattern found, resurrect list with new
finding notes, confirm-reject list with guards, suppressed-warning inventory,
flaky-test verdicts. Resurrected leads re-enter the review loop; completeness
gate reruns after noise forensics, never before it alone.

## 3. Forensic mode: standing role set

Runs during every hunt for findings, and standalone on request ("forensic mode").

| Role | Owns |
|---|---|
| Timeline reconstruction | commit, tag, advisory and config-change chronology; exposure window first-affected to fixed/current, from evidence |
| Artifact preservation | hash every PoC, input, trace, log and build artefact at capture; manifest with SHA-256, command, environment, date |
| Chain of custody | who/what produced each artefact, transfers, storage; ledger rows append-only |
| Diff forensics | tag-to-tag and branch diffs, fix diffs read for incomplete coverage, sibling paths the fix missed |
| Log forensics | lab logs and audit trails: what was recorded, what was missing, cardinality and injection into logs |
| Crash dump forensics | core dumps, sanitizer traces, backtraces: top project frame, faulting value, plain-build behaviour |
| Memory/disk artifact analysis | lab only: retained objects, leaked listeners, attacker-sized keys, files written by extraction or push paths, measured not asserted |
| Change attribution | blame to commit and author for exposure window and sibling search; attribution is for scope, never blame in reports |

Evidence-grade output: every claim file:line or artefact hash, raw output
preserved, methods and limits stated (shallow clone, missing tags, unavailable
tool), reproducible from the pack alone. Forensic findings feed Historian,
prediction calibration and the completeness statement.
