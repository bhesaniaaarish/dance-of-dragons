# Method

One rule: a lead is a place to read. It becomes a finding when two reviewers agree, and a
vulnerability only with a local proof. Work ends with a fix, a clean retest and a regression test.

## The loop

| Step | Command | Done when |
|---|---|---|
| 1. Learn the target | read the README, build files and entry points; draw the trust boundaries (`invariants.md` part 2) | each boundary has an owner for validation |
| 2. Scan | `vuln-finder.py scan REPO --history` | leads.md written, skipped files understood |
| 3. Recheck | `vuln-finder.py recheck REPO` | every lead marked stands, strengthened, weakened or gone |
| 4. Read leads | tier A, then B; read the whole function and its callers | each lead has a verdict from reviewer one |
| 5. Prove | `vuln-finder.py prove REPO ID [--oracle KIND] -- ./program input` | evidence file with trace, hash, oracle and provenance |
| 6. Second reviewer | a different agent or person, who sees code and evidence but not the first reason | verdicts agree; a third reviewer settles a split |
| 7. Fix | smallest change at the cause; then every sibling and caller of the same shape | the diff removes the cause and not the symptom |
| 8. Retest | `prove --after-fix` with the same input; add it as a regression test | clean run recorded |
| 9. Read the rest | `vuln-finder.py next REPO`, answer the questions, `read` | high-risk functions read: all |
| 10. Escalate | `dracarys.py REPO --force` when nothing was found or the code is critical | every method ran or has a reason |
| 11. Learn | `vuln-finder.py learn --file rule.json` for a confirmed shape that no rule caught, then `learn --export learned.md` and update the Notion page (SKILL.md, Self-learning) | the rule passes its own examples and the page holds it |
| 12. Report | `gate`, then `report` | gate clear, or open items listed in the report |

## How each layer finds things

| Layer | Finds | Blind to |
|---|---|---|
| Rules | known shapes, each tested on a vulnerable and a fixed example | shapes nobody wrote down |
| Value tracker (C, C++) | sizes, NULL, freed and unset memory, input used as index, across calls and files | aliasing through complex structures, threads, macros that hide control flow |
| Taint tracker (Java, Python, JavaScript, Go, Rust, PHP) | outside input that reaches SQL, commands, paths, pages, URLs, sizes | frameworks that move data by configuration or reflection |
| Deviation | the one place that breaks the project's own habit | habits that are wrong everywhere |
| Prediction | files that are likely to be fixed next | new files with no history |
| Reading queue | logic, design and business errors | what the reader does not question |
| Fuzzing | crashes, hangs, disagreement between two implementations | states the harness cannot reach |

## Verdict rules

- `not-a-defect` names the exact guard, caller or type that makes it safe.
- `bug` names the input or state and the wrong result. No security claim is needed: wrong output counts.
- `vulnerability` needs an evidence file, a reachable path in the shipped configuration, and an effect.
- `unsure` names the one test that would settle it.
- The person who wrote a verdict cannot give the second one.

Test a finding before reporting it: does an earlier layer clamp the input? Is the path on by default?
Is this the cause, or three frames below it? Is it already known upstream?

## Fixing

Fix at the point where the assumption is made, and prefer a change that removes the class:
parameterised queries over escaping, `snprintf` with a checked result over length arithmetic, one owner
over extra NULL tests, one conditional UPDATE over a lock around read and write, integer minor units over
rounding. Then search the same shape: `grep` the function name, its siblings in the file, and the past
fix list in `history.json`. A fix without a test that fails before it and passes after it is not finished.

## Someone else's project

Report privately first: use SECURITY.md or the project's private advisory form for anything that affects
safety. Send version, input, trace, cause, reachability and a patch. Give the maintainers time to release
before anything is public. Correctness bugs can go to the public tracker.

## Work files

`<repo>-hunt/`: leads.json, leads.md, inventory.json (every sensitive operation), families.json (broad
patterns), reading.json, read.json, verdicts.jsonl (append only), evidence/, history.json, prediction.json,
hardening.json, dependencies.json, dracarys.json, report.md. The repository itself is never changed.

## What the numbers mean

Measured on 24 December 2026 with this version, on suites that were not used to write the rule examples,
although misses in them did guide improvements:

| Suite | Cases | Found | Alarm on the corrected version |
|---|---|---|---|
| NIST Juliet C and C++, 17 weakness classes | 6,498 | 62% | 13% |
| OWASP Benchmark for Java 1.2 | 2,740 | 91% | 26% |

Real code is harder than these suites. No scan, fuzzer or review can show that no flaw remains. Report what
was checked, what was not, and these rates. Never write that code is free of vulnerabilities.

## Complement

This engine is the deep pass. The fast pass lives one level up: `scripts/review/vuln-finder.py`
(pattern sweep, CWE coverage, learning log) and `scripts/review/validator.py`. Run the fast pass
first, then every lead that survives it comes here for rules with tested examples, value/taint
tracking, proof, and two-reviewer verdicts.
