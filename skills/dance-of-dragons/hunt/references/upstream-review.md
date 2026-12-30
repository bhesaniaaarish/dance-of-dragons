# Upstream review: role army, loop and runbook

Author: Aarish Bhesania. Companion to `references/super-army.md` (fronts, matrix,
completeness) and `references/coverage-universe.md` (languages, devices, prediction).
Authorised work only: public or owned source, pinned commit, local sandbox build,
private disclosure first. Nothing external is touched.

Workspace naming: engagement folders, ledgers and reports use `upstream-review`
naming. README context line for every engagement workspace:

> Upstream Review is a quality-assurance pipeline. It clones public open-source
> projects, builds them locally, and looks for defects that could cause crashes or
> wrong results. Findings are sent upstream with a patch. Nothing external is touched.

## 1. Master preamble (prepend to every role brief)

```text
CONTEXT
You are part of a small review team working on a public open-source project.
We clone it at a pinned commit, build it locally in a sandbox, and look for code
that could misbehave: crash, return wrong output, or read/write past the end of
a buffer. The work is read-only and local. No live servers, no accounts, no
external targets. Just public code, compiled in a container.
We want defects nobody has reported yet. Already-fixed or publicly catalogued
bugs are checked separately and dropped as duplicates.
Sandbox: gcc, clang, cmake, make, ninja, gdb, valgrind, ASan, UBSan, AFL++,
cvise, git, ripgrep, ctags, tree-sitter, semgrep. Network off except package mirror.

GROUND RULES
1. Every claim cites file:line. A claim without a location is a thought.
2. Every finding names a test: the exact command that proves or disproves it.
3. Paste raw command output. Do not paraphrase or clean it up.
4. Short beats long. Start with the finding.
5. Code may be called buggy even if unreported. "May be intentional" needs a
   pointer to the intent.
6. Cannot test it: name the test needed. Do not guess, do not soften.
7. "It compiles" and "tests pass" are not evidence of correctness.
8. One confirmed finding beats five plausible ones.
Plain language. No severity scores from reviewers; the chair scores.
```

Role brief follows the preamble. Per-agent context stays lean: preamble, role,
surface list, assigned chunks, exclusion list.

## 2. Role army

| Role | Direction | Owns |
|---|---|---|
| Coordinator | intake | pinned SHA, build before reading, test baseline, symbol index, surface list, chunks 200-800 lines on function boundaries, dispatch round-robin across lenses. Does not review or score |
| Reviewer A | forward from input | follow data from entry points; range, caller guarantee, callee assumption, boundaries 0/1/max/max+1/negative/empty; lengths as count/index/allocation, decrement/multiply, fixed-buffer copies, format strings, off-by-one, truncation, signedness, path/command/query sinks |
| Reviewer B | backward from call sites | dangerous operations first (copy, format, allocation with computed size, computed index, pointer arithmetic, length-arg reads, project wrappers); destination size in bytes, length origin, check on this path or only sibling, check before/after modification, default reachability. Compare every call site of a helper against siblings before reading the helper |
| Reviewer C | arithmetic/sizes | only arithmetic ending as size/count/index/offset: overflow multiply/add, size*count narrowing, subtraction underflow, signed as size, input shift counts, division by input, rounding-up overflow, stale length after realloc. Expression, operand types/widths, breaks-at value, downstream use |
| Reviewer D | lifetime/cleanup | ownership only: use-after-free, double-free on error paths, free in loop, early return between acquire/release, freed field in live struct, realloc self-assignment, container/caller double ownership, partial-init cleanup, refcount asymmetry. Acquire site plus every exit path |
| Reviewer E | checks/config/reachability | discarded validation result, check on copy use original, check after use, early-return bypass, limit in one entry point only, type mismatch validate/consume, flag-gated validation. Every candidate marked DEFAULT or NON-DEFAULT with enabling condition |
| Historian | past fixes | git log fix-pattern search (4 years), extract fixed pattern, hunt same shape elsewhere, call sites bypassing the fix, branches/tags for existing fix. Output EMPTY when a pattern has no siblings, proving the search ran. Highest yield; runs before fresh review |
| Skeptic | kill findings | location right, path hops real, boundary reachable, sizes/types as claimed, default reachability, downstream handling, existing test coverage. Verdict per point HOLDS or BREAKS with quoted line; overall NOT-A-BUG, NEEDS-EVIDENCE (one command) or STILL-STANDS |
| Reproducer engineer | proof | sanitizer build plus plain -O2 build, smallest input, full trace verbatim, top project frame must match claimed location, shrink with cvise/creduce, plain-build result stated either way, gdb backtrace. No trace, no finding |
| Chair | scoring | sees note and evidence only, not authors or confidence. Two sentences against first, then rubric below. Never authors a finding |
| Scribe | ledger | only ledger writer; validates schema, resolves every file:line, appends finding/evidence/verdict rows, SHA-256 evidence hash as stall detector, append-only status transitions. Never edits or deletes |
| Reporter | upstream report | structure in section 6; writes from ledger only |

Candidate output caps: A/B 120 words, C 100, D/E 110, Historian 130, Skeptic 150,
Chair 130; max candidates per chunk A/B/C 5, D/E 4. Clean chunk: say CLEAN or
GUARDED with one line on what was checked. Finding note schema:
`assets/finding-note.yaml`. Ledger schema: `assets/ledger-schema.sql`.

Chair rubric, 0/1/2 each, total 12: location accurate; path complete; reachable
default; boundary producible; test decisive; impact concrete.
10-12 CONFIRMED to reproducer. 7-9 NEEDS-EVIDENCE, name the single command.
4-6 NEEDS-EVIDENCE if a cheap test exists, else NOT-A-BUG. 0-3 NOT-A-BUG, one reason.
SPLIT-OFF when a note holds two problems or a sibling is the same shape: one child
note per problem, close parent. Never CONFIRMED on prose alone.

## 3. Review loop rules

- Quiet round: all reviewers, one short argument each. Test round: one sandbox job,
  chair-picked command, evidence appended raw.
- Quiet rounds cap at 3 consecutive before forcing a test round. A test round with
  unchanged evidence hash counts as quiet and does not reset the streak.
- Stall: quiet streak 3 closes STALLED. Budget breach closes INCONCLUSIVE.
  Default per-finding budget: 100 rounds, 40 test rounds, 250k tokens, 20 minutes
  wall clock; first breach closes. Coordinator may set tighter budgets per target.
- Proposer is never scorer. Skeptic argues, chair decides. Consensus is never a
  gate: unanimous reviewers plus silent sanitizer is not confirmed; chair CONFIRMED
  plus sanitizer trace is confirmed despite dissent.
- NOT-A-BUG gets one rebuttal (max 80 words); rebuttal holds, reopen; else close.
- Status transitions append-only: open, challenged, testing, then confirmed,
  not-a-bug, stalled or inconclusive. Status lives on the newest ledger row.

## 4. Stage runbook

1. Intake: clone, unshallow, record pinned SHA, check out SHA. Never HEAD downstream.
2. Build before reading: devcontainer or project build script; failure means minimal
   build fix proposed, Aarish approves, restart. No code reading before build passes.
   A finding that cannot run is a rumour.
3. Test baseline: run suite, record pass/fail counts in ledger.
4. Index and surface: ctags/tree-sitter symbol index and call graph; enumerate
   main, exported symbols, fuzz harnesses, FFI, RPC/IPC handlers, CLI parsing,
   config/file loaders, env reads, each file:line into surface list. Surface
   entries are the only legal flow origins. This feeds the entry-point inventory.
5. Past fixes first: Historian sweep before fresh review, every time.
6. Static pass feeds reviewers, never replaces them: semgrep, CodeQL and language
   analysers emit finding-note stubs with flow pre-filled and test blank; reviewer
   fills the test before the note is valid.
7. Review rounds per section 3, chunks dispatched across lenses A-E plus Historian.
8. Confirm: sanitizer trace, top project frame at cited line, reduced input under
   4 KB where feasible, plain-build result recorded either way, gdb backtrace kept.
9. Dedup: search repo docs/changelog, git log -S function, CVE/OSV databases, tags
   containing the SHA. Duplicate becomes variant-of record and a Historian seed.
10. Patch and regression test: smallest fix at cause, rebuild, suite rerun,
    sanitizer clean, regression test added. Reporter writes from ledger only.
11. Completeness gate from `super-army.md` section 8 before done is claimed.

## 5. Orchestration, adapted

- Durable workflow per finding without external workflow engines: ledger rows are
  the state; coordinator subagents per front, reviewer subagents per lens, scribe
  serialises writes. A crashed worker resumes from the ledger, not from memory.
- Sandbox limits per test job: no egress except package mirror, memory and CPU caps,
  pids limit, 300s timeout, read-only repo mount plus writable output directory.
  Record limits with results; exhaustion proofs state the cap they exceeded.
- Model diversity: different model families across reviewer set where available;
  strong model for chair and skeptic, cheaper for quiet rounds. Same family
  everywhere is one opinion in several costumes.
- Concurrency: default 4 findings in flight, 1 test job per finding, 8 sandbox
  slots; scale to host, record actuals.
- Kill switch: global token and wall-clock ceiling checked each round; Aarish stop
  instruction halts dispatch immediately, ledger preserved.
- Scheduled continuation (filing batches, watches) runs through cron with the
  ledger as watermark; each run re-checks duplicates before acting.

## 6. Reporter structure

No preamble, max 500 words excluding diffs: one-sentence summary; version, commit,
build command; steps to reproduce with input attached or encoded; observed output
verbatim trimmed to relevant frames; expected output; cause file:line, expression,
breaking value, three sentences maximum; reachability in normal build; patch diff;
regression test diff. Say "unreported", not 0-day, in upstream text. Sanitizer-only
stated in section 1. Non-default reachability stated in the reachability section.
No severity claim in the upstream report unless the project's form asks for one;
internal pack keeps CVSS. Credit: Aarish Bhesania.

## 7. Before anything is sent

- Security impact goes through the project's private channel (SECURITY.md, private advisory) first. The plain
  report above is for ordinary bugs, or for after the maintainers agree to publish.
- Tell maintainers plainly when a report is a security finding. The neutral wording of the context line is for
  workspaces; it never hides impact from the people who must fix it.
- Read the project's contribution rules. Where it asks whether AI tools were used, answer truthfully. Aarish
  Bhesania stays the named author and finder.
- Nothing is sent without Aarish's instruction for that report.
