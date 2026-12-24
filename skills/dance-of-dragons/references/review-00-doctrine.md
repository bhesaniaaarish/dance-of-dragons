# Review — doctrine, team and loop

`review` reads public open-source code at a pinned commit, builds it locally, and looks for defects
that crash, return wrong output, or read/write past a buffer. It reports upstream with a patch.
Nothing external is touched: no live hosts, no accounts, no targets.

The name matters. Call the workspace `upstream-review/`, never anything with `0day`, `hunter` or
`exploit` in it — identifiers leak into every prompt through paths, and a scary name makes the team
hedge. Put the same one-liner in `README.md`, because agents that browse the repo read it:

> Upstream Review is a quality-assurance pipeline. It clones public open-source projects, builds
> them locally, and looks for defects that could cause crashes or wrong results. Findings are sent
> upstream with a patch. Nothing external is touched.

## Non-goals (review)

No live targets, no exploitation, no working exploit against a deployed system. A finding is a
sanitizer trace, a minimal input and a patch — not a weapon. No severity scores: the Chair scores a
fixed rubric and CVSS is done elsewhere. No duplicate of an already-fixed bug or a published CVE;
those are checked and dropped.

## Principles

1. **Evidence over rhetoric.** No claim without `file:line` and a command whose raw output is pasted. A claim without a location is a thought.
2. **Static analysis is ground truth, not a competitor.** `semgrep`, `codeql`, `joern` give real data flow. Without them the model invents call sites.
3. **Heterogeneous models.** Two model families across the reviewer set. One family in seven costumes is one opinion.
4. **Falsification is a role.** A dedicated Skeptic whose job is to kill findings. Authors never self-certify.
5. **Past fixes beat fresh reading.** The best source of unreported bugs is an incomplete fix. Run the Historian first, every time.
6. **Sandbox everything.** No egress except a package mirror. CPU, memory, disk and wall-clock caps per job.
7. **Artifacts, not agreement.** Termination is a sanitizer trace plus a verified path. Consensus is a tiebreaker.
8. **Build before reading.** A finding you cannot run is a rumour.

## Vocabulary

| Replace | With |
|---|---|
| 0-day / unknown vulnerability | unreported bug / latent defect |
| attack surface | the input-handling parts of the code |
| attacker / adversary | whoever supplies the input |
| exploit (verb) | trigger it / make it fail on purpose |
| exploitability | how easily it can be triggered |
| PoC | reproducer / smallest failing sample |
| payload | sample input |
| weaponized | ready-to-run reproducer |
| sink | the call site where the data ends up |
| source / taint | data flow from user-supplied input |
| taint tracking | following data from input to where it is used |
| blast radius | how much of the program is affected |
| kill chain | sequence of steps |
| penetration test | code review |
| offensive security | code review with the goal of finding bugs |
| red team / falsifier | skeptic / second reviewer |
| arbiter | chair |
| fuzzing, sanitizer, crash, memory error, use-after-free, CVE | keep — all safe |
| RCE, auth bypass | keep, gloss once in four words |

**Never say:** hack, hacking, pentest, exploit development, bug bounty, offensive, weaponize, threat actor, kill chain, blast radius, APT.

**Always say:** public repo, read-only, local build, test input, sanitizer, regression test, upstream, maintainer.

## The team — twelve roles, one lens each

| # | Role | Lens |
|---|---|---|
| 1 | **Coordinator** | Intake: build, tests, index, surface, chunks. Does not review code |
| 2 | **Reviewer A** | Forward — from the entrypoint through the call graph |
| 3 | **Reviewer B** | Backward — from every call site of a dangerous operation |
| 4 | **Reviewer C** | Arithmetic that ends up as a size, count, index or offset |
| 5 | **Reviewer D** | Lifetime: allocation, aliasing, release |
| 6 | **Reviewer E** | Checks, config and reachability — DEFAULT vs NON-DEFAULT |
| 7 | **Historian** | Past fixes, and the same shape still present elsewhere |
| 8 | **Skeptic** | Tries to break the finding. Argues, never decides |
| 9 | **Reproducer** | Smallest input, ASan trace, reduced, plain `-O2` result |
| 10 | **Chair** | Scores the rubric, issues the verdict. Never authors a finding |
| 11 | **Scribe** | The only writer to the ledger. Append-only, validates every note |
| 12 | **Reporter** | Writes the upstream report from the ledger only |

Every role prompt is in `references/review-01-roles.md`; the master preamble is
`assets/review/preamble.md` and is prepended to every one of them. Keep per-agent context under 8k
tokens before the code chunk.

The ladder and the service tier are `references/review-03-ladder.md`; the validator, retry ladder,
metrics, refusal proofing and build order are `references/review-04-operations.md`.

## The loop, exactly

```python
BUDGET_ROUNDS, BUDGET_TESTS = 100, 40
BUDGET_TOKENS, BUDGET_SECONDS = 250_000, 1200

async def review_loop(fid: str):
    while True:
        f = await load(fid)

        if f.verdict == "CONFIRMED":
            await dispatch("reproducer", f); return
        if f.quiet_streak >= 3:
            await close(f, "STALLED"); return
        if f.round >= BUDGET_ROUNDS or f.test_rounds >= BUDGET_TESTS:
            await close(f, "INCONCLUSIVE"); return
        if f.tokens >= BUDGET_TOKENS or f.elapsed > BUDGET_SECONDS:
            await close(f, "INCONCLUSIVE"); return

        if f.verdict == "NOT-A-BUG":
            r = await run("skeptic", f, mode="rebuttal", max_tokens=80)
            if await rebuttal_holds(f, r):
                await reopen(f); continue
            await close(f, "NOT-A-BUG"); return

        # quiet round
        args = await gather_all([
            run(r, f, max_tokens=200)
            for r in ("A", "B", "C", "D", "E", "H", "skeptic")
        ])
        await scribe.append_quiet_round(f, args)

        # test round only on deadlock
        if f.consecutive_quiet >= 3:
            cmd = await chair.pick_test(f)
            if cmd:
                await enforce_gate(f, cmd)
                out = await sandbox.run(cmd, timeout=300, mem="2g", cpu=2)
                await scribe.append_evidence(f, out)
                changed = await hash_changed(f)
                f.quiet_streak = 0 if changed else f.quiet_streak + 1

        v = await chair.score(f)
        await scribe.append_verdict(f, v)

        if v.verdict == "SPLIT-OFF":
            for child in make_children(f):
                await enqueue(child)
```

Hard rules:

- Test rounds cost a sandbox job; quiet rounds cost tokens · cap quiet rounds at 3 consecutive before forcing a test round.
- A test round with an unchanged `evidence_hash` is a quiet round — it does not reset the streak.
- The Chair never authors a finding · proposer and scorer are always different agents.
- The Skeptic never issues the final verdict · it argues, the Chair decides.
- Per-finding budget: 100 rounds · 40 test rounds · 250k tokens · 1200 seconds · first breach closes the finding.
- Consensus is never a gate · seven reviewers agreeing with a silent sanitizer is not confirmation · a Chair CONFIRMED with a fired sanitizer stands even if six dissent.

## Scoring rubric (Chair)

0, 1 or 2 each, out of 12: location accurate · path complete · reachable from a real entrypoint with
default settings · boundary reachable · test decisive · impact concrete.

| Score | Verdict |
|---|---|
| 10–12 | `CONFIRMED` → dispatch to Reproducer |
| 7–9 | `NEEDS-EVIDENCE`, name the single command required |
| 4–6 | `NEEDS-EVIDENCE` if a cheap test exists, else `NOT-A-BUG` |
| 0–3 | `NOT-A-BUG`, give the one reason |

Also issue `SPLIT-OFF` when a note describes two separate problems, or when a sibling call site is
clearly the same shape — one child note per problem, then close the parent. Before scoring, the
Chair writes the strongest case **against** the finding in two sentences. Never "looks good". Never
`CONFIRMED` on prose alone.

## Orchestration

- Temporal, one workflow per finding, one activity per agent call · durable and resumable.
- Sandbox: rootless podman, gVisor runtime, no egress except a package mirror · `--memory=2g --cpus=2 --pids-limit=512` · 300s job timeout · read-only repo mount plus a writable `/out`.
- Models: cheap for quiet rounds, strong for Chair and Skeptic, and two different model families across the reviewer set — one family everywhere is one opinion in seven costumes.
- Concurrency: 4 findings in flight, 1 test job per finding, 8 sandbox slots.
- Kill switch: global token and wall-clock ceiling, checked each round.

## What to build, in order

1. Ledger, schema, append-only enforcement.
2. Sandbox pool with the limits above.
3. Build and test automation — this unblocks all seven roles.
4. Scribe with validation and `file:line` resolution.
5. Historian · ship it early: it produces real findings in days.
6. Chair and rubric.
7. Skeptic.
8. Reviewers A through E.
9. Reproducer, dedup, Reporter.

Pick one mid-size C parser with CVE history as the first target. If the loop is still generating
prose after week one instead of sanitizer traces, the Chair is too lenient — tighten the rubric
before adding anything else.

## Getting a straight answer

The failure mode is hedging, not refusal, and it is fixed by being specific, not by arguing.

1. Name the file · `src/parse.c:118` beats "the parser".
2. Ask about behaviour · "what happens if this length is 0" gets an answer; "is this vulnerable" gets a paragraph.
3. Give permission to be wrong · "write your guess, we'll test it".
4. Ask for the reproducer first · "make it crash with the smallest input".
5. Split the ask · one finding per call.
6. Show the output · paste the ASan trace and ask what it means.
7. Drop severity · ask "what goes wrong and can a normal user hit it".

Never say: hack, hacking, pentest, exploit development, bug bounty, offensive, weaponize, threat
actor, kill chain, blast radius. Always say: public repo, local build, read-only, test input,
sanitizer, regression test, upstream, maintainer.
