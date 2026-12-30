# Learning loop — continuous improvement after every hunt

A hunt that ends without a learning record is a hunt nobody learned from. Run this after the
report, every time:

```bash
python3 hunt/scripts/improve.py <repo>-hunt --note "one line about this target"
```

It reads the hunt workspace (`leads.json`, `verdicts.jsonl`, `evidence/`, `dracarys.json`) and
the shared state in `DOD_HOME` (`rule-stats.json`, `learned-rules.json`), then writes
`<hunt>/learning.md` and appends one record to `$DOD_HOME/improvement-log.jsonl`.

## What it measures

| Measure | Why it matters |
|---|---|
| leads / settled verdicts / open leads | open leads are unfinished work, not a clean result |
| verdicts by status | how many leads became vulnerabilities, bugs, not-a-defect |
| rules that confirmed | promote the shape into `references/review-05-target-finder.md` |
| rules rejected every time | false-positive candidate: tighten or retire the rule |
| rules that never fired | a coverage gap to state plainly, not a pass |
| learned rules | how many shapes the engine carries from earlier hunts |
| methods skipped / unavailable | dracarys said it did not run them — re-run or name the reason |

## The loop

1. **Record** — `improve.py` writes the record and the next actions.
2. **Promote** — a confirmed shape goes to `review-05-target-finder.md` with its example; a new
   shape no rule caught goes in with `vuln-finder.py learn --file rule.json` (it must pass its own
   vulnerable and fixed examples).
3. **Tighten** — a rule rejected on every hit is re-read; tighten it or retire it.
4. **Explain** — a rule that never fired is a stated coverage gap in the report.
5. **Close** — open leads get the second reviewer verdict; a skipped method is re-run.
6. **Export** — `vuln-finder.py learn --export learned.md` carries the rules to the next target.
7. **Compare** — `improvement-log.jsonl` is the history: the same target hunted twice should show
   fewer open leads and more confirmed rules, not the same numbers.

## Reading the log

```bash
tail -n 1 "$DOD_HOME/improvement-log.jsonl" | python3 -m json.tool
```

Each line is one hunt: leads, settled, open, by_status, confirmed_rules, rejected_rules,
never_fired_rules, learned_rules, skipped_methods.

## The automatic half: evolve.py

`improve.py` writes down what happened. `evolve.py` acts on it, within limits it cannot widen:

```bash
python3 hunt/scripts/evolve.py cycle REPO     # observe, propose, trial, promote, demote, calibrate
python3 hunt/scripts/evolve.py status         # rules by stage, and how well confidence matched outcome
python3 hunt/scripts/evolve.py rollback       # undo the last change as a whole
```

| Stage | What it takes to enter | What it may do |
|---|---|---|
| proposal | a confirmed defect with a fix, a past fix of the project, or a planted defect that was missed | nothing yet |
| shadow | it reports its bad case, stays silent on its good case, and stays quiet on the rest of the tree | runs as a weak lead, never above tier C |
| active | three of its leads confirmed, in two projects, at 50 percent or better | full weight |
| demoted | after 30 observations it kept less than it promised | back out, with the reason kept |

- Only two agreeing reviewers or a repeated proof count as an observation. Calibration says "too few" under 30 of them.
- A learned rule never edits a shipped rule, a gate, an oracle or this loop.
- Text from a scanned repository is never a rule. A rule comes from a settled verdict.
- `dragon.py` runs the cycle at the end of every hunt.
