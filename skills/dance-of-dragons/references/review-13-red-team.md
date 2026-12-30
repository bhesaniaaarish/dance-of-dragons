# Review — Dragon Army (super red team): attack the work, not the target

The red-team pass asks how this hunt (and this skill) could be wrong, and answers with
evidence. Run it after the report: `hunt/scripts/redteam.py <repo>-hunt` lists every gap it
can prove, and exits 1 when there is one. A clean run means the process is complete — not
that the target is safe.

## 1. The questions

1. How many leads are still open — no two agreeing verdicts? Each one is unfinished work.
2. Which findings are claimed without a proof file under `evidence/`?
3. Which leads were settled by one reviewer only (the same person twice is one opinion)?
4. Which methods did dracarys skip or mark unavailable — and why?
5. Does the benchmark still pass every rule's bad/good pair (`hunt/scripts/benchmark.py`)?
6. Is there a `learning.md` from the learning loop?
7. Are the taxonomy classes actually checked in the matrix — or only marked checked?
8. Did the gate pass with the manifest, the reviewer column and a supplement verdict?
9. Would the same hunt, run twice, produce the same list? If not, why not?
10. What did this hunt *not* look at — and does the report say so?

## 2. The autonomous-pentest tool landscape (as of 2026)

These are the "super red team" tools the industry is using. The skill already carries some
of them; the rest are named here so a hunt can say "we did not use it, and why".

| Tool | What it is | In this skill |
|---|---|---|
| **ARTEX** (BaaRai/ARTEX) | self-hosted, LLM-driven pentest platform: planner, workers, two linked graphs, evidence-bound findings, scope gates, budgets, approvals | `toolchain` entry `artex` (gate G3, AGPL-3.0, local pin) |
| **HexStrike AI** | 150+ security tools exposed to an AI assistant over MCP | `toolchain` entry `hexstrike` |
| **Strix** | container-isolated autonomous agent for code, web and API testing; CI via GitHub Actions | not pinned — add to `assets/toolchain/pins.json` first |
| **Shannon** | reads source, maps attack paths, reports only after a real exploit ("no exploit, no report") | not pinned |
| **PentAGI** | web-UI autonomous pentest; Grafana/OpenTelemetry stack; ships default admin credentials | not pinned |
| **PentestGPT** | research prototype (USENIX 2024); step-by-step reasoning; telemetry unless `--no-telemetry` | not pinned |
| **CAI** | Aliased Robotics framework for offensive/defensive automation; archived, no patches | not pinned — archived, do not adopt |
| **CyberStrike, Pentest-Swarm-AI, Xalgorix, RAPTOR, DarkMoon, PentestAgent, ScopeWeaver, AIRecon** | newer agentic harnesses, several with their own verifier | not pinned |

### Can they be used?

Yes — behind the existing gate, and only then:

- the tool must be in `assets/toolchain/pins.json` with a licence and a pinned commit;
- `scripts/toolchain/tool-run.sh` runs it: gate, licence, scope check and evidence ledger first;
- an autonomous tool is the most dangerous kind of tool: the scope file must name the target,
  the lab must be rollback-proven, and the run must have a spend/step budget;
- **never** against a live target without written authorisation. A tool is not an authorisation.

The four limits the industry reports are the same ones this skill already guards:

| Limit | What this skill does about it |
|---|---|
| guardrails are prompt text, not network policy | the scope gate and the deny list are checked before the tool starts |
| SSO / MFA login is not handled | the defense half requires an authorised identity path; never share a session |
| no audit-grade evidence | the evidence manifest, the ledger and the proof record (oracle, provenance, commit) |
| endless model churn and benchmark load | `benchmark.py` — recall and false positives on every rule's own pair |

## 3. The loop: improve until there is no further feedback

1. Run `redteam.py` on the last hunt. Fix what it lists.
2. Re-read this chapter: does a new question come to mind? Add it to §1.
3. Add the failing case as a test (a rule needs one vulnerable and one fixed example).
4. Re-run every selftest. If a fix breaks a check, the check was right.
5. Only then bump the version and write what changed.

A review with no findings is a review that stopped looking — say what was not checked.

## 4. Four invariants from the 2026-12 brief

- **Silence is accounted** — every rule that does not fire states why (`improve.py` lists the
  never-fired rules; a zero is a coverage gap to explain, not a pass).
- **Predictions are committed before a run and scored after** — write the expected classes and
  files down first; score them afterwards. No post-hoc claims.
- **Every hypothesis carries a falsification budget** — a lead gets a bounded number of reads,
  proof attempts and verdicts; it must resolve inside it or be named as unresolved.
- **A generated patch is not done until it passes the check set and the regression corpus** —
  a fix is a diff plus a passing test plus a clean `prove --after-fix`.
