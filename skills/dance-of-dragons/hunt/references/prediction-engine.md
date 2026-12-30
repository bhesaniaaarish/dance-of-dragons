# Prediction intelligence: 0-day hunter engine

Author: Aarish Bhesania. Named core engine of the hunt. Prediction directs army
order; the completeness matrix still governs done. A low prediction score never
skips a cell, and a high score never confirms a finding. Authorised local work only.

## 1. Scoring model

Score every file, function and entry point before deep audit. Signals 0 to 3 each,
weighted; record raw signals, not only the total, so calibration can reweight.

| Signal | Weight | Measure |
|---|---|---|
| Churn x complexity | 3 | recent change volume multiplied by cyclomatic complexity/nesting; top decile hunted first |
| Trust-boundary distance | 3 | hops from unauthenticated or low-trust input; direct handler scores highest |
| Input reachability | 3 | attacker-controlled fields reaching allocation, loop, spawn, disk, verification, policy decision |
| Sibling of known CVE/prior fix | 3 | same helper, idiom, author or module as a past advisory fix |
| Recent change | 2 | new entry points, moved validation, new dependencies, large refactors |
| Error-handling density | 2 | low checked-error ratio, ignored returns, empty catches near security decisions |
| Unsafe API density | 2 | dangerous operations per KLOC for the language pack |
| Clone drift | 2 | copied validation or logic where twins diverged |
| Test coverage gaps | 2 | security paths with no test, boundary values untested |
| Author count | 1 | many authors, or departed sole author |
| Dependency age | 1 | stale pinned versions, unmaintained vendored code |
| TODO/FIXME density | 1 | markers near security decisions weigh double |

Base ranking from `scripts/predict.py REPO` with its back-test, then signal
scoring per front. Output ranked hunt queue: hotspot, score, predicted weakness
class, confidence (low/medium/high with reason), owning front, entry point and
trust level. Predicted class stated before reading; hit, miss or wrong-class
recorded after verdict.

## 2. Live updating

Scores update as findings land, Bayesian in spirit and recorded in the ledger:

- Class confirmed in a module: raise siblings in same module, same author, same
  pattern, same trust level; dispatch variant hunt immediately.
- Guard found strong and consistent across siblings: lower neighbours in that
  class, never to zero; matrix cell still checked.
- Rejected lead with exact guard: lower that pattern locally, raise suspicion of
  the guard itself if cited everywhere (noise forensics input).
- Prediction miss (finding where score was low): raise weight of signals present
  there and hunt other low-score areas sharing them; misses teach more than hits.
- Dracarys trigger: rescore with all wave-one evidence; wave two hunts top
  predicted hotspots first.

## 3. Calibration

After each run compare predicted versus found: precision of top decile, recall of
confirmed findings in top quartile, wrong-class rate, misses with signal profile.
Adjust weights one step at a time, record change and reason in the hunt folder and,
when it should last, on the Notion Operating Lessons page (metadata only), keep prior weights in the
pack so runs stay comparable. Prediction accuracy reported in the final pack
beside coverage percentages. A model that never changes after a miss is decoration.

## 4. Use in the army

Coordinator publishes ranked queue with front assignments; fronts may reorder
inside their surface with reason logged. Chair checks prediction was followed or
deviation explained. Completeness gate ignores prediction: every cell checked or
named, whatever the score said.
