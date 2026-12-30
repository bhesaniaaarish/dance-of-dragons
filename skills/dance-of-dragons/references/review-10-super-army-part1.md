# Super-army protocol: part 1 role

Author: Aarish Bhesania. Canonical protocol:
`references/super-army.md` in the `dance-of-dragons-part-3` skill.
Read it first on any "find 0 day", "full army" or "super army" request. This file
states only what part 1 contributes. Authorised work only, local proof, no live
exploitation.

Part 1 arms the army:

- Scope and gates: scope file validated (G1) before any front touches a target;
  rollback proven (G2) before any state-changing local test. Exclusion list of
  known/filed findings, class level, published to all fronts by the coordinator.
- Lab: disposable local builds per front; PoCs run offline, networking removed,
  resource limits set so an exhaustion proof cannot harm the host. Record limits
  with the observed numbers.
- Forge: coverage-guided and structure-aware fuzzing assigned per parser, decoder,
  policy evaluator and state machine the fronts inventory; sanitizer builds first;
  crash triage deduplicates by root cause into the shared pack.
- Evidence: manifest with hashes for every PoC file, command and output; chain of
  custody from front return to final pack; evidence bundle sealed before filing.
- Scoring: CVSS with preconditions in the vector; severity never lowered or raised
  without reachability evidence.
- Completeness support: coverage matrix and detection gaps feed the part 3
  completeness gate; part 1 reports methods unavailable or skipped with reasons.

Done for part 1: gates recorded, lab restored, fuzz campaigns triaged, evidence
manifest verifies, teardown signed.

Build-before-reading, sanitizer plus plain build, reducer and gdb evidence come from part 3 `references/upstream-review.md`; part 1 lab and evidence scripts execute them.

Part 3 not installed: this part still runs alone. Say that the hunt itself, the matrix and the completeness gate were
not run.
