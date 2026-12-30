# How the discovery engine works

## The idea

A rule finds the mistake that its author thought of. This engine asks four other questions, and none of them needs
to know the mistake in advance:

1. **Does an outside value arrive where it can do harm?** `sem.py` runs the code in the abstract: branches that cannot be
   taken are dropped, containers are followed by element, calls across files, checks narrow a value, encoders clean it for
   one use and not for another. It also clears places, and a cleared place lowers the leads of other methods.
2. **Does the project disagree with itself?** Twins, options, checks and companions that are there everywhere but here.
3. **Does a stated property break?** Round trips, unique keys, order, limits. Relations are proposed but only declared
   ones are run. Nobody guesses what the code means.
4. **Was this wrong once?** The shape of a past fix is searched in the rest of the tree.

## From lead to report

```
model > find > witness > relations > assume > argue > cells > learn > report      dragon.py, a machine
        claim (nine questions) > proof (typed oracle, control, sealed) > second reviewer > fix > regression test
```

- **Witness.** `flow` is an exact path from value analysis. `call` says the line is reachable, not that the value arrives.
  `unreached` means that no path was found, which is not the same as dead code.
- **Skeptic.** Starts from the record of each rule, adds support, subtracts objections. Three kinds of agreement are
  needed for a high score. Leads are never deleted.
- **Claim.** Nine questions with checkable answers. `dismiss` needs a reason and keeps the record.
- **Proof.** A crash speaks for memory and nothing else. Access, state, crypto and logic need the stated wrong result, a
  control input that behaves, and a run on the unchanged source. The verifier tests itself on a false proof first.
- **Reviewer.** Another agent, better another model, gets `claim.py packet`. It has one task: to show that the claim is wrong.

## Working with several agents

One writer for each area. Give a hunter one cell, the four files that matter and the question of that cell. Ask it to state
the attacker and the boundary before the defect. A hunter that returns nothing without evidence of work is run again.
The hunter does not judge its own finding, and the judge cannot file findings. Keep each brief under a quarter of the
context window. State is on disk, so a stopped agent loses one cell and not the hunt.

## What it does not do

- Go, Rust, PHP, C#, Ruby, Swift, Kotlin, Solidity: rules, siblings, history and the older taint pass. No value analysis.
- C++ templates, operator overloading and most macros are read roughly. JavaScript that builds names at run time is not followed.
- Races are looked for by shape. Nothing explores interleavings.
- A function over the step limit is listed under "Not finished" in the report.
- No machine pass says that code is safe.
