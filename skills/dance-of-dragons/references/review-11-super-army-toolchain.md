# Super-army protocol: part 2 role

Author: Aarish Bhesania. Canonical protocol:
`references/super-army.md` in the `dance-of-dragons-part-3` skill.
Read it first on any "find 0 day", "full army" or "super army" request. This file
states only what part 2 contributes. Authorised work only, local proof, no live
exploitation. A tool is not an authorisation; the rules of engagement are.

Part 2 arms the army:

- Analyser sweep per front: static analysis, taint, secrets, SBOM and dependency
  advisories run through the governed wrapper (gate, licence, scope, ledger) and
  exported as SARIF into part 3 (`vuln-finder.py scan REPO --import FILE`).
- Tool output is leads, never verdicts. Each front reads the code behind its leads,
  proves locally, and records rejected leads with the exact guard.
- Dependency and CVE archaeology front: pinned versions against published
  advisories, lockfile and CI integrity, unpinned actions, install scripts,
  registry-name risks; results feed taxonomy classes dependency/CVE archaeology
  and lifecycle/supply-chain.
- Parser and protocol tools support differential and structure-aware probing on
  local builds only; schema fuzzing against disposable localhost instances.
- Ledger: every tool run recorded; findings cite ledger lines; waivers signed and
  unexpired or the gap is named in the completeness gate.

Done for part 2: doctor clean or waivers signed, matrix validates, every run has a
ledger line, SARIF imports merged, gaps named for the gate.

Full tool inventory by weakness class: `references/tool-inventory.md`. Static pass feeds reviewers and never replaces them, per part 3 `references/upstream-review.md`.

Part 3 not installed: this part still runs alone. Say that the hunt itself, the matrix and the completeness gate were
not run.
