# Everything in hunt

| Task | Run | Read |
|---|---|---|
| The whole hunt, resumable | `dragon.py REPO [--run-tests] [--wish TEXT]` | `discovery-engine.md` |
| Follow outside values across files | `sem.py REPO [--json]` | `discovery-engine.md` |
| Generic shapes behind recent findings | `shapes.py`, part of every scan | `discovery-engine.md` |
| Agents, MCP, skills, prompts | `aimcp.py REPO`, `aimcp.py selftest` | `ai-mcp-checks.md` |
| Tools of an agent, together and over time | `toolmap.py REPO`, `toolmap.py pin\|verify REPO FILE` | `ai-mcp-checks.md` |
| Trust crossings from the code | `boundaries.py REPO [--mermaid]` | `discovery-engine.md` |
| A path from an entry point | `witness.py REPO --id ID` | `discovery-engine.md` |
| Relations that must hold | `roundtrip.py propose\|run` | `round-trip-checks.md` |
| Assertions of the project's tests | `check-extract.py REPO --run` | `round-trip-checks.md` |
| A twin without its check | `sibling-diff.py REPO` | `discovery-engine.md` |
| Past fixes and what still looks like them | `lineage.py REPO [--commit REV]` | `discovery-engine.md` |
| Argue against every lead | `skeptic.py REPO` | `discovery-engine.md` |
| Test the reasons for "safe" | `assume.py add\|try\|recheck` | `discovery-engine.md` |
| Sealed proof, fix check, regression test | `proof.py build\|verify\|fixed\|regress` | `../assets/proof.schema.json` |
| Who can do what to whom; severity; chains | `claim.py new\|check\|packet\|chain\|score` | `discovery-engine.md` |
| Coverage cells, debt, request logs | `cells.py plan\|close\|waive\|status\|logs` | `discovery-engine.md` |
| Planted defects: what this hunt would miss | `inject.py REPO [--seed N]` | `benchmark.md` |
| Learning: observe, propose, trial, promote, demote, undo | `evolve.py cycle\|curve\|queue\|status\|rollback`, `rule-mine.py` | `learning-loop.md` |
| Labelled suites | `extbench.py SUITE --split dev` | `benchmark.md` |
| Record book, real fixes held out | `records.py show\|hunt\|suite\|timetravel` | `metrics.md` |
| SARIF, diff, root causes, HackerOne report | `export.py sarif\|diff\|roots\|h1` | `discovery-engine.md` |
| Promises of this version | `acceptance.py -v` | `upgrade-2.43.md` |
| Where the ideas come from | | `prior-art.md` |

Scripts are in `hunt/scripts/`, references in `hunt/references/`.

## From earlier versions

| Task | Open or run |
|---|---|
| Hunt engine — method, review board with CISO chair, invariants, taxonomy (512 weakness classes, method per class in `hunt/assets/coverage.csv`), fuzzing | `hunt/references/method.md`, `hunt/references/board.md`, `hunt/references/invariants.md`, `hunt/references/taxonomy.md`, `hunt/references/fuzzing.md` |
| Hunt scripts — rules, flow, taint, forensics, deviation, prediction, coverage, fuzz, dracarys, harden | `hunt/scripts/*.py` (selftest: `python3 hunt/scripts/selftest.py`) |
| Learning loop — after every hunt: record, promote, tighten, explain, close, export | `hunt/scripts/improve.py HUNT_DIR --note TEXT`, `hunt/references/learning-loop.md` |
| Autonomous layer — inventory, AST + pattern candidate hypotheses, provenance manifest, tamper verify, one-command run | `hunt/scripts/autonomous.py scan REPO --out DIR`, `hunt/scripts/autonomous-run.sh REPO [OUT]` |
| Benchmark programme — recall and false-positive rate over every rule's bad/good pair | `hunt/scripts/benchmark.py [--json]` |
| **Dragon Army** (super red team) — critique the hunt and the skill: open leads, missing proof, single reviewer, skipped methods, benchmark | `hunt/scripts/redteam.py HUNT_DIR`, `references/review-13-red-team.md` |
| Cyber tool watchlist — GitHub scan: SAST, SCA/SBOM, secrets, AI/MCP, pentest agents, how to add one | `references/review-14-tool-watchlist.md` |
| AST engine — Python `ast` call graph, interprocedural sink reachability, regex fallback for other languages | `hunt/scripts/ast_engine.py REPO [--depth N] [--json]` |
| Kernel — gate tokens (asset, gate, scope_generation; TTL, counter), hash-chained ledger with seals, scope engine (deny-before-allow, `*` one label, `**` one or more, NFC/punycode), quarantine, containment (nonce delimiter, collision escape, 64 KiB head+tail elision), redact-then-hash evidence, recall memory (decay, poison, two-failure suppression, engagement partition); exit 10 stale / 11 scope / 14 quarantine / 16 ledger break | `hunt/scripts/kernel.py selftest` (29 checks), `token issue|use`, `ledger append|seal|verify`, `scope HOST --allow P --deny P`, `quarantine status|reconcile DIR` |
| Mutation testing — flip comparisons/boundaries in the kernel, run its selftest, report survivors (a survivor in scope/gate blocks release) | `hunt/scripts/mutation.py [--max N]` |
| Super-army protocol — 39-class matrix, coverage universe, prediction engine, dracarys forensics, upstream review | `hunt/references/super-army.md`, `hunt/references/coverage-universe.md`, `hunt/references/prediction-engine.md`, `hunt/references/dracarys-forensics.md`, `hunt/references/upstream-review.md` |
| OS and AI coverage universe | `hunt/references/os-ai-coverage.md`, `hunt/assets/os-ai-coverage.csv` |
| Taxonomy MCP server | `hunt/mcp/server.py`, `hunt/mcp/taxonomy.json`, `hunt/mcp/README.md` |
| Super-army assets — matrix, completeness gate, entry-point inventory, finding note, ledger schema | `hunt/assets/super-army-matrix.csv`, `hunt/assets/completeness-gate.md`, `hunt/assets/entry-point-inventory.csv`, `hunt/assets/finding-note.yaml`, `hunt/assets/ledger-schema.sql` |
| Taxonomy manifest — versioned class list with sha256, checked by the gate | `hunt/assets/taxonomy-manifest.json` |
| Super-army gate | `hunt/scripts/super-army-gate.py MATRIX.csv --entrypoints ENTRY.csv [--supplement FILE | --no-supplement REASON]` — entry points mandatory; a `reviewer` column is required and every not-applicable row needs one; `evidence_ref` of the form `sha256:<64 hex>` is validated; the supplement is `hunt/assets/os-ai-coverage.csv` with status and evidence_ref filled in; neither option means INCOMPLETE |
| Super-army roles — part 1 (defense/forge) and part 2 (toolchain) contributions | `references/review-10-super-army-part1.md`, `references/review-11-super-army-toolchain.md` |
| Tool inventory | `references/review-12-tool-inventory.md` |
