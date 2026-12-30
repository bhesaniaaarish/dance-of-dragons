# Changelog

All notable changes to this repository. Format follows Keep a Changelog;
versions follow Semantic Versioning. Each skill carries the same version as its
`SKILL.md` frontmatter and this file.

## [Unreleased]

## [2.43.0] - 2026-12-30

### Added

- **Discovery engine** in `skills/dance-of-dragons/hunt/`. `dragon.py REPO` runs every method and resumes where it stopped:
  value analysis across files for Python, Java, JavaScript, TypeScript, C and C++ (`sem.py`); 22 shapes of disagreement (`shapes.py`);
  sibling gaps, past fixes and round-trip relations; 27 checks for agents, MCP servers and skills, toxic tool combinations and tools changed
  after approval; a path from an entry point for each lead; and a skeptic that argues against it.
- **From lead to report:** `claim.py` (nine questions, CVSS 3.1 computed), `proof.py` (typed oracles, sealed run, control input, tied to
  the line), `export.py` (HackerOne, SARIF, difference between two hunts, root causes).
- **Coverage as debt:** `cells.py` lists what was looked at for what, and what is owed. `assume.py` attacks the reasons for "safe".
- **Learning loop with brakes:** `evolve.py` proposes rules from confirmed defects, tries them, promotes, demotes and rolls back.
- **Measurement:** `extbench.py` scores on OWASP Benchmark and NIST Juliet with a held-out half; `inject.py` estimates what a hunt misses.
- `advisor.py` (defense), `campaign.py` (forge), `fuse.py` (toolchain), 50 more table rules and 29 more tools (237).

### Fixed

- `vuln-finder.py prove` stopped with a NameError on every real proof; `scan` stopped on trees with shell, SQL, Solidity or protobuf.
- The hunt did not start on Python 3.10 and 3.11 in the release candidate; tested on 3.9, 3.10, 3.12 and 3.13.
- Configuration in a scanned repository (`core.fsmonitor`, text converters, filters) can no longer run a program.
- Gate tokens and ledger seals are keyed per machine and can no longer be recomputed by their holder.

### Changed

- Target code runs with a read-only system, no network, and empty home, temporary and run folders.
- A hunt folder that was not made on this machine is refused until `dragon.py adopt DIR`.

### Measured

- Held-out halves, run once: OWASP Benchmark Java 100 % found with 2.9 % false alarms, Python 100 % with 0.8 %, NIST Juliet C and C++
  (up to 12 cases of each class) 80.0 % with 7.2 %. OWASP is built from templates and overstates what real projects give.
- Precision on large real projects was not measured. Go, Rust, PHP and the other rules-only languages are weak.

### Added

- `skills/dance-of-dragons/scripts/selftest.sh`: one entry point that runs the
  defense, forge, toolchain, review and hunt selftests in turn and prints a single
  total (402 checks). It closes the gap that made `tools/pack.sh --check` fail with
  `scripts/selftest.sh missing or not executable`.

### Removed

- The two stray root-level `Dance of dragon danger mode for Uncensored` folders
  (the 2.4.0 zips and the v5.0 offensive document) are deleted, and with them the
  `tests/structure.py` walk exclusion that skipped those directories.

## [2.22.0] - 2026-12-25

### Added

- **`skills/dance-of-dragons/`** — the full package: `defense`, `forge`, `toolchain`
  (208 tools, capability matrix, pins, per-tool `REFERENCE.md` and `mcp.json`) and
  `review` (the twelve-role upstream-review pipeline) in one skill, plus the `hunt/`
  engine (rules, flow, taint, forensics, deviation, fuzz, board) and its references.
- `tests/structure.py` checks the new skill, skips placeholder paths (`<slug>`, `*.rc`)
  in the SKILL.md asset check, and allows the placeholder-marker pattern words in the
  scanner pattern files that match them on purpose.
- README: the full package, its halves (toolchain, review, hunt), the layout and the
  2.22.0 version badge.
- CI: the two Python 3.9-invalid f-strings in `hunt/scripts/engine.py`, the remaining
  ruff findings in the hunt and review scanners, and two shellcheck warnings are fixed;
  `pyproject.toml` ignores E701/E702 for the compact one-line scanners.

## [2.0.0] - 2026-12-21

### Added

- **Defensive tool catalogue** in `skills/dance-of-dragons-defense/references/13-defensive-tooling.md`:
  sixteen optional tools, each mapped to the reference it serves and the half of the work it
  supports. All are read-only assessment, detection content, or remediation under change
  control; none exploits, delivers a payload, or steals or cracks a credential.
- **Six install groups** under `scripts/install/groups/`, documented in `references/10-tooling.md`:
  - `posture` — checkdmarc, dnstwist, zlint, Zonemaster (email, DNS and certificate surface).
  - `detection` — Suricata, YARA, yarGen, Loki, Elastic detection-rules, LOLDrivers, GuardDuty
    Tester (detection engineering and validation).
  - `cloud-posture` — ScubaGoggles, Maester (Microsoft 365 and Google Workspace baselines).
  - `vuln` — Vuls (agentless host vulnerability detection).
  - `hardening` — ansible-hardening (CIS/STIG remediation, lab or approved change only).
  - `privacy` — Presidio (PII detection and anonymisation in the evidence bundle).
- **Enforced tool denylist** in `assets/tool-denylist.txt`: exploitation frameworks,
  command-and-control, credential theft and password cracking, refused by name. `selftest.sh`
  now fails if any denied tool appears in an install group, so the non-goals are checked in
  CI, not only stated. Where the scope guard governs which targets, the denylist governs which
  tools.

### Changed

- `install.sh` usage and `references/10-tooling.md` list the new groups.
- Version bumped to 2.0.0: new optional capability surface, no breaking change to existing
  scripts, scope enforcement or report formats. `dance-of-dragons-forge` is unchanged at 1.3.0.

## [1.3.0] - 2026-12-20

### Added

- **Brand and whitepaper.** Two-dragon emblem in `assets/brand/` (logo at 1024, 512, 256 and
  128 px, README banner, social preview), `docs/brand.md`, and the whitepaper in
  `docs/whitepaper.md` with a branded PDF edition.
- **Rules-of-engagement pre-flight checklist** in `assets/roe-template.md`: signatory verified
  per asset, blackouts, third-party consent, declared source IPs, tested SOC escalation path,
  stop-work conditions, NDA, insurance and safe harbour.
- **Detection coverage matrix.** `assets/purple-coverage.csv` holds one row per test
  (`technique,host,executed,detected,time_to_detect,rule,gap_owner`), and the new
  `scripts/coverage.sh record|summary|gaps` writes rows, prints detection rate with its
  denominator, median MTTD and the untested count, and lists every gap with its owner.
- **`assets/mitre-map.csv`**: the ATT&CK techniques this skill may test safely, mapped to a
  permitted test class and a reference file. A technique absent from the map is not testable
  under the skill's rules and is reported as "not tested, by design".
- **`assets/advisory-template.md`**: vendor advisory with CWE, CVSS vector, root cause at
  `file:line`, minimal reproduction and a 90-day coordination timeline. No working payload.
- **`assets/debrief-template.md`**: client debrief agenda, including the blind-spot table with
  an owner and a target date per gap, and a cleanup sign-off block.

### Changed

- CI: the Python 3.9 test leg runs on `ubuntu-22.04`, since current `ubuntu-latest` images no
  longer provide 3.9; actions bumped to `checkout@v5` and `setup-python@v6`.
- `scripts/report.sh build` reads `evidence/coverage.csv` and renders the detection section
  itself: tests recorded and executed, detection rate, median MTTD, and the gap table. With no
  coverage file the section says detection was not assessed rather than printing an empty table.
- `assets/report-template.md` gains correlated paths (individually medium, jointly critical), the
  `{{DETECTION_METRICS}}` and `{{DETECTION_GAPS}}` placeholders, and remediation horizons
  (immediate / 30 days / 90 days / backlog).
- `references/07-detection-validation.md` documents the matrix and the three rules that keep it
  honest; `references/08-evidence-report.md` adds the companion documents and a check for
  unfilled report placeholders.
- The combined `tools/single-skill/SKILL.md` routes the new assets and command, and both halves
  carry version 1.3.0.

## [1.2.1] - 2026-12-20

### Fixed

- **The combined `SKILL.md` had invalid frontmatter.** Its `description` contained a colon
  followed by a space (`... to test: executable scope ...`), which a plain YAML scalar cannot
  hold. Every uploader parses frontmatter with a real YAML parser, so the archive was rejected
  as "not a valid skill". The description is rewritten without it.

### Added

- `tests/structure.py` parses frontmatter with PyYAML when available and fails on invalid
  YAML; without PyYAML it rejects an unquoted value containing `: `.
- `tools/pack.sh` gates every packaged `SKILL.md` on the same rule, so an archive with broken
  frontmatter cannot be built, let alone shipped.
- A combined single-file bundle, `dist/dance-of-dragons.md`, for hosts that accept a document
  rather than an archive. `tools/bundle.sh --dir PATH` builds a bundle from any tree.
- `check_combined()` asserts the combined manifest names both halves and routes both halves'
  references and scripts.

## [1.2.0] - 2026-12-20

### Added

- **One combined skill package**: `dist/dance-of-dragons.zip` carries a single `SKILL.md` at
  the archive root with both halves inside it, for uploaders that accept one skill per
  archive. References are namespaced `defense-NN-*.md` and `forge-NN-*.md`; scripts and assets
  live under `scripts/defense/`, `scripts/forge/`, `assets/defense/`, `assets/forge/`, so
  same-named files (`lib.sh`, `doctor.sh`, `selftest.sh`) cannot collide.
- `tools/single-skill/SKILL.md`: the combined router, with both command tables and both
  definitions of done.
- `tools/pack.sh` builds the combined package and, in `--check`, runs both halves' self-tests
  from inside the extracted archive and verifies every path the router names.

### Changed

- Both `scripts/lib.sh` now find the skill root by walking up to the nearest `SKILL.md` and
  take the scripts directory from their own location. Every script therefore works unchanged
  when unpacked standalone, nested under `skills/<name>/`, or merged under `scripts/<half>/`.
  No script needs editing to move between layouts.

## [1.1.0] - 2026-12-20

### Added

- `tools/pack.sh`: builds the upload packages. Each skill zip carries `SKILL.md`,
  `references/`, `scripts/` and `assets/` at the archive root with no wrapping folder, which
  is what a skill uploader expects; the repository zip is built separately.
- `--check` mode extracts every package and runs that skill's own self-test plus the
  repository's structural checks, so a broken archive cannot be shipped.
- `dist/SHA256SUMS` covering every artefact.
- A packaging section in `README.md` and a per-target table in `docs/install-any-agent.md`.

### Fixed

- The 1.0.0 archive wrapped everything in a `dance-of-dragons/` folder, so an uploader saw no
  `SKILL.md` at the root and rejected it. The per-skill zips now have no wrapper.

## [1.0.0] - 2026-12-20

### Added

- `dance-of-dragons-defense` 1.0.0: scope enforcement (`scope.py`, `scope-guard.sh`),
  disposable lab with real container recreation on restore (`lab.sh`), telemetry capture,
  asset and identity inventory, finding lifecycle with schema validation, duplicate
  collapsing, CVSS v3.1 base scoring with business-impact adjustment, evidence manifests,
  report build, phase checkpoints with time burn-down, teardown, environment doctor,
  self-test, and a grouped installer with pinned versions.
- `dance-of-dragons-forge` 1.0.0: project scaffold for seven languages, harness lint for
  non-determinism and isolation smells, dictionary builder, corpus minimiser, crash triage
  with stack normalisation and grouping, coverage gate, execution-rate and flake benchmark,
  structured seed generator, doctor and self-test.
- 25 domain references, 15 asset templates, 6 test suites, one CI workflow, one bundle tool.
- `tools/bundle.sh` to flatten either skill into a single Markdown file for agents that
  accept only one document.

### Notes

- Deliberate non-goals, stated in both skills: no exploit weaponisation, no command and
  control, no evasion, no persistence, no exfiltration tooling, no anti-forensics.

## Super-army enhancement, 2026-12-26

Author: Aarish Bhesania. Additive only; nothing removed.

- Added super-army protocol: 10 fronts, coordinator, deduplication, sceptic board, completeness gate, second wave.
- Added 39-class attack taxonomy matrix with invariant, proof pattern and severity guide per class.
- Added prediction intelligence engine: 12 signals, ranked hunt queue, live re-scoring, calibration.
- Added upstream-review role army A to E, Historian, Skeptic, Reproducer, Chair rubric, Scribe ledger, Reporter, review loop and stage runbook.
- Added tool inventory and authorised pentest catalog by class, vendored versus external.
- Added all-languages and all-devices coverage packs and missing-coverage sweep.
- Added DRACARYS MODE on zero findings, noise forensics and forensic mode agents.
- Updated README, whitepaper, architecture and install documents with the enhancement, invoke phrases and test results: review 278, defense 36, forge 27, toolchain 28, all passing.

## MCP integration and agent integration (2026-12-26)

Author: Aarish Bhesania. Any MCP-capable agent can integrate Dance of Dragons
through `mcp/server.py`: Python 3 standard library only, stdio JSON-RPC, no
dependencies, no network port. Tools: `super_army_plan`,
`completeness_gate`, `prediction_queue`, `taxonomy`, `dracarys_checklist`,
`forensic_checklist`, `finding_note_template`. Prompts: `super_army_audit`,
`dracarys`. Resources: `dod://taxonomy`, `dod://finding-template`.
Configuration for generic stdio clients, Claude Code, Cursor and VS Code,
plus non-MCP routes (skill zip, folder skill, plain prompt preamble, CLI,
HTTP bridge note) are in `mcp/README.md`. Verified 2026-12-26: initialize,
tools/list and one call per tool passed locally.

## 2026-12-26 MCP integration

- Added `mcp/server.py` MCP server with seven tools, two prompts, two resources.
- Added `mcp/README.md` integration guide for MCP and non-MCP agents.
- Documentation updated: README, whitepaper, architecture, install guide, super-army doc.
- CI fixes: placeholder wording and relative documentation links corrected.


## Unreleased

- Fresh-clone fixes: packaged scripts invoke each other through `bash`/`python3`
  so selftests pass without the executable bit; super-army references, gate
  script and matrix assets added to the packaged skill; toolchain selftest
  treats the vendor tree as optional in a lean clone (28 checks); whitepaper
  PDF synced with `docs/whitepaper.md` in the Opaline v4 design with the
  original two-dragons logo; stray December 21 zip folder left in place as archive.
