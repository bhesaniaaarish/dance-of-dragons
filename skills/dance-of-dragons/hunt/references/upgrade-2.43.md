# Version 2.43.0

## What was wrong in 2.42.0

| Finding | Now |
|---|---|
| `vuln-finder.py prove` stopped with a NameError on every real proof | fixed, tested |
| `scan` stopped on any tree with shell, SQL, Solidity or protobuf files | fixed, tested |
| `autonomous.py` called itself 2.28.0 and was ten patterns | reads the version of the bundle and adds the discovery engine's leads |
| 237 or 208 tools, depending on the page | 237 everywhere; `fuse.py registry` checks numbers, slugs and names |
| description of 1,025 characters failed three self-tests | 923 |
| "100 % recall" measured rules on their own examples | labelled suites, with a part held out (`benchmark.md`) |
| any crash satisfied any oracle | typed oracles; a crash never proves an access or crypto defect |
| gate tokens could be recomputed by the holder | keyed with a per-machine secret; seals too |
| 23 surviving mutants in scope and gate logic, 3 of them real gaps | 0 of 25 survive |
| the call graph of `ast_engine.py` followed one step | follows all steps up to the limit |
| "never fired" rules were matched by name parts | by identity |
| the completeness gate accepted any text as evidence | `--repo DIR` requires that named files and lines exist |

## New

hunt: `sem.py` with front ends for Python, Java, JavaScript, TypeScript, C, C++; `shapes.py`; `aimcp.py`; `toolmap.py`; `witness.py`;
`skeptic.py`; `claim.py`; `proof.py`; `roundtrip.py`; `check-extract.py`; `sibling-diff.py`; `lineage.py`; `boundaries.py`; `assume.py`; `cells.py`;
`inject.py`; `rule-mine.py`; `evolve.py`; `records.py`; `export.py`; `dragon.py`; 50 more table rules, among them C#, Ruby, Swift,
Solidity, shell and protobuf. defense: `advisor.py`. forge: `campaign.py`. toolchain: `fuse.py`.

## After an independent review

A second model attacked the release candidate, failed it five times and passed it on the sixth. What it broke is now closed and tested in `acceptance.py`:

| It showed | Now |
|---|---|
| the hunt did not start on Python 3.10 and 3.11 | tested on 3.9, 3.10 and 3.13 |
| a project's git configuration ran programs during a scan | every call to git switches off what the project's configuration could start |
| no command wrote the file that the claim gate reads | `proof.py verify` writes it, sealed with this machine's key, and `claim.py check` runs the proof again |
| a program that prints its input, or decodes and prints it, was "proven" | evidence must not stand in the input in any usual encoding; a sanitizer report counts only from a binary built with it; a computed mark shows that the input reached the reported line. A harness written to deceive still can, so a second reviewer reads it |
| an empty folder counted as fixed | the control must run and give the same result as before |
| target code could write outside its copy, read the home folder, and take the first version of the jail apart | read-only system, empty home, temporary and run folders, own process table, no capability left, no terminal, shared memory, keys or devices of the caller; before every verdict the jail is attacked from inside |
| a hunt folder shipped with a project was trusted, with its verdicts | every command refuses it until a person adopts it |
| a submodule was dropped without a word, and one odd file switched off the value analysis for all | inner repositories are read, missing ones are named, and a file that breaks the parser costs only itself |
| one comment, one zero byte or a folder name hid a file | small files marked as generated are read, and everything that was not read is named with the reason in `dragon.md` |
| a file name wrote a section into the report | control characters are escaped in every report |
| a 15 KB file held the scan for minutes | the slow readers were rewritten, each file has a time limit, and a file that hits it is named |

## Left out on purpose

- Tables of persistence and evasion techniques for each operating system, which one plan asked for. They contradict the non-goals of
  this skill. The useful half of that package, a proof from the reduced input alone, is in `proof.py`.
- Container images pinned by digest for the sealed run. The run uses a private copy, no network, a read-only system, an empty home folder and
  limits. Where the host cannot take the network away, `proof.py` refuses to give a verdict; where it cannot seal the file system, it says so.
- A time-travel set with real entries. `records.py timetravel` checks one; none is bundled, because no list of fixes after the cutoff
  was verified for this release.

## What cannot be claimed

No number of 99.999 % exists for finding unknown defects, for this or any other tool. `benchmark.md` has what was measured.

## Hosts

Proof and fuzz runs need unprivileged user namespaces (`unshare -rn`). Where a host blocks them, as Ubuntu 24.04 does by default,
the run is refused and `acceptance.py` reports the tests that run target code as skipped. Run inside a container started with `--network none` and
set `DOD_NO_NET=1`.
