# What was measured

Three rules: the numbers come from `extbench.py` on public suites that carry their own answers; half of each suite, chosen by a hash of the
case name, was held out and not looked at while rules were written; and what was tuned is called tuned. The engine's own examples
(`benchmark.py`, 274 rules) always pass. That shows that the rules load. It says nothing about finding defects.

Found: share of the bad cases with a lead of tier A or B in the right class. Alarms: the same for the safe cases. J is the difference.

## Held-out half, run once after the last change

Measured once on 30 December 2026, after the reviewer passed the release. Nothing was changed afterwards to move these numbers.

| Suite | Cases | Found | Alarms | J |
|---|---|---|---|---|
| OWASP Benchmark, Java | 1365 | 100.0 % | 2.9 % | 0.97 |
| OWASP Benchmark, Python | 628 | 100.0 % | 0.8 % | 0.99 |
| NIST Juliet, C and C++, up to 12 cases of each class | 782 | 80.0 % | 7.2 % | 0.73 |

The C and C++ alarm rate is higher here (7.2 %) than on the half that was tuned on (3.3 %). Quote the held-out figure.

## Development half, tuned on

| Suite | Cases | Found | Alarms | J | 2.42.0, whole suite |
|---|---|---|---|---|---|
| OWASP Benchmark, Java | 1375 | 100.0 % | 1.2 % | 0.99 | 57.6 % found, 24.0 % alarms |
| OWASP Benchmark, Python | 602 | 99.5 % | 0.8 % | 0.99 | 32.3 % found, 8.7 % alarms |
| NIST Juliet, C and C++, up to 12 cases of each class | 790 | 79.2 % | 3.3 % | 0.76 | 31.9 % found, 5.1 % alarms |

## Read this before you quote a number

- **OWASP Benchmark is made from templates.** The held-out half shares them with the other half. So its number shows that the engine follows
  values through that code; it does not show how it does on yours. Real projects are harder in every way.
- **Pairs written by an independent reviewer who had not seen the rules, first run, before anything was fixed:**

  | Round | Pairs | Found | Alarms on the safe twin |
  |---|---|---|---|
  | 1: single files | 28 | 24 (86 %) | 4 (14 %) |
  | 2: several files, frameworks, archives, agents, C lifetimes | 23 | 20 (87 %) | 6 (26 %) |
  | 3: languages with value analysis (Python, Java, JavaScript, C) | 9 | 6 (67 %) | 1 (11 %) |
  | 3: languages with rules only (Go, PHP, Rust, C#, Kotlin) | 11 | 4 (36 %) | 1 (9 %) |

  A fourth set of 12 pairs, written after those fixes, scored 10 found and 1 alarm on its first run.
  Where values are followed, 50 of 60 were found and 11 safe twins raised an alarm. Where only rules look, 4 of 11 were found.
  These are the numbers here that resemble new code. They are small sets by one author. Every miss and all alarms but two were fixed
  afterwards, so the 87 pairs in `assets/review-cases.json` are a regression test now and no longer a measurement.
- **Weak classes in Juliet, development half:** unsigned values stored as signed (CWE-196, 0 of 8), a return value nobody checks (CWE-252, 2 of 12),
  endless loops (CWE-835, 2 of 4), values never set (CWE-457, 7 of 12), sizes from outside (CWE-680 and 789, 7 of 12 each).
- **Planted defects** (`inject.py`) in three real projects: where a check was removed, 5 of 5 were found; where it was only weakened, 5 of 21.
- **Large real projects: precision was not measured.** Leads were read by hand on nine projects and used to remove false alarms, and many of the
  rest were not defects. A lead is a question. `claim.py` and `proof.py` exist because of that.
- **Not measured:** Go, Rust, PHP, C#, Ruby, Swift, Kotlin and Solidity on a labelled suite; business logic; anything that needs a running system.
- Nothing here supports a figure such as 99.999 %. An engine cannot know what it does not see. `cells.py` states what was not looked at, and
  `inject.py` estimates the rest for the project at hand.

## Do it again

```bash
python3 hunt/scripts/extbench.py PATH/BenchmarkJava --kind owasp --split dev        # tune on this
python3 hunt/scripts/extbench.py PATH/BenchmarkJava --kind owasp --split holdout    # look at this once, before a release
python3 hunt/scripts/records.py suite NAME result.json --split holdout              # into the record book
```

A rule written after looking at a held-out miss moves that half into development. Take a new suite then.
