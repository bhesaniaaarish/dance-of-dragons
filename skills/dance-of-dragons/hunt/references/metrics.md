# Nine measures

Frozen before the measurement. `records.py show` prints them. Splits: `dev` was used while tuning and is marked "seen"; only a
`holdout` row with a baseline can be a record.

| Measure | Numerator | Denominator | Left out | Command |
|---|---|---|---|---|
| recall | defective cases with a tier A or B lead of the right family | defective cases | cases that do not build for the suite | `extbench.py SUITE --json`, `records.py suite` |
| false_alarms | defect-free cases with such a lead | defect-free cases | same | same |
| youden | recall minus false alarms | | | same |
| proof_pass | proofs that a second verification repeats | proof attempts | none | `records.py hunt DIR` |
| precision_settled | settled leads that were a bug or a vulnerability | settled leads | open leads | `records.py hunt DIR` |
| reached | tier A and B leads with a path from an entry point | tier A and B leads | none | `records.py hunt DIR` |
| coverage | exposure of hunted cells | exposure of all cells | waived cells count as not hunted | `records.py hunt DIR` |
| calibration | squared distance between stated probability and outcome | observations | under 30: no number | `evolve.py curve` |
| seconds_per_kloc | machine seconds of all stages | lines read, in thousands | reading by people or models | `records.py hunt DIR` |

A measure with an empty denominator is "not measured". It is never shown as 0 or 100 %.
