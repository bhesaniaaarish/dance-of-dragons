# Relations that must hold

`roundtrip.py propose REPO` lists pairs and functions whose names suggest a relation. It asserts nothing. Copy the ones that the
documentation or the design really promises into `REPO-hunt/relations.json`, then `roundtrip.py run`.

| Relation | Promise | Typical find |
|---|---|---|
| roundtrip | decode(encode(x)) == x | a lost character, a changed type |
| injective | different x, different result | cache keys and signatures that collide |
| idempotent | f(f(x)) == f(x) | normalisation that can be split in two |
| order-independent, commutative | order does not matter | map order in a signature |
| monotonic | more in, not less out | limits that wrap |
| conserves | the sum stays | rounding in money |
| twin | two implementations agree | a check on one path only |
| total | no crash on any input of the domain | parsers |
| pure | same input, same result | hidden state |

Results: `violated` with the smallest input, `holds` for the number of cases that ran, `not-run`, and `declaration-error` when the
declaration itself is wrong. A wrong declaration is never reported as a defect of the code.

`check-extract.py` takes assertions from the project's own tests. Those that need a fixture or a surrounding block are listed as
unreachable with the reason. A neighbour of a tested input that crashes is a lead which cites the test.
