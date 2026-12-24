# Fuzzing and dynamic checks

Run on a local build, with networking removed. `fuzz.py` needs no extra tools. Use the engines in part 1
(forge) for long campaigns.

| Technique | Use it for | How |
|---|---|---|
| Coverage-guided | parsers and decoders in C, C++, Rust, Go | part 1 `forge-init.sh`; `fuzz.py targets REPO --emit DIR` writes first harnesses |
| Mutation without instrumentation | any program that reads a file or stdin | `fuzz.py mutate --seeds DIR --out DIR -- ./prog @@` |
| Record level | line, frame and length-prefixed protocols | `fuzz.py proto`: drops, repeats and reorders records |
| Structure-aware | formats with checksums, nesting or types | part 1 `seed-gen.py` with a grammar; fix the checksum in the harness |
| Differential | ports, rewrites, two parsers of one format | `fuzz.py diff --seeds DIR -- OLD --- NEW`: ideal for a Java to Rust migration |
| Property-based | money, state, encoding | jqwik, proptest, Hypothesis, fast-check: decode(encode(x)) = x; debits = credits; order of retries does not change the balance |
| Stateful | sessions, workflows, chaincode | generate call sequences; compare with a small model after each call |
| Allocation failure | error paths in C | `fuzz.py failalloc -- ./prog args` |
| Fault injection | services | fail the database, broker and clock in tests: time-out, duplicate, reorder, partial write |
| Concurrency | shared state | ThreadSanitizer, `go test -race`, loom, jcstress; repeat with random delays |
| API schema | HTTP and gRPC on localhost | Schemathesis (part 2) against a disposable instance |
| Configuration and arguments | command-line tools, config loaders | mutate the config file with `fuzz.py mutate` |
| Migration and SQL | schema changes, procedures | run up and down on generated rows; compare counts and sums |
| Regression | every fixed bug | keep the input; run it in CI on each change |

Build with `-fsanitize=address,undefined` first, then `memory` and `thread` in separate builds. Rust: Miri for
`unsafe`, `cargo fuzz` for parsers. Set time and memory limits, because a hang and a memory spike are findings.

A crash is one bug per cause, not per file: `fuzz.py` groups by failure and top frame and shrinks the input.
No crash after a campaign means the harness found none. Check coverage before trusting it.
