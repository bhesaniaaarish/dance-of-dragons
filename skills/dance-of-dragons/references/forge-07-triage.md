# 07 — Triage

Purpose: turn a directory of crashes into a ranked list of distinct bugs, then read exactly one
stack per bug.

## 1. The funnel

```
crashes/  ──> dedup by normalised stack ──> minimise ──> root-cause ──> classify ──> report
 2000 files            37 bugs               37 files      1 per bug      severity
```

## 2. Normalisation

A stack is stable when you remove everything that varies between runs:

| Vary | Normalise to |
|---|---|
| addresses (`0x4f3a1b`) | removed |
| offsets (`+0x1a`) | removed |
| paths (`/home/x/build/`) | basename only |
| line numbers | kept: they identify the frame |
| thread ids | removed |
| iteration counts, timestamps | removed |

`scripts/forge/triage.py` does exactly this, then hashes the top N frames of the project (frames
inside `libc`, `libstdc++` and the sanitizer runtime are dropped, because they are the same for
every crash of a class).

## 3. Minimisation

```bash
# libFuzzer
./fuzzer -minimize_crash=1 crashes/crash-abc -exact_artifact_path=min.bin

# AFL++
afl-tmin -i crash -o min.bin -- ./fuzzer @@

# generic
creduce --timeout 300 ./reduce.sh crash.c
```

A minimised input is small enough to read, which is how you find the actual bug rather than the
symptom.

## 4. Classification

| Class | Signal | Next step |
|---|---|---|
| Memory safety | ASan report with a project frame | root-cause, then severity by reachability |
| Uninitialised read | MSan report | check whether the value reaches output |
| Undefined behaviour | UBSan report | check whether the compiler exploits it |
| Assertion / abort | `assert` in a project frame | decide whether the assert is the bug or the code |
| Timeout / hang | no report, killed by timeout | algorithmic complexity; measure input size scaling |
| OOM | allocation failure | usually a length field; cap it in the harness |
| Leak | LSan report at end of run | severity by growth rate |

## 5. Root cause in five steps

1. Reproduce in the sanitizer build: `./fuzzer min.bin -runs=1`.
2. Read the report bottom-up: allocation stack first, then the faulting frame.
3. Find the invariant that was violated (length, index, lifetime, initialisation).
4. Find where the invariant should have been established.
5. Write the fix, then add `min.bin` to `fuzz/regression/`.

## 6. Severity

| Reachability | Memory corruption | Uninitialised read | Assertion |
|---|---|---|---|
| Default config, untrusted input | high/critical | medium/high | low/medium |
| Non-default flag | medium | low/medium | low |
| Only reachable in tests | low | low | info |

Multiply by exposure: a parser that runs on uploaded files in a multi-tenant service is not the
same as one in a local CLI.

## 7. Reporting upstream

Include: version or commit, build flags, the minimised input (base64 for binaries), the full
sanitizer report, and the expected behaviour. Never include a weaponised exploit.

## 8. Anti-patterns

- Reading stacks in file order. Rank by frequency and by depth of the project frames.
- Fixing the crash site without asking why the input reached it.
- Deleting crashes because "they are all the same". Prove it with the group hash.
- Minimising before deduplicating: you will minimise the same bug 40 times.
