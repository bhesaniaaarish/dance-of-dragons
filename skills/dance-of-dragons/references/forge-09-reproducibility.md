# 09 — Reproducibility

Purpose: make a crash from six weeks ago reproduce byte-identically today. Without this, triage
is archaeology.

## 1. What must be pinned

| Layer | Pin | Where |
|---|---|---|
| Compiler | exact version | `Dockerfile.fuzz`, CI image |
| Build flags | full flag string | `fuzz/BUILD.md` |
| Sanitizer runtime | comes with the compiler | same |
| Target source | commit hash | crash report header |
| Dependencies | lockfile or vendored commit | repo |
| Corpus | commit or artefact id | crash report header |
| Environment | `ASAN_OPTIONS`, locale, ulimits | `fuzz/env.sh` |
| Kernel / libc (for native bugs) | container image digest | `Dockerfile.fuzz` |

## 2. The container

```dockerfile
FROM debian:12-slim@sha256:<digest>
RUN apt-get update && apt-get install -y --no-install-recommends \
    clang-18 llvm-18 cmake ninja-build gdb && rm -rf /var/lib/apt/lists/*
ENV CC=clang-18 CXX=clang++-18
ENV ASAN_OPTIONS=abort_on_error=1:detect_leaks=0:allocator_may_return_null=1
ENV UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=0
WORKDIR /src
```

Pin by digest, never by tag. `debian:12-slim` is a different image next month.

## 3. A crash record

Every crash gets a header file next to it:

```json
{
  "id": "C-0007",
  "found": "2026-12-20T04:11:00Z",
  "commit": "9f3c2ab",
  "flags": "-O1 -g -fsanitize=fuzzer,address,undefined",
  "compiler": "clang 18.1.3",
  "image": "sha256:...",
  "input": "crashes/crash-9f3c2ab-0007",
  "sanitizer": "AddressSanitizer: heap-buffer-overflow",
  "frames": ["parse_record parse.c:142", "parse_document parse.c:88"],
  "group": "a1b2c3d4",
  "status": "open"
}
```

`scripts/forge/triage.py --record` writes this.

## 4. The replay command

One line, always in the crash record:

```bash
docker run --rm -v "$PWD:/src" fuzz:9f3c2ab ./build/fuzz_parse crashes/crash-0007 -runs=1
```

If the replay needs anything else — an environment variable, a file, a specific CPU — that is a
reproducibility bug. Fix it before triaging.

## 5. Determinism checklist

| Source of variance | Fix |
|---|---|
| `time()`, `clock()` | inject a fixed clock in the harness |
| `rand()`, `random` | seed once, or stub |
| hash map iteration order | use an ordered container, or sort before use |
| thread scheduling | single-threaded harness, or TSan with `-fork=1` |
| ASLR | irrelevant for a sanitizer report, but pin with `setarch -R` if addresses matter |
| locale | `LC_ALL=C` in `fuzz/env.sh` |
| environment | pass nothing; `env -i` |
| CPU features | build with a fixed `-march` |

## 6. Long-term replay

Six months later, the compiler may be gone from the registry. Keep:

1. the container image digest, and the image itself in a registry you control;
2. the crash input, in `fuzz/regression/`, which the current build replays;
3. the sanitizer report, as text, in the issue tracker.

The regression corpus is the durable artefact: it does not need the old compiler, because it
replays on the current build.

## 7. Anti-patterns

- `latest` in the Dockerfile. Every rebuild is a different fuzzer.
- A crash record without the flag string. The report cannot be reproduced from the same source.
- Rebuilding with a newer sanitizer and calling the old report "stale". Re-verify, then update.
- Storing the crash only in a CI artefact that expires in 90 days.
