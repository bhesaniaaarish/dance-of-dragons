# 03 — Sanitizers

Purpose: what each sanitizer finds, the flags that matter, and the false positives that waste
your week.

## 1. Which one

| Sanitizer | Finds | Cost | Use when |
|---|---|---|---|
| ASan (AddressSanitizer) | heap/stack/global overflow, use-after-free, double free | ~2x | always, first |
| UBSan | signed overflow, misaligned access, invalid shifts, null deref | ~1.2x | always, with ASan |
| MSan (MemorySanitizer) | reads of uninitialised memory | ~3x | parsing untrusted bytes, once the code is clean under ASan |
| TSan (ThreadSanitizer) | data races | ~5-15x | concurrency bugs, not general fuzzing |
| KASAN | kernel memory errors | high | kernel modules |
| HWASan | memory errors on AArch64 with less overhead | ~2x | large targets, Android |
| LSan | leaks | ~1.1x | end of a run, not per input |

## 2. Flags that matter

```bash
# AddressSanitizer + UndefinedBehaviorSanitizer, the default pair
clang -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer \
      -fsanitize-recover=undefined -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION \
      -o harness harness.c target.c

# MemorySanitizer needs every object instrumented, including libc++
clang -g -O1 -fsanitize=memory -fsanitize-memory-track-origins=2 \
      -fno-omit-frame-pointer -stdlib=libc++ -o harness_msan harness.c target.c

# libFuzzer + coverage, the fuzzing build
clang -g -O1 -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer \
      -o fuzzer fuzz_target.c target.c
```

| Flag | Why |
|---|---|
| `-O1` | fast enough, and keeps stack traces readable |
| `-g` | without it, every report is addresses |
| `-fno-omit-frame-pointer` | usable stacks |
| `-fsanitize-recover=undefined` | keep fuzzing after a UBSan report instead of aborting |
| `-DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION` | lets libraries skip slow paths |
| `-fsanitize=fuzzer-no-link` | instrument a library you link into the fuzz binary |

## 3. Environment that makes reports usable

```bash
export ASAN_OPTIONS=abort_on_error=1:detect_leaks=0:allocator_may_return_null=1:symbolize=1
export UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=0
export MSAN_OPTIONS=halt_on_error=1:exit_code=86
```

- `detect_leaks=0` during fuzzing: a leak per input is noise, run LSan separately at the end.
- `allocator_may_return_null=1`: a huge allocation should return NULL and be handled, not abort
  the process — unless you are specifically testing OOM handling.
- `halt_on_error=0` for UBSan: keep exploring after a report.

## 4. Reading a report

```
==12345==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x60200000eff1
READ of size 1 at 0x60200000eff1 thread T0
    #0 0x4f3a1b in parse_record /src/parse.c:142:9
    #1 0x4f3c02 in parse_document /src/parse.c:88:5
```

The frame inside the project is the bug site. The allocation stack (printed below) tells you
where the buffer came from. A report whose only frames are in `libc` is usually a harness bug.

## 5. False positives and noise

| Symptom | Cause | Fix |
|---|---|---|
| Every input reports a leak | `detect_leaks` on, target allocates per call | `detect_leaks=0` during fuzzing |
| UBSan fires on `-INT_MIN` in library code | defined-by-practice, not by standard | suppress with a file-level `no_sanitize` and a comment |
| MSan reports in system headers | uninstrumented dependency | build the dependency with MSan or skip MSan for that target |
| ASan reports in `dlopen` | uninstrumented plugin | out of scope for this harness |
| TSan reports on atomics | missing annotations in the library | verify before filing |

Suppressions go in `fuzz/sanitizer.supp` and are committed:

```
# fuzz/sanitizer.supp
leak:libssl
interceptor_via_fun:third_party_log
```

## 6. Sanitizer coverage across a project

| Build | Purpose | When |
|---|---|---|
| `-fsanitize=fuzzer,address,undefined` | the fuzzing build | every session |
| `-fsanitize=memory` | uninitialised reads | weekly, on the same corpus |
| `-fsanitize=thread` | races | only for concurrent targets, with a stateful harness |
| `-fsanitize=leak` | leaks | end of campaign, on the corpus |

One build cannot do all four: MSan and ASan are mutually exclusive, TSan excludes ASan.

## 7. Anti-patterns

- Fuzzing an `-O2` build without `-g`. The report is unreadable, so nobody fixes it.
- Turning off a sanitizer because it "found too much". Each report is either a bug or a
  suppression with a comment; there is no third option.
- Running MSan against a target whose dependencies were not instrumented. Every report is noise.
- Trusting a clean run on a build that did not actually link the sanitizer runtime. Verify with
  `ldd` and one deliberate crash.
