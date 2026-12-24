# Review — invariant hunting, sixteen parts

The model underneath everything: **a defect is a reachable violation of an invariant the system
depends on but cannot enforce.** Four work items, in order — the invariant, its reachability, the
violation, the consequence. Parts 1–11 and 14–16 are the method; part 12 of the source (turning a
crash into control) is deliberately not carried here, because this half stops at a reproducer and a
patch. Part 13 (post-compromise forensics) belongs to the defense half, not the review half.

Use this with `references/review-00-doctrine.md` (the team), `references/review-02-runbook.md`
(the stages) and `references/review-06-weakness-taxonomy.md` (the classes). The parts are reading
order, not a sequence of stages.

---

# Part 1 — Systematic invariant extraction

Don't free-associate. Enumerate invariants from artifacts that already encode them.

**Type-level.** Fixed-width struct fields, `_Static_assert`, `__counted_by`, `__attribute__((nonnull))`, Rust lifetimes and `&mut` exclusivity, `readonly` in TS, `final` in Java, `const`. Every one is an author asserting something. Ask what breaks it at runtime.

**Contract-level.** Pre/post conditions in docstrings, `assert`, `BUG_ON`, `WARN_ON`, `panic!`, `unreachable!`, `debug_assert`, `CHECK()` macros, `requires` clauses, OpenAPI `minimum`/`maxLength`, JSON Schema, protobuf `optional`. These are the *explicit* invariants — the author told you where to look.

**Protocol-level.** Field ordering, magic constants, checksum coverage, state transitions in the RFC or the state enum, length prefixes, sequence windows. Now ask: which of these does the implementation skip, reorder, or apply after the data is consumed?

**Resource-level.** "Exactly one owner", "freed exactly once", "lock held on return", "fd closed on all paths", "buffer valid until callback completes". These are the ones compilers never check and reviewers never trace.

**Authority-level.** "Only the owner may read", "admin only", "tenant-scoped", "signed by us", "was in the allowlist at check time". The subtle failure is check-time-vs-use-time divergence, not a missing check.

**Monotonicity and uniqueness.** Counters only rise, nonces never repeat, IDs never collide, clocks move forward, filenames are unique in a directory. Any of these can be attacked by making the environment lie.

Write each invariant as a falsifiable sentence with a file:line. Then go find the falsifier. An invariant without a location is a feeling.

# Part 2 — Trust boundary cartography

Build a data flow diagram before reading any logic. Mark every crossing:

- socket → parser → handler → ORM → DB
- upload → temp file → scanner → converter → permanent store
- JWT → decode → claims struct → authorization decision
- path from request → `realpath` → `open` → downstream consumer
- user text → template → HTML → another user's browser
- model output → tool call → shell / filesystem / HTTP
- CI input → build script → artifact → deploy

For each crossing, answer three questions in writing:

1. Who validates here?
2. What exactly do they validate — raw form, parsed form, or a re-serialized form?
3. Which downstream component re-derives meaning from a *different* representation?

Question 3 is where 0-days live. Validation applied to form A while consumption uses form B is a bug even when the validator is perfect. Concretely:

- WAF normalizes `%2e%2e%2f`, origin decodes once and gets `..%2f`, filesystem decodes again and gets `../`.
- Proxy counts bytes in `Content-Length`, origin prefers `Transfer-Encoding` and chunks — desync.
- Auth layer checks the `Host` it parsed, framework routes on a differently-parsed authority with a `userinfo@` section.
- Linter reads the ZIP central directory, extractor reads local file headers — different names, different sizes.
- JSON parser keeps the first duplicate key, the policy engine keeps the last.
- Canonicalizer resolves symlinks, the consumer opens the unresolved path.
- Unicode form is NFC at comparison and NFD at lookup.

Also map **implicit boundaries**: `sudo` rules with wildcards, cron with inherited env, systemd unit `ExecStart` with shell expansion, container `entrypoint` from an env var, `PATH` lookups, dynamic loader search order, plugin directories, `.git/hooks`, package post-install scripts, `docker-compose` `build.args` with `$` interpolation.

# Part 3 — Arithmetic, the deepest vein

Not "find the overflow." Find the **divergence between the size used to allocate and the size used to copy**, which is usually not the same expression and often not in the same function.

**Truncation chains.** Trace the width at every hop:

```c
uint32_t total = hdr->count * hdr->elem;   // 32-bit wrap
size_t n = total;                          // widened, wrap preserved
buf = malloc(n);                           // small
for (i = 0; i < hdr->count; i++)           // 32-bit, large
    memcpy(buf + i * hdr->elem, src, hdr->elem);
```

The wrap survives the widening. Look for `uint16_t`/`uint8_t` headers driving `uint32`/`size_t` buffers, `int` fields on 64-bit, `atoi`/`strtol` results assigned to `int` before `malloc`.

**Signedness.** `read()` returning `-1` stored in `int`, compared `if (n < sizeof buf)` — passes. `size_t` subtraction underflow: `buf + (len - hdrlen)` with `len < hdrlen`. `strlen` of a non-terminated buffer. Negative array indices from parsed fields.

**Promotion rules.** `uint8_t a, b; a * b` promotes to `int`, so 200 * 200 = 40000 fits — but `a * b * c` may still overflow `int` with three bytes, and in C signed overflow is UB, so the optimizer may delete your `if (x < 0)` post-check entirely. Look for arithmetic on narrow unsigned types assigned back into wide types without intermediate widening.

**Allocator behavior.** `calloc(nmemb, size)` multiplies internally — glibc catches overflow and returns NULL, so unchecked `calloc` gives a NULL deref, not a heap overflow. `reallocarray`, `__builtin_mul_overflow`, `ckd_mul`, Rust `checked_mul`, Go's implicit bounds. Which is present tells you which failure mode to expect.

**Header arithmetic.** `payload = total - header`, `end = start + len`, `count = (size - 4) / stride`. Each is fine until `total < header` or `len` wraps `start`.

**Loop bounds derived from input.** `for (i = 0; i < hdr->n; i++)` where `n` is unchecked — either an OOB write or a huge CPU burn, depending on the array.

# Part 4 — Lifetime and ownership

**Refcount shapes.** Increment on a path that lacks the decrement, decrement in two places for one increment, decrement in a callback after the object is gone, `get` without `put` on the error branch, refcount stored in the object that gets freed. In kernel code: `kref`, `refcount_t` saturation, RCU grace period assumed but never entered, `call_rcu` on an object still reachable from a list.

**Reclamation windows.** Free while a workqueue item, timer, epoll registration, callback, or iterator still references it. Cancel-and-free without synchronizing on the in-flight operation. Close a socket while a `recv` thread is mid-copy.

**Aliasing.** `realloc` result assigned over a pointer also held elsewhere. `strtok` state clobbered by nested use. `strdupa`/`alloca` in a loop growing the frame. Two structs sharing one buffer with independent lifetimes.

**Destructor ordering.** Parent freed before children, container destroyed while a cursor is live, map cleared during iteration, stream closed before the buffered writer flushes.

**Revival.** Object resurrected from a weak ref or a global registry after the strong refs dropped.

# Part 5 — Error paths

The single richest area, because coverage tools show them cold and reviewers skim them.

Classify the failures:

- **Fail-open.** `if (auth_check() != OK) { log(); /* continue */ }`. Timeout treated as success. Empty result treated as "no restriction".
- **Ignored status.** `(void)write(...)`, `if (ret < 0) {}`, `errno` not checked after `close`/`fsync`, partial write assumed complete.
- **Cleanup omission.** Early `return` past the unlock, past the free of a partial allocation, past the refcount decrement, past the state reset.
- **`goto` misordering.** Labels in the wrong sequence so a jump frees something never allocated, or double-frees something freed on an earlier label.
- **Partial initialization then use.** Struct filled field by field, error on field 3, struct handed to a consumer that assumes all fields.
- **Status collapse.** Three distinct errors mapped to one code, caller handles only one.
- **Error-message content.** `strerror(errno)` echoed to the client, SQL text in the 500 page, stack trace with file paths.

Read every `goto cleanup`, every `defer`, every `try/finally`, every `errdefer`, and check the order matches the allocation order exactly reversed, with nothing freed twice on a shared label.

# Part 6 — Concurrency

**Double fetch.** Kernel reads a userspace field twice — once to size, once to copy — and the thread changes it between. Same in any shared-memory IPC.

**Check-then-act on the filesystem.** `access()` then `open()`, `stat()` then `fopen()`, `realpath()` then `open()`, `mkdir()` then `chdir()`, existence test then create. Fixes: `O_NOFOLLOW`, `openat` with dirfds, `openat2` with `RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS`, `O_TMPFILE`, `O_EXCL` on the create.

**Lock discipline.** Lock ordering inversions across two structures, lock released before the protected value is consumed, recursive acquisition of a non-recursive mutex, lock held across a blocking call, `trylock` failure ignored, per-object lock while a global list is walked.

**Memory ordering.** `relaxed` where `acquire`/`release` was needed, a flag published before the data it guards, `volatile` mistaken for a barrier, seqlock read without a retry check.

**Atomicity of compound updates.** `x++` on a shared counter, read-modify-write on a balance, two writers appending to one file, `mkdir -p` racing, `touch` racing.

**Signal and async contexts.** Non-async-signal-safe calls inside a handler (`malloc`, `printf`, `syslog`), reentrancy via `SIGALRM` interrupting the same function, `errno` clobbered across a handler.

**Cancellation.** Thread cancelled while holding a lock or mid-`malloc`, `pthread_cleanup_push` missing, coroutine destroyed at a suspension point with locals alive.

# Part 7 — Normalization and canonicalization

The pattern: **comparison uses one form, consumption uses another.**

- Percent-encoding: single vs double decode, `%2e%2e`, `%252e`, overlong UTF-8, `%00` truncation, `+` as space only in query strings.
- Path: `..;`, trailing slash, trailing dot, repeated separators, `/./`, backslash as separator on Windows, UNC `\\host\share`, `\\?\` prefix disabling normalization, 8.3 short names (`PROGRA~1`), NTFS alternate data streams `file.php::$DATA`, case-insensitivity vs case-sensitivity across layers.
- Unicode: NFC vs NFD vs NFKC vs NFKD, Turkish dotless `ı` in case folding, `ß`→`ss`, zero-width joiners, RTL override `U+202E` in filenames, homoglyph domains, punycode `xn--` vs raw, IDNA2003 vs IDNA2008 divergence.
- DNS: trailing dot making `example.com.` distinct from `example.com`, mixed case, CNAME to an internal name, wildcard certificates and label counting.
- URLs: `user:pass@host` parsing, `@` in the path, decimal/octal/hex IPv4 (`2130706433`, `0177.0.0.1`, `0x7f.1`), IPv6 zone IDs `%25eth0`, missing-scheme handling, backslash in authority, whitespace trimming differences.
- Numbers: leading zeros read as octal, `+`, `0x`, whitespace, `1e3`, `NaN`, `Infinity`, locale decimal comma.
- Case: `.PHP` vs `.php` in an upload check that the web server later executes.

Method: find the compare, find the use, diff the forms. If the forms can differ, the check is decorative.

# Part 8 — State machines

Enumerate states from the enum, the DB status column, the session flags, the object lifecycle. Draw the intended graph. Then find the edges that exist in code but not in the graph:

- **Resume/retry/replay** — a flow that resumes from a stored step index without verifying the steps ran.
- **Out-of-band mutation** — an admin endpoint that moves state while a user flow is mid-way.
- **Terminal bypass** — jumping straight to `COMPLETE`, refunding a `CANCELLED`, re-verifying a `VERIFIED` account to reset limits.
- **Interleaving** — two requests in step 2, both succeed, both advance to step 3, the side effect runs twice.
- **Missing idempotency** — no key on a payment, so a network retry double-charges.
- **Rollback gap** — a failure in step 4 leaves steps 1-3 committed.

Tools: model the machine in TLA+ or Alloy for the critical flow, or just build a table of (state × endpoint × actor) and mark the cells the code allows versus the cells the design intends.

# Part 9 — Source probes

Greps that pay, beyond the earlier list:

```c
// size divergence
malloc(.*-.*\)      // subtraction in an allocation size
memcpy\(.*,.*, *len\)   // then check where len came from
realloc\(.*,.*\*      // multiply without overflow check

// unchecked
if \(!.*\) *return;   // silent success-path bail
\(\w+\)\s*\w+\(\)      // cast-away of a return value
atoi|atol|strtol       // then the assignment width

// lifetime
free\(|kfree\(        // then check every later use of the same name
->free\(|close\(

// path
realpath|access\(|stat\(|O_CREAT
snprintf\(.*%s.*\)    // truncation + return value misuse

// auth ordering
// find the handler, then look above the sink for the check
```

Managed-language equivalents: `==` on objects, `.equals(`, `parseInt(` without radix, `Number(`, `JSON.parse(`, `Object.assign(`, `__proto__`, `dangerouslySetInnerHTML`, `innerHTML =`, `document.write`, `eval(`, `new Function(`, `child_process`, `exec(`, `shell: true`, `path.join(` with a leading-slash second arg, `require(` with a variable, `include`/`require` in PHP, `unserialize(`, `pickle.loads`, `yaml.load` (vs `safe_load`), `Marshal.load`, `eval` in Ruby, `ObjectInputStream`, `XStream`, `SpEL`/`OGNL` expression entry points.

# Part 10 — Forensics: reading the trail others left

**Patch diffing, done properly.** Get the fix commit. Revert the test. Read the message for the author's model of the bug. Identify the *missing* check, not the added one — then grep every call site of the same function for the same omission. Then grep the sibling functions of the same file, then the same directory, then the same pattern repo-wide. Real projects routinely yield 3-10 more hits per patch. Variant analysis on a patch is the highest-yield technique available to a single researcher.

**Near-miss mining.** Fixes with no CVE in a project that normally files them. Commits titled "harden", "tidy", "defensive", "handle edge case", "oops". Diffs that are 40 lines of refactor plus 2 lines of validation — the 2 lines are the bug.

**Binary diffing.** For closed source: diff two builds, sort functions by size/edge-count delta, find the one that gained a bounds check, decompile it, recover the struct layout from the surrounding accesses, then reason about what the pre-patch version accepted.

**Corpus and CI artifacts.** OSS-Fuzz issue trackers, syzkaller dashboards, `crash-*` files committed by accident, `fuzz/corpus` diffs showing someone just hit something, `.github/workflows` with `continue-on-error` on the security job.

**Provenance.** Hash every binary, compare against the vendor build, verify signatures, check `mtime` against the package DB, look for signed-but-repacked, check whether the toolchain pinned in CI matches the released artifact.

**Error-string mining.** `grep -r "should never\|unreachable\|BUG:\|WARN_ON\|panic(\|assert"` — every hit is a developer declaring an invariant they chose not to handle.

# Part 11 — Probing with instrumentation

**Harness design.** Fuzz the smallest unit that still crosses a boundary. Strip transport, auth, DB. Feed the parser directly with a memory buffer. A harness that boots the whole app finds almost nothing because the corpus never gets deep.

**Snapshotting.** `fork()` after expensive init, or `LLVMFuzzerInitialize` + persistent mode, so each iteration begins at depth.

**Oracles beyond crashes.** ASan, MSan, UBSan, TSan, `-fsanitize=implicit-conversion,integer`, plus: assertion failures, leaks, timeouts, OOM, and — best of all — **differential** oracles. Feed the same input to two implementations and flag any divergence in output, status, or state. That finds logic bugs, which no sanitizer will.

**Structured input.** Grammar generators, `libprotobuf-mutator`, dictionaries of real tokens, corpus seeded with valid-but-degenerate documents, custom mutators that preserve the checksum so you reach the post-checksum logic.

**Stateful sequences.** Model the protocol, drive multi-request sequences, keep a persistent context, replay recorded session prefixes with mutations.

**Manual instrumentation.** `rr` for deterministic replay of a flaky race, hardware watchpoints on the field that matters, `mprotect` guard pages at buffer edges to convert silent overreads into faults, `bpftrace` for syscall-arg tracing, ASan shadow inspection to read what landed where.

**Triage.** Dedupe by stack hash, then by root cause. Then ask whether the crash site is the bug site — usually it's three frames downstream, and the real defect is a truncated length or an unchecked index at the source.

# Part 14 — Attack your own finding

- Is the input truly attacker-controlled, or does an earlier layer clamp it?
- Is the path reachable in the *shipped* config, or only with `--debug`?
- Does a mitigation reduce it to a crash?
- Is this the bug site or a symptom three frames down?
- Does the maintainer already know — issue tracker, branch, changelog, `FIXME`?

Severity derives from preconditions, impact, reliability, and blast radius — in that order, not from the CVSS calculator.

# Part 15 — Cognitive discipline

- **Distrust the docstring.** Read what the code does, then what the caller assumes. The gap is the bug.
- **Follow the awkward code.** The `#ifdef` maze, the retry loop with three flags, the `_v2` function with an apologetic comment. Someone fought the design there.
- **Hunt invariants, not files.** "Every path into `parse_hdr` must check `magic`" is a query. "Audit `parser.c`" is a chore.
- **Assume interruption.** The check present in one branch and absent in its sibling is the most common real bug in shipping code.
- **Kill sunk cost.** An hour in a clean function means leave.
- **Write the invariant down the instant you find it**, then immediately enumerate the other call sites that assume it.
- **Keep a find journal** — shape, file, verdict, including dead ends. Re-read it before each new target; your own past misses are the best corpus you'll ever have.

# Part 16 — Reachability proof

Before weaponization, prove the path:

- Call graph from a boundary to the sink, with every gate annotated (config check, feature flag, compile-time `#ifdef`, capability requirement, size threshold).
- Which gates are on in the default build? Which are on in *this* deployment?
- Is there a shorter path that skips the gate — a second caller, an ioctl, an admin endpoint, an import path?
- Can the gate be turned on by the attacker (env var, config upload, feature toggle)?

A bug behind a default-off flag is a different report from one on by default. Note it either way.

---

The diagram at the top is the loop, and the loop only works if every arrow is cheap. Depth on one surface plus volume of probes beats breadth every time — the intelligence goes into *choosing the surface* and *recognizing the broken invariant* when a probe surfaces it. Keep the artifacts: exact input, build hash, stack, memory layout, mitigation state. A finding you can't reproduce is a rumor.

Want me to build a hunt plan for one target type, write a harness and corpus strategy for a parser, or walk through patch-diffing and variant analysis in detail?
