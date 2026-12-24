# 02 — Harness patterns

Purpose: the shapes that work, per language, and the isolation rules that make them
deterministic.

## 1. The universal shape

```
one input buffer  ->  target entry point  ->  free everything  ->  return
```

No globals survive between iterations. If the target keeps state, the harness must reset it or
the fuzzer will find the same "bug" in a corrupted state forever.

## 2. C / C++ — libFuzzer

```c
#include <stdint.h>
#include <stddef.h>

int parse_document(const uint8_t *data, size_t len);   /* the target */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8 || size > (1u << 20)) return 0;        /* bounded */
    parse_document(data, size);                          /* result ignored on purpose */
    return 0;
}
```

Rules:

- Never call `main()`. If the target is only reachable through `main`, extract the body into a
  function first — that refactor is usually the highest-value change in the project.
- Ignore the return value. You are looking for crashes and sanitizer reports, not assertions.
- Cap `size`. A 500 MB input spends the budget in the allocator.
- Free nothing that the library allocates and the library does not free; that is a finding.

## 3. Structured input — FuzzedDataProvider

```cpp
#include <fuzzer/FuzzedDataProvider.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzedDataProvider fdp(data, size);
    const uint8_t version = fdp.ConsumeIntegralInRange<uint8_t>(1, 3);
    const auto flags = fdp.ConsumeIntegral<uint8_t>();
    const auto blob = fdp.ConsumeRemainingBytes<uint8_t>();
    parse(version, flags, blob.data(), blob.size());
    return 0;
}
```

Use this when the format has fields before the payload, so mutations land in the payload.

## 4. Rust — cargo-fuzz

```rust
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 8 || data.len() > 1 << 20 { return; }
    let _ = my_crate::parse_document(data);
});
```

Add `arbitrary` when the input maps to a struct; add `fuzz/README.md` with the exact
`cargo fuzz run` command.

## 5. Go — native fuzzing

```go
func FuzzParseDocument(f *testing.F) {
    f.Add([]byte("PARS\x01\x00\x00\x00"))
    f.Fuzz(func(t *testing.T, data []byte) {
        if len(data) < 8 || len(data) > 1<<20 { return }
        _ = ParseDocument(data)
    })
}
```

Go's fuzzer recovers panics; it does not catch data races or silent corruption. Pair it with
`go test -race` on the corpus.

## 6. Python — Atheris

```python
import atheris, sys
from mypkg import parse_document

def one_input(data):
    if len(data) < 8 or len(data) > 1 << 20:
        return
    try:
        parse_document(data)
    except (ValueError, KeyError, IndexError):
        pass          # expected on malformed input

atheris.Setup(sys.argv, one_input)
atheris.Fuzz()
```

Catch only the exceptions the code is documented to raise. Catching `Exception` hides the bug
you are looking for.

## 7. Java — Jazzer

```java
import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class ParseFuzzer {
    public static void fuzzerTestOneInput(FuzzedDataProvider data) {
        byte[] bytes = data.consumeRemainingAsBytes();
        if (bytes.length < 8 || bytes.length > (1 << 20)) return;
        try {
            Parser.parse(bytes);
        } catch (IllegalArgumentException expected) {
            // documented for malformed input
        }
    }
}
```

## 8. JS/TS — Jazzer.js

```js
const { FuzzedDataProvider } = require("@jazzer.js/core");
const { parseDocument } = require("../lib/parse");

module.exports.fuzz = function (data) {
  const fdp = new FuzzedDataProvider(data);
  const buf = Buffer.from(fdp.consumeRemainingAsBytes());
  if (buf.length < 8 || buf.length > 1 << 20) return;
  try { parseDocument(buf); } catch (e) { if (e.name !== "ParseError") throw e; }
};
```

## 9. Isolation rules

| Rule | Reason |
|---|---|
| No file I/O in the harness | the fuzzer runs thousands of times a second; the disk is not |
| No network | non-deterministic, and a fuzzer should never send packets |
| No clock | `time()` makes two runs differ |
| No RNG without a fixed seed | unreproducible crashes |
| No threads unless fuzzing concurrency | scheduling noise; use TSan deliberately |
| Reset any global state | otherwise iteration N depends on N-1 |
| Bound allocation | a huge `len` field is a memory bomb, not a bug (usually) |

## 10. The reset problem

If the target has a global cache, a pool, or a static parser state, you have three options:

1. reset it explicitly (`parser_reset()`), if the API offers it;
2. fork per input (`-fork=1` in libFuzzer), which isolates state at a cost in speed;
3. write the harness against a fresh object per call, if the API allows it.

Option 3 is fastest, 1 is cleanest, 2 is the fallback. Document which you chose.
