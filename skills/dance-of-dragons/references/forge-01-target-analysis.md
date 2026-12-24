# 01 — Target analysis

Purpose: decide what to fuzz before writing a line of harness code. This hour saves a week.

## 1. Find the entry points

Look for the functions that take **untrusted bytes**:

| Language | Signal |
|---|---|
| C/C++ | `const uint8_t *`, `size_t len`, `read`, `recv`, `fread`, parser classes |
| Rust | `impl FromStr`, `Deserialize`, `&[u8]` parameters, `nom`/`pest` parsers |
| Go | `func([]byte)`, `encoding/*` decoders, `io.Reader` consumers |
| Python | `json.loads` callers, `struct.unpack`, regex compiled from input |
| Java | `ObjectInputStream`, Jackson `readValue`, XML parsers, `ByteBuffer` |
| JS/TS | `JSON.parse`, `Buffer` handling, parser combinators |

## 2. Classify the surface

| Class | Example | Harness shape |
|---|---|---|
| Stateless parser | image decoder, config parser | bytes in, call parse, discard result |
| Stateful protocol | handshake then messages | structured input: sequence of messages |
| Differential | two implementations of one format | both called, outputs compared |
| Structured input | JSON, protobuf, SQL | grammar or mutator that preserves structure |
| Compiler/interpreter | expression evaluator | feed source text, assert no crash |
| Encoder/decoder pair | compress, then decompress | round-trip property |

## 3. Map the input model

Write it down before the harness:

```
offset 0      : magic "PARS" (4 bytes, little endian constant 0x53524150)
offset 4      : version u8, must be 1
offset 5      : flags u8, bits 0-2 defined
offset 6..8   : record count u16 LE, max 1024
offset 8..    : records: [type u8][len u16 LE][payload]
trailer       : crc32 of everything before it
```

The input model decides three things: the seed corpus, the dictionary, and whether you need a
grammar. Get it wrong and every mutation dies at the magic check.

## 4. Find the cheap wins first

| Check | Why |
|---|---|
| Does the code have a known-vulnerable dependency version? | a crash may already be documented |
| Are there existing tests with valid inputs? | they are your seed corpus |
| Is there a fuzzing corpus in the repo already? | start from it |
| Are there asserts, `abort()`, `unreachable`? | these are sanitizer-visible bugs waiting |
| Does the parser trust a length field? | classic heap overflow |

## 5. Draw the call graph, not the whole program

```
fuzz_target(data)
  └─ parse_header(data)        <- always
      └─ parse_record(...)     <- reachable
          └─ decompress(...)   <- reachable only if flags & 0x4
```

Anything not on this path is not fuzzed. If `decompress` is the interesting part, write a
second harness that calls it directly.

## 6. Record the analysis

Put it in `fuzz/ANALYSIS.md` next to the harness:

```markdown
## Entry point
parse_document(const uint8_t*, size_t)

## Input model
magic, version, flags, record count, records, crc

## Reached
parse_header, parse_record, decompress (via flags bit 2)

## Not reached
render_* (needs a display), network_* (needs a socket)

## Seeds
tests/fixtures/*.pars (14 files)
```

That file is what makes the next person's hour cheap.
