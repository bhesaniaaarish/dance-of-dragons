# 06 — Corpus and dictionary

Purpose: the corpus encodes the format, the dictionary encodes the constants. Neither is
optional.

## 1. Seed corpus

A seed is a **valid** input that reaches deep code. Ten good seeds beat a thousand random ones.

| Source | Quality |
|---|---|
| Existing unit-test fixtures | best: valid, small, meaningful |
| Files shipped in the repo (`testdata/`, `examples/`) | excellent |
| Output of your own encoder for a variety of configs | good |
| Hand-written minimal file | good, and you learn the format |
| Bytes from a production capture | only if the data is yours and safe to store |
| Random bytes | useless |

Rules:

1. Every seed must be valid enough to pass the magic and checksum checks.
2. Keep each seed under `-max_len / 4` so mutations have room.
3. One seed per feature branch: version 1 and 2, flags 0 and 0xFF, empty and full records.
4. Commit them. They are part of the harness, not a build artefact.

## 2. Dictionary

Format is one token per line:

```
"PARS"
"version"
"record"
"\x00\x01"
"crc32"
kw1="header"
kw2="trailer"
```

Build it from the binary and the source:

```bash
scripts/forge/dict-build.py ./build/fuzzer -o fuzz/parse.dict --min-len 3 --max 4096
```

What to include: magic values, version strings, field names, protocol keywords, error strings
(they mark branches), and comparison constants from the source.

What to exclude: everything longer than ~32 bytes (mutations rarely help), and anything that
encodes data rather than structure.

## 3. Grammar and structure-aware fuzzing

When random mutation cannot get past a parse (JSON, protobuf, SQL, a checksum), generate
structure instead.

| Approach | Tool | Effort |
|---|---|---|
| Token-level mutation | libFuzzer dictionary | low |
| Custom mutator | `LLVMFuzzerCustomMutator` | medium |
| Grammar | `libprotobuf-mutator`, `domato`, `Nautilus` | high |
| Seed generator | `scripts/forge/seed-gen.py` with a grammar file | low-medium |
| Round-trip | encode(parse(x)) then fuzz the encoder | low |

Minimal grammar file for `seed-gen.py`:

```json
{
  "start": "document",
  "document": ["PARS", {"version": [1, 2]}, "records"],
  "records": {"repeat": [0, 4], "of": "record"},
  "record": {"type": [1, 2, 3], "payload": {"bytes": [1, 16]}}
}
```

## 4. Corpus hygiene

```bash
# merge two corpora, keeping only inputs that add coverage
./fuzzer -merge=1 corpus_new corpus_a corpus_b

# minimise: keep the smallest input per edge
./fuzzer -merge=1 corpus_min corpus_raw

# AFL++ equivalent
afl-cmin -i corpus_raw -o corpus_min -- ./fuzzer @@
```

Run minimisation after every session. A 40,000-file corpus makes every subsequent run start
slow and adds nothing.

## 5. Corpus growth policy

| Signal | Action |
|---|---|
| Corpus grows, coverage flat | minimse, then add a dictionary entry for the stuck check |
| Corpus shrinks after minimise but coverage holds | correct: that is the point |
| Corpus contains files larger than `max_len` | cap them; they will be truncated anyway |
| Corpus contains a crash | move it to the regression corpus, not the seed corpus |

## 6. Regression corpus

One input per distinct bug, in `fuzz/regression/`, replayed on every build:

```bash
./fuzzer fuzz/regression/ -runs=0     # must be clean
```

This is how a fixed bug stays fixed, and it is faster than any unit test.

## 7. Anti-patterns

- Corpus as a binary blob in git. Keep it as files; git handles small files well.
- A dictionary generated from the whole binary (thousands of junk tokens). Curate it.
- Seeds that are 90% of `max_len`, so every mutation truncates.
- Never minimising, then wondering why exec/s fell from 8,000 to 400.
