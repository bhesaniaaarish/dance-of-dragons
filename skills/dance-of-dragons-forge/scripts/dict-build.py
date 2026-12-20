#!/usr/bin/env python3
"""Build a libFuzzer/AFL++ dictionary from a binary or source tree.

Extracts printable runs and short constant strings, filters the noise, dedupes,
sorts by usefulness and writes one quoted token per line.

Usage:
  dict-build.py TARGET [-o out.dict] [--min-len 3] [--max-len 32] [--max 2048]
  dict-build.py --from-source src/ -o parse.dict

Exit codes: 0 wrote or printed, 2 usage, 3 nothing extracted.
"""
from __future__ import annotations

import argparse
import os
import re
import sys

PRINTABLE = re.compile(rb"[\x20-\x7e]{3,}")
SOURCE_STRING = re.compile(r'"([^"\\\n]{3,32})"')
SOURCE_CONST = re.compile(r"\b(0x[0-9a-fA-F]{2,8})\b")

NOISE = {
    "the", "and", "for", "int", "char", "void", "return", "const", "struct",
    "unsigned", "static", "if", "else", "while", "sizeof", "define", "include",
}


def from_binary(path: str, min_len: int, max_len: int):
    tokens = set()
    with open(path, "rb") as handle:
        blob = handle.read()
    for match in PRINTABLE.finditer(blob):
        run = match.group(0)
        # split long runs into word-sized chunks: whole-file strings are useless
        for word in re.split(rb"[\s\x00]{1,}", run):
            if min_len <= len(word) <= max_len:
                text = word.decode("ascii", "replace")
                if text.lower() not in NOISE and not text.isdigit():
                    tokens.add(text)
    return tokens


def from_source(root: str, min_len: int, max_len: int):
    tokens = set()
    paths = []
    if os.path.isfile(root):
        paths = [root]
    else:
        for base, _dirs, names in os.walk(root):
            for name in names:
                if name.endswith((".c", ".h", ".cc", ".cpp", ".rs", ".go", ".py", ".java")):
                    paths.append(os.path.join(base, name))
    for path in paths:
        try:
            text = open(path, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        for match in SOURCE_STRING.finditer(text):
            value = match.group(1)
            if min_len <= len(value) <= max_len and value.lower() not in NOISE:
                tokens.add(value)
        for match in SOURCE_CONST.finditer(text):
            tokens.add(match.group(1))
    return tokens


def quote(token: str) -> str:
    out = []
    for ch in token:
        code = ord(ch)
        if ch in ('"', "\\"):
            out.append("\\" + ch)
        elif 32 <= code <= 126:
            out.append(ch)
        else:
            out.append(f"\\x{code:02x}")
    return '"' + "".join(out) + '"'


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="dict-build.py",
                                     description="Build a fuzz dictionary.")
    parser.add_argument("target")
    parser.add_argument("-o", "--out", default="")
    parser.add_argument("--min-len", type=int, default=3)
    parser.add_argument("--max-len", type=int, default=32)
    parser.add_argument("--max", type=int, default=2048, dest="cap")
    parser.add_argument("--from-source", action="store_true",
                        help="treat the target as a source file or directory")
    args = parser.parse_args(argv)

    if not os.path.exists(args.target):
        print(f"dict-build.py: no such file: {args.target}", file=sys.stderr)
        return 2

    if args.from_source or os.path.isdir(args.target):
        tokens = from_source(args.target, args.min_len, args.max_len)
        if not tokens and os.path.isfile(args.target):
            # a plain text or data file with no quoted strings: read it raw
            tokens = from_binary(args.target, args.min_len, args.max_len)
    else:
        tokens = from_binary(args.target, args.min_len, args.max_len)

    if not tokens:
        print("dict-build.py: nothing extracted; check --min-len or use --from-source",
              file=sys.stderr)
        return 3

    ordered = sorted(tokens, key=lambda t: (-len(t), t))[: args.cap]
    body = "\n".join(quote(t) for t in ordered) + "\n"

    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(body)
        print(f"wrote {len(ordered)} token(s) to {args.out}", file=sys.stderr)
    else:
        sys.stdout.write(body)
    return 0


if __name__ == "__main__":
    sys.exit(main())
