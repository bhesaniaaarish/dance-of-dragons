#!/usr/bin/env python3
"""Generate structured seeds from a small grammar file.

The grammar is JSON. A node is either a string (a literal), a list (pick one
alternative), or a mapping with one of these shapes:

  {"repeat": [min, max], "of": NODE}     repeat a node
  {"bytes": [min, max]}                  random bytes, deterministic per seed
  {"int": [min, max], "size": 2, "endian": "le"}   an integer field
  {"version": [1, 2]}                    pick one of the listed integers
  {"concat": [NODE, NODE, ...]}          join several nodes

Determinism matters: the same --seed always produces the same files, so the
corpus is reproducible.

Usage:
  seed-gen.py GRAMMAR [-n 20] [-o corpus/] [--seed 1] [--start document]
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys


def render(node, rng):
    if isinstance(node, str):
        return node.encode("utf-8")
    if isinstance(node, int):
        return bytes([node & 0xFF])
    if isinstance(node, list):
        if not node:
            return b""
        return render(rng.choice(node), rng)
    if isinstance(node, dict):
        if "concat" in node:
            return b"".join(render(part, rng) for part in node["concat"])
        if "repeat" in node:
            low, high = node["repeat"]
            count = rng.randint(int(low), int(high))
            return b"".join(render(node["of"], rng) for _ in range(count))
        if "bytes" in node:
            low, high = node["bytes"]
            count = rng.randint(int(low), int(high))
            return bytes(rng.randrange(256) for _ in range(count))
        if "int" in node:
            low, high = node["int"]
            size = int(node.get("size", 2))
            order = {"le": "little", "be": "big"}.get(node.get("endian", "le"),
                                                       node.get("endian", "le"))
            value = rng.randint(int(low), int(high))
            return value.to_bytes(size, order, signed=False)
        if "version" in node:
            return bytes([int(rng.choice(node["version"])) & 0xFF])
    raise ValueError(f"cannot render node: {node!r}")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="seed-gen.py", description="Generate seeds.")
    parser.add_argument("grammar")
    parser.add_argument("-n", "--count", type=int, default=20)
    parser.add_argument("-o", "--out", default="corpus")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--start", default="")
    parser.add_argument("--ext", default=".seed")
    args = parser.parse_args(argv)

    try:
        grammar = json.load(open(args.grammar, encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"seed-gen.py: cannot read grammar: {exc}", file=sys.stderr)
        return 2

    start = args.start or grammar.get("start") or "document"
    if start not in grammar:
        print(f"seed-gen.py: start node '{start}' not in grammar", file=sys.stderr)
        return 2

    os.makedirs(args.out, exist_ok=True)
    rng = random.Random(args.seed)
    written = 0
    for index in range(args.count):
        try:
            blob = render(grammar[start], rng)
        except ValueError as exc:
            print(f"seed-gen.py: {exc}", file=sys.stderr)
            return 2
        name = f"seed-{args.seed:03d}-{index:04d}{args.ext}"
        with open(os.path.join(args.out, name), "wb") as handle:
            handle.write(blob)
        written += 1
    print(f"wrote {written} seed(s) to {args.out} from '{start}'", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
